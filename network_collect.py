# Copyright 2026 Gary Rimar
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
network_collect.py - authenticated queries of NETWORK DEVICES (routers,
firewalls, VPN gateways). Currently supports one vendor profile:
Cisco IOS / IOS-XE. Other vendors need their own profile (see the end).

WHAT IT READS
-------------
- IKEv1 policies, IKEv2 proposals and IPsec transform sets (the VPN crypto)
- The device's SSH server algorithms
- The software version

IT REUSES THE SAFETY DESIGN OF ssh_collect.py: fixed read-only commands,
device chosen by name from your inventory, SSH keys only, host identity
verified. See that file's header for the full explanation.

CISCO QUIRK WORTH KNOWING: IOS hides default settings in the running config.
If an IKEv1 policy doesn't show "encryption", the real value is DES; if it
doesn't show "group", it is group 1 (768-bit). We apply those defaults
so that weak-by-default policies are not silently missed.
"""

import re
import subprocess

from ssh_collect import classify_ssh_algorithm, run_remote, validate_device

# The ONLY commands run on a Cisco device. `| section crypto` is IOS's own
# filter that prints just the crypto parts of the configuration.
CISCO_COMMANDS = {
    "crypto": "show running-config | section crypto",
    "ssh": "show ip ssh",
    "version": "show version | include Version",
}

# ----------------------------------------------------------------------
# Lookup tables: Cisco keyword -> (algorithm name, primitive, weakness)
# ----------------------------------------------------------------------
DH_GROUPS = {
    1: ("DH-768-bit-MODP", "key-agree", "DH group 1 (768-bit) is broken"),
    2: ("DH-1024-bit-MODP", "key-agree", "DH group 2 (1024-bit) is too small"),
    5: ("DH-1536-bit-MODP", "key-agree", "DH group 5 (1536-bit) is too small"),
    14: ("DH-2048-bit-MODP", "key-agree", None),
    15: ("DH-3072-bit-MODP", "key-agree", None),
    16: ("DH-4096-bit-MODP", "key-agree", None),
    19: ("ECDH-P-256", "key-agree", None),
    20: ("ECDH-P-384", "key-agree", None),
    21: ("ECDH-P-521", "key-agree", None),
    24: ("DH-2048-bit-MODP-256-POS", "key-agree", None),
}

HASHES = {
    "md5": ("MD5", "hash", "MD5 is broken"),
    "sha": ("SHA-1", "hash", "SHA-1 is weakened"),
    "sha1": ("SHA-1", "hash", "SHA-1 is weakened"),
    "sha256": ("SHA-256", "hash", None),
    "sha384": ("SHA-384", "hash", None),
    "sha512": ("SHA-512", "hash", None),
}

# Defaults IOS applies when a line is missing from the printed config.
IKEV1_DEFAULTS = {"encryption": "des", "hash": "sha",
                  "authentication": "rsa-sig", "group": "1"}


def _cipher(token_list):
    """IKEv1/IKEv2 encryption keywords -> (name, primitive, weak).
    Handles 'aes 256', 'aes', '3des', 'des', 'aes-cbc-256', 'aes-gcm-128'."""
    first = token_list[0].lower()
    if first == "aes":
        bits = token_list[1] if len(token_list) > 1 and token_list[1].isdigit() else "128"
        return f"AES-{bits}-CBC", "block-cipher", None
    match = re.match(r"^aes-(cbc|gcm|ctr)-(\d+)$", first)
    if match:
        mode, bits = match.groups()
        return (f"AES-{bits}-{mode.upper()}",
                "ae" if mode == "gcm" else "block-cipher", None)
    if first == "3des":
        return "3DES", "block-cipher", "3DES is deprecated (Sweet32 attack)"
    if first == "des":
        return "DES", "block-cipher", "DES is broken"
    return first.upper(), "unknown", None


# ----------------------------------------------------------------------
# Parsing "show running-config | section crypto"
# ----------------------------------------------------------------------
def parse_cisco_crypto(text):
    """Return {'ikev1': [...], 'ikev2': [...], 'transform_sets': [...]}.

    The config is organised in blocks: a line at the left margin starts a
    block (e.g. 'crypto isakmp policy 10') and the INDENTED lines below it
    are that block's settings. `current` remembers which block we're in."""
    result = {"ikev1": [], "ikev2": [], "transform_sets": []}
    current = None  # (kind, dict) of the block we're inside
    for raw in text.splitlines():
        if not raw.strip():
            continue
        line = raw.strip()
        if raw[0] != " ":  # not indented -> a new top-level line
            current = None
            m = re.match(r"crypto isakmp policy (\d+)$", line)
            if m:
                block = {"id": m.group(1), **IKEV1_DEFAULTS, "defaults_used": True}
                block["seen"] = set()
                result["ikev1"].append(block)
                current = ("ikev1", block)
                continue
            m = re.match(r"crypto ikev2 proposal (\S+)$", line)
            if m:
                block = {"id": m.group(1), "encryption": [], "integrity": [], "group": []}
                result["ikev2"].append(block)
                current = ("ikev2", block)
                continue
            m = re.match(r"crypto ipsec transform-set (\S+) (.+)$", line)
            if m:
                result["transform_sets"].append(
                    {"id": m.group(1), "tokens": m.group(2).split()})
            continue
        # Indented line: belongs to the current block, if any.
        if current is None:
            continue
        kind, block = current
        key, _, value = line.partition(" ")
        if kind == "ikev1" and key in ("encryption", "hash", "authentication", "group"):
            block[key] = value.strip()
            block["seen"].add(key)
        elif kind == "ikev2" and key in ("encryption", "integrity", "group"):
            block[key] = value.split()
    for block in result["ikev1"]:
        # Remember which settings were NOT printed (i.e. defaulted).
        block["defaulted"] = sorted(set(IKEV1_DEFAULTS) - block.pop("seen"))
    return result


def parse_transform_set(tokens):
    """Turn ['esp-aes','256','esp-sha256-hmac'] into a list of
    (name, primitive, weak) tuples."""
    out, i = [], 0
    while i < len(tokens):
        tok = tokens[i].lower()
        nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
        if tok in ("esp-aes", "esp-gcm"):
            bits = nxt if nxt.isdigit() else "128"
            i += 1 if nxt.isdigit() else 0
            mode = "GCM" if tok == "esp-gcm" else "CBC"
            out.append((f"AES-{bits}-{mode}", "ae" if mode == "GCM" else "block-cipher", None))
        elif tok == "esp-3des":
            out.append(("3DES", "block-cipher", "3DES is deprecated (Sweet32 attack)"))
        elif tok == "esp-des":
            out.append(("DES", "block-cipher", "DES is broken"))
        elif tok == "esp-null":
            out.append(("NULL-encryption", "other", "ESP with no encryption"))
        else:
            m = re.match(r"^(?:esp|ah)-(md5|sha|sha256|sha384|sha512)-hmac$", tok)
            if m:
                name, _, weak = HASHES[m.group(1)]
                weak = f"HMAC-{name} is weak" if weak else None
                out.append((f"HMAC-{name}", "mac", weak))
        i += 1
    return out


def parse_ip_ssh(text):
    """Parse 'show ip ssh' into the same shape as sshd -T, plus a version."""
    mapping = {"Encryption": "ciphers", "MAC": "macs",
               "KEX": "kexalgorithms", "Hostkey": "hostkeyalgorithms"}
    result, version = {}, None
    for line in text.splitlines():
        m = re.match(r"^(Encryption|MAC|KEX|Hostkey) Algorithms:\s*(.*)$", line.strip())
        if m:
            result[mapping[m.group(1)]] = [v for v in m.group(2).split(",") if v]
        m = re.match(r"^SSH Enabled - version ([\d.]+)", line.strip())
        if m:
            version = m.group(1)
    return result, version


# ----------------------------------------------------------------------
# Collecting
# ----------------------------------------------------------------------
def collect_cisco(name, device):
    result = {"name": name, "host": device.get("host"), "reachable": True,
              "error": None, "crypto": {}, "ssh": {}, "ssh_version": None,
              "facts": {}, "notes": []}
    try:
        validate_device(device)
        raw = {label: run_remote(device, cmd) for label, cmd in CISCO_COMMANDS.items()}
    except (ValueError, ConnectionError, subprocess.TimeoutExpired,
            FileNotFoundError) as err:
        result.update(reachable=False, error=str(err) or type(err).__name__)
        return result
    result["crypto"] = parse_cisco_crypto(raw["crypto"])
    result["ssh"], result["ssh_version"] = parse_ip_ssh(raw["ssh"])
    version = raw["version"].strip().splitlines()
    if version:
        result["facts"]["software"] = version[0][:200]
    if not raw["crypto"].strip():
        result["notes"].append(
            "No crypto configuration returned: the account may lack privilege "
            "15, or the device has no VPN configured.")
    return result


# Vendor profiles: add a new vendor by writing collect_<vendor>() that returns
# the same shape of dict, and registering it here.
PROFILES = {"cisco_ios": collect_cisco}


def collect_device(name, device):
    vendor = device.get("vendor", "")
    collector = PROFILES.get(vendor)
    if collector is None:
        return {"name": name, "host": device.get("host"), "reachable": False,
                "error": f"unsupported vendor '{vendor}' (supported: {', '.join(PROFILES)})",
                "notes": []}
    return collector(name, device)


# ----------------------------------------------------------------------
# Adding to the CBOM
# ----------------------------------------------------------------------
def _add(builder, triple, weaks):
    """Register one (name, primitive, weak) algorithm; collect weaknesses."""
    name, primitive, weak = triple
    if weak:
        weaks.append(weak)
    return builder.add_algorithm(name, primitive, weak)


def add_network_result_to_cbom(builder, result):
    if not result["reachable"]:
        return
    where = f"{result['name']} ({result['host']})"
    crypto = result["crypto"]

    # --- IKEv1 policies ---
    for p in crypto.get("ikev1", []):
        weaks = []
        refs = [
            _add(builder, _cipher(p["encryption"].split()), weaks),
            _add(builder, HASHES.get(p["hash"].lower(), (p["hash"], "hash", None)), weaks),
            _add(builder, DH_GROUPS.get(int(p["group"]) if p["group"].isdigit() else -1,
                                        (f"DH-group-{p['group']}", "key-agree", None)), weaks),
        ]
        facts = {"authentication": p["authentication"]}
        if p["defaulted"]:
            facts["defaulted-settings"] = ",".join(p["defaulted"])
        builder.add_protocol(
            "ike", "1", f"IKEv1 policy {p['id']} on {result['name']}",
            [{"name": f"isakmp policy {p['id']}", "algorithms": refs}],
            weak_reason="; ".join(dict.fromkeys(weaks)) or None,
            location=where, extra_properties=facts)

    # --- IKEv2 proposals (may list several choices per category) ---
    for p in crypto.get("ikev2", []):
        weaks, refs = [], []
        for enc in p["encryption"]:
            refs.append(_add(builder, _cipher([enc]), weaks))
        for integ in p["integrity"]:
            refs.append(_add(builder, HASHES.get(integ.lower(), (integ, "hash", None)), weaks))
        for grp in p["group"]:
            refs.append(_add(builder, DH_GROUPS.get(int(grp) if grp.isdigit() else -1,
                                                    (f"DH-group-{grp}", "key-agree", None)), weaks))
        builder.add_protocol(
            "ike", "2", f"IKEv2 proposal {p['id']} on {result['name']}",
            [{"name": f"ikev2 proposal {p['id']}", "algorithms": refs}],
            weak_reason="; ".join(dict.fromkeys(weaks)) or None, location=where)

    # --- IPsec transform sets ---
    for ts in crypto.get("transform_sets", []):
        weaks = []
        refs = [_add(builder, t, weaks) for t in parse_transform_set(ts["tokens"])]
        builder.add_protocol(
            "ipsec", None, f"IPsec transform-set {ts['id']} on {result['name']}",
            [{"name": f"transform-set {ts['id']}", "algorithms": refs}],
            weak_reason="; ".join(dict.fromkeys(weaks)) or None, location=where)

    # --- The device's own SSH server ---
    if result["ssh"]:
        refs = []
        for kind, names in result["ssh"].items():
            for algo in names:
                primitive, weak = classify_ssh_algorithm(kind, algo)
                refs.append(builder.add_algorithm(algo, primitive, weak))
        weak = ("SSH version 1 compatibility enabled"
                if result["ssh_version"] and result["ssh_version"].startswith("1") else None)
        builder.add_protocol(
            "ssh", result["ssh_version"], f"SSH on {result['name']}",
            [{"name": "device SSH configuration", "algorithms": refs}],
            weak_reason=weak, location=where, extra_properties=result["facts"])

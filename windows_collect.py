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
windows_collect.py - authenticated queries of WINDOWS hosts.

HOW IT CONNECTS
---------------
Over SSH, using Windows' built-in OpenSSH Server (Windows Server 2019+ and
Windows 10/11 include it as an optional feature). It reuses ssh_collect.py's
runner, so the same safety rules apply: key-only login, verified host
identity, devices chosen by NAME from your inventory.

WHAT IT READS (all read-only)
-----------------------------
- Which TLS/SSL versions Windows' crypto layer (SChannel) is explicitly
  configured to allow
- The TLS cipher suites Windows will actually offer
- Whether FIPS mode is on
- BitLocker disk-encryption method and status
- Machine certificates (PUBLIC certificate data only, never private keys)
- The Windows version

SAFETY: THE POWERSHELL SCRIPTS ARE FIXED
----------------------------------------
Each script is hard-coded below and sent "encoded" (Base64). Encoding
avoids quoting problems between Windows shells (cmd vs PowerShell); it is
NOT secrecy. Nobody can supply their own script through this tool.

WINDOWS QUIRK: if a SChannel registry key is absent, Windows uses the
default for that OS version. We only report what is EXPLICITLY configured,
and say so in the notes, rather than guessing the default.
"""

import base64
import json
import re
import subprocess

from cryptography import x509

from ssh_collect import run_remote, validate_device

# ----------------------------------------------------------------------
# The fixed PowerShell scripts (plain text; encoded just below)
# ----------------------------------------------------------------------
SCRIPTS = {
    # One line per explicitly configured protocol: name|Client/Server|Enabled|DisabledByDefault
    "protocols": r"""
$base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
foreach ($p in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3') {
  foreach ($r in 'Client','Server') {
    $k = "$base\$p\$r"
    if (Test-Path $k) {
      $i = Get-ItemProperty $k
      "$p|$r|$($i.Enabled)|$($i.DisabledByDefault)"
    }
  }
}""",
    # The cipher suite names Windows will offer, one per line.
    "suites": "Get-TlsCipherSuite | ForEach-Object { $_.Name }",
    "fips": r"""
$v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' -ErrorAction SilentlyContinue).Enabled
if ($v -ne $null) { $v }""",
    # mount|encryption method|volume status|protection status
    "bitlocker": ("Get-BitLockerVolume -ErrorAction SilentlyContinue | ForEach-Object "
                  '{ "$($_.MountPoint)|$($_.EncryptionMethod)|$($_.VolumeStatus)|$($_.ProtectionStatus)" }'),
    # Public certificate bytes (Base64), one certificate per line.
    "certs": r"Get-ChildItem Cert:\LocalMachine\My | ForEach-Object { [Convert]::ToBase64String($_.RawData) }",
    "os": "(Get-CimInstance Win32_OperatingSystem | ForEach-Object { \"$($_.Caption) $($_.Version)\" })",
}


def _encode(script):
    """PowerShell's -EncodedCommand wants Base64 of UTF-16-little-endian text."""
    # Keep the line breaks: in PowerShell they separate statements. (Joining
    # everything onto one line would break multi-line scripts.)
    cleaned = "\n".join(line.rstrip() for line in script.strip().splitlines())
    blob = base64.b64encode(cleaned.encode("utf-16-le")).decode()
    return f"powershell -NoProfile -NonInteractive -EncodedCommand {blob}"


# Built once when the module loads: label -> the exact remote command text.
REMOTE_COMMANDS = {label: _encode(text) for label, text in SCRIPTS.items()}


# ----------------------------------------------------------------------
# Parsing
# ----------------------------------------------------------------------
def parse_protocols(text):
    """Return {'TLS 1.0': {'Server': 'enabled', 'Client': 'disabled'}, ...}.
    A registry value of 0 means disabled; any other number means enabled."""
    result = {}
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 4:
            continue
        proto, side, enabled, _disabled_by_default = parts
        if enabled.strip() == "":
            continue  # key exists but no explicit Enabled value
        state = "disabled" if enabled.strip() == "0" else "enabled"
        result.setdefault(proto, {})[side] = state
    return result


def parse_bitlocker(text):
    """Return a list of dicts, one per volume."""
    volumes = []
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 4:
            volumes.append({"mount": parts[0], "method": parts[1],
                            "status": parts[2], "protection": parts[3]})
    return volumes


def parse_suite_name(name):
    """Break a Windows/IANA suite name into building blocks.
    'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384' becomes algorithm tuples:
    (display name, CycloneDX primitive, weakness note or None).
    TLS 1.3 names have no '_WITH_' part (e.g. 'TLS_AES_256_GCM_SHA384')."""
    up = name.upper()
    body = up[4:] if up.startswith("TLS_") else up
    kx_part, _, rest = body.partition("_WITH_")
    if not rest:                      # TLS 1.3 style: no key-exchange part
        kx_part, rest = "", body
    out = []

    # --- key exchange and authentication (e.g. 'ECDHE_RSA') ---
    tokens = [t for t in kx_part.split("_") if t]
    if tokens:
        kx = tokens[0]
        if kx in ("ECDHE", "DHE"):
            out.append((kx, "key-agree", None))
        elif kx == "RSA":
            out.append(("RSA-key-exchange", "pke", "RSA key exchange has no forward secrecy"))
        elif kx in ("ECDH", "DH"):
            out.append((kx + "-static", "key-agree", "Static key agreement has no forward secrecy"))
        elif kx == "PSK":
            out.append(("PSK", "other", None))
        if "ANON" in tokens or "NULL" in tokens[1:]:
            out.append(("no-authentication", "other", "Anonymous suite: no server authentication"))
        elif len(tokens) > 1 and tokens[1] in ("RSA", "ECDSA"):
            out.append((tokens[1] if tokens[1] == "ECDSA" else "RSA-signature", "signature", None))
        elif len(tokens) > 1 and tokens[1] in ("DSS",):
            out.append(("DSA", "signature", "DSA is deprecated"))

    # --- bulk cipher and hash (e.g. 'AES_256_GCM_SHA384') ---
    parts = rest.split("_")
    digest = None
    if parts and (parts[-1].startswith("SHA") or parts[-1] == "MD5"):
        digest = parts.pop()
    cipher_name = "-".join(parts)
    weak = None
    if "EXPORT" in parts:
        weak, primitive = "Export-grade cipher", "block-cipher"
    elif "RC4" in parts:
        weak, primitive = "RC4 is broken", "stream-cipher"
    elif "3DES" in parts:
        weak, primitive = "3DES is deprecated (Sweet32 attack)", "block-cipher"
    elif "DES" in parts or "RC2" in parts:
        weak, primitive = "Obsolete cipher", "block-cipher"
    elif "NULL" in parts:
        weak, primitive = "No encryption at all", "other"
    elif any(m in parts for m in ("GCM", "CCM", "POLY1305")):
        primitive = "ae"
    else:
        primitive = "block-cipher"
    if cipher_name:
        out.append((cipher_name, primitive, weak))

    if digest == "SHA":
        out.append(("SHA-1", "hash", "SHA-1 is weakened"))
    elif digest == "MD5":
        out.append(("MD5", "hash", "MD5 is broken"))
    elif digest:
        out.append(("SHA-" + digest[3:], "hash", None))
    return out


def parse_certs(text):
    """Turn each Base64 line into a cryptography certificate object.
    Lines that aren't valid certificates are skipped."""
    certs = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            certs.append(x509.load_der_x509_certificate(base64.b64decode(line)))
        except (ValueError, TypeError):
            continue
    return certs


# ----------------------------------------------------------------------
# Collecting
# ----------------------------------------------------------------------
def collect_windows(name, device):
    result = {"name": name, "host": device.get("host"), "reachable": True,
              "error": None, "protocols": {}, "suites": [], "bitlocker": [],
              "certs": [], "facts": {}, "notes": []}
    try:
        validate_device(device)
        raw = {label: run_remote(device, cmd, timeout=60)
               for label, cmd in REMOTE_COMMANDS.items()}
    except (ValueError, ConnectionError, subprocess.TimeoutExpired,
            FileNotFoundError) as err:
        result.update(reachable=False, error=str(err) or type(err).__name__)
        return result

    result["protocols"] = parse_protocols(raw["protocols"])
    result["suites"] = [s.strip() for s in raw["suites"].splitlines() if s.strip()]
    result["bitlocker"] = parse_bitlocker(raw["bitlocker"])
    result["certs"] = parse_certs(raw["certs"])
    fips = raw["fips"].strip()
    if fips in ("0", "1"):
        result["facts"]["fips-mode"] = "enabled" if fips == "1" else "disabled"
    if raw["os"].strip():
        result["facts"]["os"] = raw["os"].strip()[:200]
    if not result["suites"]:
        result["notes"].append("No cipher suites returned (older Windows, or PowerShell not the default).")
    if not result["bitlocker"]:
        result["notes"].append("No BitLocker data (needs an administrator account, or BitLocker is unavailable).")
    result["notes"].append("Only explicitly configured SChannel protocols are listed; "
                           "unlisted protocols use the Windows version's default.")
    return result


# ----------------------------------------------------------------------
# Adding to the CBOM
# ----------------------------------------------------------------------
LEGACY = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")

BITLOCKER_ALGOS = {
    "XTSAES256": ("AES-256-XTS", None),
    "XTSAES128": ("AES-128-XTS", None),
    "AES256": ("AES-256-CBC", None),
    "AES128": ("AES-128-CBC", None),
    "AES256DIFFUSER": ("AES-256-CBC-Elephant-Diffuser", "Legacy BitLocker mode with a deprecated diffuser"),
    "AES128DIFFUSER": ("AES-128-CBC-Elephant-Diffuser", "Legacy BitLocker mode with a deprecated diffuser"),
}


def add_windows_result_to_cbom(builder, result):
    if not result["reachable"]:
        return
    where = f"{result['name']} ({result['host']})"

    # --- SChannel: the protocol versions and suites this host offers ---
    weaks, facts = [], dict(result["facts"])
    for proto, sides in sorted(result["protocols"].items()):
        facts["schannel-" + proto.replace(" ", "-").lower()] = ",".join(
            f"{side}:{state}" for side, state in sorted(sides.items()))
        if proto in LEGACY and "enabled" in sides.values():
            weaks.append(f"{proto} is explicitly enabled")
    suites = []
    for suite in result["suites"]:
        refs, suite_weak = [], []
        for algo_name, primitive, weak in parse_suite_name(suite):
            if weak:
                suite_weak.append(weak)
            refs.append(builder.add_algorithm(algo_name, primitive, weak))
        if suite_weak:
            weaks.append(f"{suite}: {'; '.join(suite_weak)}")
        suites.append({"name": suite, "algorithms": refs})
    if suites or result["protocols"]:
        proto_ref = builder.add_protocol(
            "tls", None, f"Windows SChannel on {result['name']}", suites,
            weak_reason="; ".join(weaks[:10]) + (" ..." if len(weaks) > 10 else "") or None,
            location=where, extra_properties=facts)
    else:
        proto_ref = None

    # --- Machine certificates ---
    for cert in result["certs"]:
        cert_ref = builder.add_certificate_from_x509(cert, location=where + " Cert:\\LocalMachine\\My")
        if proto_ref:
            builder.link(proto_ref, cert_ref)

    # --- BitLocker volumes (metadata only; keys are never read) ---
    for vol in result["bitlocker"]:
        method = vol["method"].upper().replace("_", "")
        risks = []
        if method in ("NONE", ""):
            risks.append("Volume is not encrypted")
            algo, algo_weak = "none", None
            primitive = "other"
        else:
            algo, algo_weak = BITLOCKER_ALGOS.get(method, (vol["method"], None))
            primitive = "block-cipher"
        if vol["protection"].lower() in ("off", "0") and method not in ("NONE", ""):
            risks.append("BitLocker protection is suspended/off")
        if algo_weak:
            risks.append(algo_weak)
        builder.add_managed_key(
            where, vol["mount"], f"BitLocker volume key {vol['mount']} on {result['name']}",
            algo, primitive, "secret-key",
            state="active" if vol["protection"].lower() in ("on", "1") else "suspended",
            algo_weak_reason=algo_weak, risks=risks,
            properties={"volume-status": vol["status"]})

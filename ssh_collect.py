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
ssh_collect.py - DISCOVERY MODE 1: authenticated queries of Linux servers.

WHAT IT DOES
------------
Logs into a Linux server over SSH and runs a short, FIXED list of read-only
commands to learn which crypto the server is configured to use:
    - the SSH server's effective ciphers, key exchanges, MACs, host-key types
    - the SSH host keys (type and size)
    - whether the kernel is in FIPS mode
    - the system-wide crypto policy (Red Hat family)
    - the OpenSSL version, and the OS name

SAFETY DESIGN (read this part carefully)
----------------------------------------
1. FIXED COMMANDS: the commands below are hard-coded. Nobody - not even an
   API caller - can supply a command. The tool cannot be used to run
   arbitrary code on your servers.
2. DEVICES COME FROM YOUR INVENTORY: hosts/users/key files are read from
   data/config.json. Callers only pick a device NAME.
3. NO PASSWORDS: login uses SSH keys (or your ssh-agent) only. This tool
   never sees, stores or logs a secret. BatchMode=yes makes ssh fail instead
   of ever prompting for a password.
4. HOST IDENTITY IS VERIFIED: StrictHostKeyChecking=yes plus our own
   known_hosts file means we refuse to log in to an impostor server.
5. LEAST PRIVILEGE (recommended): use a dedicated, unprivileged account.
   Only `sshd -T` normally needs root; grant that single command through a
   sudoers rule (see README) rather than giving the account broad rights.

We use your computer's own `ssh` program (OpenSSH) via subprocess instead of
a Python SSH library. That means no extra install and it reuses the key
handling you already trust.
"""

import re
import subprocess

import security

# The ONLY commands this tool will ever run remotely. A dict maps a label to
# the exact text sent to the server. Each one only reads information.
REMOTE_COMMANDS = {
    # Effective sshd settings. `sudo -n` = use sudo but never prompt for a
    # password; the `||` chain tries alternatives until one works.
    "sshd": ("sudo -n sshd -T 2>/dev/null || sudo -n /usr/sbin/sshd -T 2>/dev/null"
             " || sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null"),
    # Size/type of each SSH host public key.
    "hostkeys": 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -l -f "$f"; done 2>/dev/null',
    "fips": "cat /proc/sys/crypto/fips_enabled 2>/dev/null",
    "crypto_policy": "update-crypto-policies --show 2>/dev/null",
    "openssl": "openssl version 2>/dev/null",
    "os": "grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null",
}

# Only plain host names / IPs and ordinary user names are accepted. This also
# blocks values starting with "-", which ssh would mistake for an option.
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]*$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_\-]*$")


def validate_device(device):
    """Raise ValueError if an inventory entry looks unsafe or incomplete."""
    host, user = device.get("host", ""), device.get("user", "")
    port = device.get("port", 22)
    if not HOST_RE.match(host):
        raise ValueError("invalid host in device inventory")
    if not USER_RE.match(user):
        raise ValueError("invalid user in device inventory")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("invalid port in device inventory")


def run_remote(device, command, timeout=30):
    """Run ONE fixed command on the device. Returns its text output
    (empty string if it printed nothing or failed)."""
    args = [
        "ssh",
        "-o", "BatchMode=yes",                  # never ask for a password
        "-o", "StrictHostKeyChecking=yes",      # refuse unknown/changed hosts
        "-o", f"UserKnownHostsFile={security.KNOWN_HOSTS_FILE}",
        "-o", "ConnectTimeout=10",
        "-p", str(device.get("port", 22)),
    ]
    if device.get("identity_file"):
        args += ["-i", device["identity_file"], "-o", "IdentitiesOnly=yes"]
    args += [f"{device['user']}@{device['host']}", command]

    # Passing a LIST (not one string) means no local shell ever interprets
    # the values, which rules out local command injection.
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if proc.returncode == 255:
        # ssh itself uses 255 for connection/authentication failures.
        raise ConnectionError(proc.stderr.strip().splitlines()[-1]
                              if proc.stderr.strip() else "ssh connection failed")
    # Cap the size so a misbehaving device can't flood our memory.
    return proc.stdout[:2_000_000]


# ----------------------------------------------------------------------
# Parsing the command output
# ----------------------------------------------------------------------
def parse_sshd(text):
    """`sshd -T` prints lines like 'ciphers aes256-gcm@openssh.com,aes128-ctr'.
    Return {'ciphers': [...], 'kexalgorithms': [...], ...} for the settings
    we care about."""
    wanted = {"ciphers", "kexalgorithms", "macs", "hostkeyalgorithms"}
    result = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if key in wanted:
            result[key] = [v for v in value.split(",") if v]
    return result


# ssh-keygen -l prints e.g.: 256 SHA256:AbC... root@host (ED25519)
HOSTKEY_RE = re.compile(r"^(\d+)\s+(\S+)\s+.*\((\w+)\)\s*$")


def parse_hostkeys(text):
    """Return a list of (key_type, bits, fingerprint)."""
    keys = []
    for line in text.splitlines():
        match = HOSTKEY_RE.match(line.strip())
        if match:
            keys.append((match.group(3), int(match.group(1)), match.group(2)))
    return keys


def collect_device(name, device):
    """Collect everything from one device. Returns a plain dict; on failure,
    'error' holds the reason and the rest is empty."""
    result = {"name": name, "host": device.get("host"), "reachable": True,
              "error": None, "sshd": {}, "hostkeys": [], "facts": {}, "notes": []}
    try:
        validate_device(device)
        raw = {label: run_remote(device, cmd)
               for label, cmd in REMOTE_COMMANDS.items()}
    except (ValueError, ConnectionError, subprocess.TimeoutExpired,
            FileNotFoundError) as err:
        # FileNotFoundError = the `ssh` program isn't installed locally.
        result.update(reachable=False, error=str(err) or type(err).__name__)
        return result

    result["sshd"] = parse_sshd(raw["sshd"])
    result["hostkeys"] = parse_hostkeys(raw["hostkeys"])
    if not result["sshd"]:
        result["notes"].append(
            "Could not read sshd's effective settings (needs the sudoers rule "
            "described in the README, or sshd is not installed).")
    fips = raw["fips"].strip()
    if fips in ("0", "1"):
        result["facts"]["fips-mode"] = "enabled" if fips == "1" else "disabled"
    if raw["crypto_policy"].strip():
        result["facts"]["crypto-policy"] = raw["crypto_policy"].strip()
    if raw["openssl"].strip():
        result["facts"]["openssl-version"] = raw["openssl"].strip()
    if raw["os"].strip():
        result["facts"]["os"] = raw["os"].strip().split("=", 1)[-1].strip('"')
    return result


# ----------------------------------------------------------------------
# Judging each SSH algorithm and adding it to the CBOM
# ----------------------------------------------------------------------
OLD_CIPHERS = {"3des-cbc", "arcfour", "arcfour128", "arcfour256",
               "blowfish-cbc", "cast128-cbc"}
WEAK_KEX_PREFIXES = ("diffie-hellman-group1-", "diffie-hellman-group14-sha1",
                     "diffie-hellman-group-exchange-sha1", "rsa1024-")
WEAK_MACS = {"hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com",
             "umac-64-etm@openssh.com"}


def classify_ssh_algorithm(kind, name):
    """Return (primitive, weakness_or_None) for one SSH algorithm name.
    kind is 'ciphers', 'kexalgorithms', 'macs' or 'hostkeyalgorithms'."""
    low = name.lower()
    if kind == "ciphers":
        if low in OLD_CIPHERS:
            return "block-cipher", "Obsolete SSH cipher"
        if "gcm" in low or "poly1305" in low:
            return "ae", None
        if "cbc" in low:
            return "block-cipher", "CBC-mode SSH ciphers are vulnerable to plaintext recovery"
        return "block-cipher", None
    if kind == "kexalgorithms":
        if low.startswith(WEAK_KEX_PREFIXES):
            return "key-agree", "Weak key exchange (SHA-1 and/or small DH group)"
        if "sntrup" in low or "mlkem" in low or "kyber" in low:
            return "kem", None  # hybrid post-quantum key exchange
        return "key-agree", None
    if kind == "macs":
        if "md5" in low or low in WEAK_MACS:
            return "mac", "Weak MAC (MD5, SHA-1 or 64-bit tag)"
        return "mac", None
    # hostkeyalgorithms
    if low.startswith("ssh-dss"):
        return "signature", "DSA is deprecated"
    if low == "ssh-rsa" or low.startswith("ssh-rsa-cert"):
        return "signature", "ssh-rsa uses SHA-1 signatures"
    return "signature", None


def add_ssh_result_to_cbom(builder, result):
    """Add one device's findings to the CBOM."""
    if not result["reachable"]:
        return
    location = f"{result['name']} ({result['host']})"

    # Every algorithm the server is configured to accept becomes a component.
    algo_refs = []
    for kind, names in result["sshd"].items():
        for name in names:
            primitive, weak = classify_ssh_algorithm(kind, name)
            algo_refs.append(builder.add_algorithm(name, primitive, weak))

    suites = []
    if algo_refs:
        suites.append({"name": "sshd effective configuration",
                       "algorithms": algo_refs})
    proto_ref = builder.add_protocol(
        "ssh", "2", f"SSH on {result['name']}", suites,
        location=location, extra_properties=result["facts"])

    for key_type, bits, fingerprint in result["hostkeys"]:
        key_ref = builder.add_host_key(location, key_type, bits, fingerprint)
        builder.link(proto_ref, key_ref)

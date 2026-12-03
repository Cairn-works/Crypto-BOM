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
security.py - everything that decides WHO may use the tool and WHAT it may touch.

This is the part that keeps the tool from becoming a hacker's scanner.
Three layers of protection:

  1. AUTHENTICATION  - callers must present a valid API key.
  2. AUTHORIZATION   - each key has a role: 'reader' may only download
                       finished reports; 'scanner' may also start scans.
  3. SCOPE LIMITS    - even a scanner key can only probe hosts and read
                       folders that the OWNER listed in data/config.json.
                       The default is "nothing allowed" (deny by default).

API keys are never stored. We store only a SHA-256 fingerprint ("hash") of
each key. If the key file leaks, the hashes can't be turned back into keys.
(A fast hash is fine here because our keys are long random strings; the slow
hashes used for human passwords are only needed for guessable secrets.)
"""

import fnmatch
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import time

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
KEY_FILE = os.path.join(DATA_DIR, "api_keys.json")
CONFIG_FILE = os.path.join(DATA_DIR, "config.json")
AUDIT_FILE = os.path.join(DATA_DIR, "audit.log")
KNOWN_HOSTS_FILE = os.path.join(DATA_DIR, "known_hosts")

ROLES = ("reader", "scanner")


def _hash_key(raw_key):
    return hashlib.sha256(raw_key.encode()).hexdigest()


def _load_json(path, default):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _save_private_json(path, data):
    """Write JSON that only the current OS user can read (mode 0600)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # os.open lets us set permissions at creation time, so the file is never
    # briefly readable by others.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


# ----------------------------------------------------------------------
# API keys
# ----------------------------------------------------------------------
def create_api_key(name, role):
    """Create a key. The raw key is returned ONCE and never stored."""
    if role not in ROLES:
        raise ValueError(f"role must be one of {ROLES}")
    raw_key = "cbom_" + secrets.token_urlsafe(32)  # cryptographically random
    keys = _load_json(KEY_FILE, {})
    keys[_hash_key(raw_key)] = {"name": name, "role": role,
                                "created": int(time.time())}
    _save_private_json(KEY_FILE, keys)
    return raw_key


def verify_api_key(raw_key):
    """Return {'name','role'} for a valid key, else None."""
    keys = _load_json(KEY_FILE, {})
    candidate = _hash_key(raw_key)
    for stored_hash, info in keys.items():
        # compare_digest takes the same time however many characters match,
        # which blocks "timing attacks" that guess a key one character at a time.
        if hmac.compare_digest(stored_hash, candidate):
            return info
    return None


def list_api_keys():
    keys = _load_json(KEY_FILE, {})
    return [{"id": h[:8], **info} for h, info in keys.items()]


def revoke_api_key(key_id_prefix):
    keys = _load_json(KEY_FILE, {})
    matches = [h for h in keys if h.startswith(key_id_prefix)]
    if len(matches) != 1:
        return False
    del keys[matches[0]]
    _save_private_json(KEY_FILE, keys)
    return True


# ----------------------------------------------------------------------
# Scope limits (the allowlist)
# ----------------------------------------------------------------------
def load_config():
    """Config file shape:
    {"allowed_probe_hosts": ["*.example.com", "10.0.0.0/24"],
     "allowed_probe_ports": [443, 8443],
     "allowed_scan_roots": ["/srv/code"],
     "ssh_devices": {"web01": {"host": "web01.example.com", "port": 22,
                               "user": "cbom-audit",
                               "identity_file": "/home/me/.ssh/cbom_audit"}}}
    Anything missing means NOTHING is allowed. Note that API callers name a
    device from `ssh_devices` - they can never supply a host or a command."""
    return _load_json(CONFIG_FILE, {})


def host_allowed(host, port):
    cfg = load_config()
    if port not in cfg.get("allowed_probe_ports", []):
        return False
    host = host.lower()
    for entry in cfg.get("allowed_probe_hosts", []):
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            # Not an IP range, so treat it as a name pattern like *.example.com
            if fnmatch.fnmatch(host, entry.lower()):
                return True
            continue
        # The entry is an IP range: resolve the host and check every address.
        try:
            addresses = {ai[4][0] for ai in socket.getaddrinfo(host, port)}
        except socket.gaierror:
            continue
        if addresses and all(ipaddress.ip_address(a) in network for a in addresses):
            return True
    return False


# The kinds of inventory the owner can define in data/config.json.
INVENTORY_KINDS = ("ssh_devices", "network_devices", "windows_hosts",
                   "cloud_accounts")


def get_inventory_entry(kind, name):
    """Look up a named entry in the owner's inventory (None if unknown).
    API callers can only ever pick from this list - never supply their own."""
    if kind not in INVENTORY_KINDS or not isinstance(name, str):
        return None
    return load_config().get(kind, {}).get(name)


def get_ssh_device(name):
    return get_inventory_entry("ssh_devices", name)


def path_allowed(path):
    """True only if `path` is inside one of the allowed scan roots."""
    # realpath resolves '..' and symlinks, defeating tricks like
    # '/srv/code/../../etc'.
    real = os.path.realpath(path)
    for root in load_config().get("allowed_scan_roots", []):
        root = os.path.realpath(root)
        if real == root or real.startswith(root + os.sep):
            return True
    return False


# ----------------------------------------------------------------------
# Audit log
# ----------------------------------------------------------------------
def audit(event):
    """Append one JSON line per event so you can review who did what."""
    event["time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    os.makedirs(DATA_DIR, exist_ok=True)
    fd = os.open(AUDIT_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(event) + "\n")

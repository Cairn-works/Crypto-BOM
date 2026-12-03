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
api.py - the authenticated web API (built with Flask).

HOW TO USE IT (summary - README.md has the full walkthrough)
    python manage.py create-key --name me --role scanner     # make a key
    python api.py                                            # start server
    curl -H "Authorization: Bearer <key>" http://127.0.0.1:8443/v1/cboms

ENDPOINTS
    GET  /health              no key needed; just says the server is alive
    POST /v1/scans            role 'scanner' : run a scan, save the CBOM
    GET  /v1/cboms            role 'reader'  : list saved CBOMs
    GET  /v1/cboms/<id>       role 'reader'  : download one CBOM (JSON)

PYTHON CONCEPTS
- A *decorator* (the lines starting with @) wraps a function with extra
  behavior. `@require_role("scanner")` means "before running this function,
  check the caller's key and role first".
- Flask routes map a URL like /v1/scans to a Python function.
"""

import collections
import functools
import json
import os
import time
import uuid

from flask import Flask, g, jsonify, request

import security
from scanner import run_scan

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # reject request bodies > 64 KB

CBOM_DIR = os.path.join(security.DATA_DIR, "cboms")
MAX_TARGETS = 20            # most hosts per scan request
RATE_LIMIT = 30             # requests allowed per key...
RATE_WINDOW = 60            # ...per this many seconds

# Remembers recent request times per key. Lives in memory, so it resets when
# the server restarts and is per-process (fine for a single-server setup).
_recent_requests = collections.defaultdict(collections.deque)


def _json_error(message, status):
    return jsonify({"error": message}), status


def require_role(needed_role):
    """Decorator: only let the request through if it carries a valid key
    whose role is sufficient. 'scanner' keys may do everything a 'reader'
    can; 'reader' keys may not start scans."""
    def decorator(view_function):
        @functools.wraps(view_function)  # keeps the original function's name
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return _json_error("Authentication required", 401)
            identity = security.verify_api_key(header[len("Bearer "):].strip())
            if identity is None:
                # Same message whether the key is missing, wrong or revoked,
                # so attackers learn nothing from the response.
                return _json_error("Authentication required", 401)

            # Rate limiting: drop timestamps older than the window, then
            # count what's left.
            now = time.time()
            history = _recent_requests[identity["name"]]
            while history and history[0] < now - RATE_WINDOW:
                history.popleft()
            if len(history) >= RATE_LIMIT:
                return _json_error("Too many requests", 429)
            history.append(now)

            if needed_role == "scanner" and identity["role"] != "scanner":
                return _json_error("This key is not allowed to start scans", 403)

            g.identity = identity  # `g` holds data for this one request
            return view_function(*args, **kwargs)
        return wrapper
    return decorator


@app.after_request
def log_request(response):
    """Runs after EVERY request: write an audit line."""
    identity = getattr(g, "identity", None)
    security.audit({
        "who": identity["name"] if identity else None,
        "method": request.method,
        "path": request.path,
        "status": response.status_code,
        "ip": request.remote_addr,
    })
    return response


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.post("/v1/scans")
@require_role("scanner")
def create_scan():
    """Body example:
    {"probe_targets": [{"host": "app.example.com", "port": 443}],
     "static_paths": ["/srv/code/myapp"],
     "ssh_devices": ["web01"]}      <- names from your device inventory"""
    body = request.get_json(silent=True) or {}
    probes = body.get("probe_targets", [])
    paths = body.get("static_paths", [])
    device_names = body.get("ssh_devices", [])
    network_names = body.get("network_devices", [])
    windows_names = body.get("windows_hosts", [])
    cloud_names = body.get("cloud_accounts", [])

    # --- Validate input shape (never trust what clients send) ---
    if not all(isinstance(x, list) for x in (probes, paths, device_names, network_names, windows_names, cloud_names)):
        return _json_error("every target field must be a list", 400)
    if not (probes or paths or device_names or network_names or windows_names or cloud_names):
        return _json_error("Nothing to scan", 400)
    if len(probes) + len(paths) + len(device_names) + len(network_names) + len(windows_names) + len(cloud_names) > MAX_TARGETS:
        return _json_error(f"At most {MAX_TARGETS} targets per request", 400)

    targets = []
    for item in probes:
        host = item.get("host") if isinstance(item, dict) else None
        port = item.get("port") if isinstance(item, dict) else None
        if (not isinstance(host, str) or not isinstance(port, int)
                or isinstance(port, bool) or not 1 <= port <= 65535):
            return _json_error("Each probe target needs a host (text) and port (1-65535)", 400)
        # --- Scope check: is the owner's allowlist OK with this target? ---
        if not security.host_allowed(host, port):
            return _json_error(f"Target {host}:{port} is not in the allowlist", 403)
        targets.append((host, port))

    for path in paths:
        if not isinstance(path, str) or not security.path_allowed(path):
            return _json_error("Path is not in the allowlist", 403)

    # Devices: callers may only name entries from the owner's inventory.
    devices = []
    for dev_name in device_names:
        device = security.get_ssh_device(dev_name) if isinstance(dev_name, str) else None
        if device is None:
            return _json_error("Unknown device name", 403)
        devices.append((dev_name, device))

    net_devices = []
    for dev_name in network_names:
        device = security.get_inventory_entry("network_devices", dev_name)
        if device is None:
            return _json_error("Unknown device name", 403)
        net_devices.append((dev_name, device))

    win_hosts = []
    for dev_name in windows_names:
        device = security.get_inventory_entry("windows_hosts", dev_name)
        if device is None:
            return _json_error("Unknown device name", 403)
        win_hosts.append((dev_name, device))

    cloud_accts = []
    for acct_name in cloud_names:
        account = security.get_inventory_entry("cloud_accounts", acct_name)
        if account is None:
            return _json_error("Unknown account name", 403)
        cloud_accts.append((acct_name, account))

    cbom, report = run_scan(targets, paths, ssh_devices=devices,
                            network_devices=net_devices, windows_hosts=win_hosts,
                            cloud_accounts=cloud_accts)

    # --- Save the result under a random id ---
    scan_id = str(uuid.uuid4())
    os.makedirs(CBOM_DIR, exist_ok=True)
    with open(os.path.join(CBOM_DIR, scan_id + ".cbom.json"), "w", encoding="utf-8") as fh:
        json.dump(cbom, fh, indent=2)
    return jsonify({"id": scan_id, "report": report}), 201


@app.get("/v1/cboms")
@require_role("reader")
def list_cboms():
    if not os.path.isdir(CBOM_DIR):
        return jsonify({"cboms": []})
    ids = sorted(n[:-len(".cbom.json")] for n in os.listdir(CBOM_DIR)
                 if n.endswith(".cbom.json"))
    return jsonify({"cboms": ids})


@app.get("/v1/cboms/<cbom_id>")
@require_role("reader")
def get_cbom(cbom_id):
    # SECURITY: the id goes into a file path. Requiring a real UUID blocks
    # "path traversal" tricks such as an id of '../../etc/passwd'.
    try:
        cbom_id = str(uuid.UUID(cbom_id))
    except ValueError:
        return _json_error("Not found", 404)
    path = os.path.join(CBOM_DIR, cbom_id + ".cbom.json")
    if not os.path.exists(path):
        return _json_error("Not found", 404)
    with open(path, "r", encoding="utf-8") as handle:
        return app.response_class(handle.read(), mimetype="application/json")


if __name__ == "__main__":
    # Listen on 127.0.0.1 = this computer only. Don't change to 0.0.0.0
    # (all network interfaces) unless you also enable TLS below.
    cert = os.environ.get("CBOM_TLS_CERT")
    key = os.environ.get("CBOM_TLS_KEY")
    tls = (cert, key) if cert and key else None
    app.run(host=os.environ.get("CBOM_HOST", "127.0.0.1"),
            port=8443, ssl_context=tls)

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
scanner.py - the "conductor" that runs the discovery modes and merges the
results into a single CBOM. Both the command line (run_scan.py) and the web
API (api.py) call run_scan(), so the logic lives in exactly one place.

Future DISCOVERY MODE 1 (authenticated device queries) plugs in here as a
third input, alongside `probe_targets` and `static_paths`.
"""

from cbom_builder import CbomBuilder
from cloud_collect import add_cloud_result_to_cbom, collect_cloud
from network_collect import add_network_result_to_cbom, collect_device as collect_network
from probe import add_probe_result_to_cbom, probe_host
from ssh_collect import add_ssh_result_to_cbom, collect_device
from static_scan import scan_directory
from windows_collect import add_windows_result_to_cbom, collect_windows


def run_scan(probe_targets=(), static_paths=(), enumerate_ciphers=True,
             ssh_devices=(), network_devices=(), windows_hosts=(), cloud_accounts=()):
    """probe_targets: list of (host, port) pairs.
    static_paths: list of folder paths.
    ssh_devices: list of (name, device_dict) pairs from the device inventory.
    Returns (cbom_document, report) where `report` is a plain-English log of
    what happened per target (reachable? how many files?)."""
    builder = CbomBuilder()
    report = {"probes": [], "static": [], "ssh": [], "network": [], "windows": [], "cloud": []}

    for host, port in probe_targets:
        result = probe_host(host, port, enumerate_ciphers=enumerate_ciphers)
        add_probe_result_to_cbom(builder, result)
        report["probes"].append({
            "target": f"{host}:{port}",
            "reachable": result["reachable"],
            "error": result["error"],
            "versions": result["versions"],
            "notes": result["notes"],
        })

    for path in static_paths:
        stats = scan_directory(builder, path)
        report["static"].append({"path": path, **stats})

    for name, device in ssh_devices:
        result = collect_device(name, device)
        add_ssh_result_to_cbom(builder, result)
        report["ssh"].append({
            "device": name,
            "reachable": result["reachable"],
            "error": result["error"],
            "notes": result["notes"],
        })

    for name, device in network_devices:
        result = collect_network(name, device)
        add_network_result_to_cbom(builder, result)
        report["network"].append({
            "device": name,
            "reachable": result["reachable"],
            "error": result["error"],
            "notes": result.get("notes", []),
        })

    for name, device in windows_hosts:
        result = collect_windows(name, device)
        add_windows_result_to_cbom(builder, result)
        report["windows"].append({
            "device": name,
            "reachable": result["reachable"],
            "error": result["error"],
            "notes": result.get("notes", []),
        })

    for name, account in cloud_accounts:
        result = collect_cloud(name, account)
        add_cloud_result_to_cbom(builder, result)
        report["cloud"].append({
            "account": name,
            "reachable": result["reachable"],
            "error": result["error"],
            "notes": result.get("notes", []),
        })

    return builder.build(), {**report, "summary": builder.summary()}

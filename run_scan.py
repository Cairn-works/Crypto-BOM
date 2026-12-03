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
run_scan.py - run a scan directly from the command line, no server needed.
Handy for testing. (It runs as YOU on YOUR machine, so it skips the API's
key and allowlist checks - those exist to protect the network API.)

Examples:
    python run_scan.py --probe myserver.local:443 --out result.cbom.json
    python run_scan.py --static ./my_project
    python run_scan.py --probe a.example.com:443 --static ./src --quick
"""

import argparse
import json

import security
from scanner import run_scan


def main():
    parser = argparse.ArgumentParser(description="Build a CycloneDX CBOM")
    parser.add_argument("--probe", action="append", default=[],
                        metavar="HOST:PORT", help="TLS service to probe (repeatable)")
    parser.add_argument("--static", action="append", default=[],
                        metavar="FOLDER", help="folder to scan (repeatable)")
    parser.add_argument("--ssh", action="append", default=[], metavar="DEVICE",
                        help="device name from data/config.json (repeatable)")
    parser.add_argument("--network", action="append", default=[], metavar="DEVICE",
                        help="network device name from data/config.json (repeatable)")
    parser.add_argument("--windows", action="append", default=[], metavar="HOST",
                        help="Windows host name from data/config.json (repeatable)")
    parser.add_argument("--cloud", action="append", default=[], metavar="ACCOUNT",
                        help="cloud account name from data/config.json (repeatable)")
    parser.add_argument("--out", default="cbom.json", help="output file")
    parser.add_argument("--quick", action="store_true",
                        help="skip per-cipher enumeration (much faster)")
    args = parser.parse_args()

    targets = []
    for item in args.probe:
        host, _, port = item.rpartition(":")  # split at the LAST colon
        targets.append((host, int(port)))

    devices = []
    for dev_name in args.ssh:
        device = security.get_ssh_device(dev_name)
        if device is None:
            raise SystemExit(f"Unknown device '{dev_name}' - add it to data/config.json")
        devices.append((dev_name, device))

    net_devices = []
    for dev_name in args.network:
        device = security.get_inventory_entry("network_devices", dev_name)
        if device is None:
            raise SystemExit(f"Unknown device '{dev_name}' - add it to data/config.json")
        net_devices.append((dev_name, device))

    win_hosts = []
    for dev_name in args.windows:
        device = security.get_inventory_entry("windows_hosts", dev_name)
        if device is None:
            raise SystemExit(f"Unknown host '{dev_name}' - add it to data/config.json")
        win_hosts.append((dev_name, device))

    cloud_accts = []
    for acct_name in args.cloud:
        account = security.get_inventory_entry("cloud_accounts", acct_name)
        if account is None:
            raise SystemExit(f"Unknown account '{acct_name}' - add it to data/config.json")
        cloud_accts.append((acct_name, account))

    cbom, report = run_scan(targets, args.static, enumerate_ciphers=not args.quick,
                            ssh_devices=devices, network_devices=net_devices,
                            windows_hosts=win_hosts, cloud_accounts=cloud_accts)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(cbom, handle, indent=2)
    print(json.dumps(report, indent=2))
    print(f"\nWrote {args.out}")


if __name__ == "__main__":
    main()

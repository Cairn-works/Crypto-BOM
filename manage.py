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
manage.py - create, list and revoke API keys from the command line.

    python manage.py create-key --name alice --role scanner
    python manage.py list-keys
    python manage.py revoke-key --id 1a2b3c4d
"""

import argparse

import security


def main():
    parser = argparse.ArgumentParser(description="Manage CBOM API keys")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-key")
    create.add_argument("--name", required=True, help="who/what the key is for")
    create.add_argument("--role", required=True, choices=security.ROLES)

    sub.add_parser("list-keys")

    revoke = sub.add_parser("revoke-key")
    revoke.add_argument("--id", required=True, help="id from list-keys")

    args = parser.parse_args()
    if args.command == "create-key":
        key = security.create_api_key(args.name, args.role)
        print("API key (shown ONCE - store it in a password manager):")
        print(key)
    elif args.command == "list-keys":
        for entry in security.list_api_keys():
            print(entry)
    elif args.command == "revoke-key":
        print("revoked" if security.revoke_api_key(args.id) else "no unique match")


if __name__ == "__main__":
    main()

# Security Policy

This tool inventories cryptography across your systems, so it handles
sensitive information (device inventories, key metadata, credentials-by-reference).
I take reports about it seriously, and I'm grateful to anyone who takes the
time to send one.

## Supported versions

This project is young (v0.x) and is maintained on a best-effort basis. Only the latest release
may receive security fixes, and there is no guarantee that any given problem will be fixed.

## How to report a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private reporting instead: open the **Security** tab of this
repository and choose **Report a vulnerability**. Only the maintainer can see
what you submit there.

Please include, as far as you can:
- What the problem is and which file or feature it affects
- Steps to reproduce it (a short example request or config is ideal)
- What an attacker could achieve with it
- The version or commit you tested

## What to expect

I maintain this on my own time and may not always be able to respond quickly, so
these are goals, not guarantees:
- I'll try to acknowledge your report within about **7 days**.
- I'll try to give you an assessment, and a plan if it's confirmed, within about **30 days**.
- Please give me a reasonable chance to fix a confirmed problem before you publish
  details, up to **90 days**. If you haven't heard back from me after **30 days**,
  you're free to disclose it publicly. I won't hold a reporter hostage to my own
  availability. If a problem is already being exploited, tell me and I'll move faster.
- If I stop maintaining the project, I'll say so in the README, and reports may
  then go unanswered.
- You'll be credited in the fix notes if you want to be.

There is no bug bounty. I can offer thanks and credit.

## What's in scope

Problems in this tool's own code and design, for example:
- Getting past API authentication or the reader/scanner roles
- Scanning a host, port, folder, device, or cloud account that isn't in the
  owner's allowlist or inventory
- Running a command other than the fixed, read-only ones, or injecting
  anything into a command line
- Reading files outside the allowed scan roots, or path traversal through the API
- Leaking or logging API keys, credentials, or key material
- Weaknesses in how keys, the config file, or the audit log are stored

## What's out of scope

- Weak cryptography that the tool *reports* about the systems it scans. That is
  its job, not a bug.
- Findings that rely on already having the API key, or on already controlling
  the machine the tool runs on
- Running the tool against systems you aren't authorized to assess
- Social engineering, and denial of service through sheer traffic volume
- Vulnerabilities in third-party software the tool depends on. Please report
  those to the project responsible.

I welcome good-faith research on your own installation of this tool.

## Running it safely

- Keep the API listening on `127.0.0.1` unless you've enabled TLS or put it
  behind a TLS reverse proxy.
- Use dedicated, **read-only** accounts and keys for every collector, as the
  README describes.
- Keep the `data/` folder private. It holds your device inventory, API-key
  hashes, scan results and audit log. Never commit it to a public repository.
- Only scan systems you own or are authorized to assess.
- Revoke API keys you no longer use (`python manage.py revoke-key`).

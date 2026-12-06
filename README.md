# CBOM Tool (v0.1)

Builds a **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)** from:

| Mode | What it does | Status |
|------|--------------|--------|
| 2. Active probing (`probe.py`) | Handshakes with TLS services to see which versions/ciphers they *really* accept | Done, tested |
| 3. Static analysis (`static_scan.py`) | Scans folders for crypto in code/config, parses certificates, notes private-key files | Done, tested |
| 1. Authenticated queries (`ssh_collect.py`) | Logs into Linux servers over SSH and reads their crypto settings | Done; logic tested with a stand-in `ssh` (no real login tested yet) |
| 1. Network devices (`network_collect.py`) | Reads Cisco IOS/IOS-XE VPN (IKEv1/IKEv2/IPsec) and SSH settings | Done; tested with a stand-in `ssh` only |
| 1. Windows hosts (`windows_collect.py`) | Reads SChannel/TLS settings, cipher suites, FIPS, BitLocker, machine certificates over SSH + PowerShell | Done; tested with a stand-in `ssh` only (PowerShell was not available to run the scripts) |
| 1. Cloud keys (`cloud_collect.py`) | Reads AWS KMS/ACM, Google Cloud KMS and Azure Key Vault key metadata through each provider's CLI | Done; tested with stand-in CLIs only |

## One-time setup
1. Install Python 3.10+ from python.org.
2. Open a terminal in this folder, then:
   `python -m venv venv`
   Mac/Linux: `source venv/bin/activate`  |  Windows: `venv\Scripts\activate`
   `pip install -r requirements.txt`

## Try it without the server
    python run_scan.py --static ./some_folder --out result.cbom.json
    python run_scan.py --probe yourserver.example.com:443 --quick

## Run the authenticated API
1. Create keys (shown once - save them):
   `python manage.py create-key --name me --role scanner`
   `python manage.py create-key --name auditor --role reader`
2. Create `data/config.json` - **nothing is allowed until you list it**:
   {"allowed_probe_hosts": ["*.mycompany.com", "10.0.0.0/24"],
    "allowed_probe_ports": [443, 8443],
    "allowed_scan_roots": ["/srv/code"]}
3. Start: `python api.py`  (listens on this computer only)
4. Use it:
   curl -X POST http://127.0.0.1:8443/v1/scans -H "Authorization: Bearer KEY" -H "Content-Type: application/json" -d '{"probe_targets":[{"host":"app.mycompany.com","port":443}]}'
   curl -H "Authorization: Bearer KEY" http://127.0.0.1:8443/v1/cboms/ID

## Setting up SSH collection (mode 1)
Uses your computer's own OpenSSH client (built into Mac, Linux and Windows 10/11).
1. Make a dedicated key:  `ssh-keygen -t ed25519 -f ~/.ssh/cbom_audit`
2. On each server: create an unprivileged account (e.g. `cbom-audit`) and put the
   `.pub` file in its `~/.ssh/authorized_keys`.
3. On each server, allow exactly one privileged command (edit with `sudo visudo`):
   `cbom-audit ALL=(root) NOPASSWD: /usr/sbin/sshd -T`
4. Record each server's identity so the tool can refuse impostors. Run:
   `ssh-keyscan web01.example.com >> data/known_hosts`
   then CHECK the fingerprint matches the server (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on it).
5. List the server in `data/config.json` under `"ssh_devices"` (see security.py for the format).
6. Scan: `python run_scan.py --ssh web01`  or the API with `{"ssh_devices": ["web01"]}`.

The tool runs only a fixed list of read-only commands (see REMOTE_COMMANDS),
never uses passwords, and API callers can only name devices - never supply
hosts or commands.

## Setting up the other collectors
All of them are listed in `data/config.json` by NAME. API callers (and the
command line) only ever pick a name - they cannot supply hosts, projects or
commands. Full example of the extra inventory sections:

    "network_devices": {"fw01": {"host": "fw01.example.com", "user": "cbom-audit",
                                 "vendor": "cisco_ios", "identity_file": "/home/me/.ssh/cbom_audit"}},
    "windows_hosts":   {"win01": {"host": "win01.example.com", "user": "cbom-audit",
                                  "identity_file": "/home/me/.ssh/cbom_audit"}},
    "cloud_accounts":  {"prod-aws": {"provider": "aws", "profile": "cbom-audit", "regions": ["us-east-1"]},
                        "prod-gcp": {"provider": "gcp", "project": "my-project", "locations": ["global"]},
                        "prod-az":  {"provider": "azure", "vaults": ["my-vault"], "subscription": "optional-id"}}

Scan with `python run_scan.py --network fw01 --windows win01 --cloud prod-aws`
or the API fields `network_devices`, `windows_hosts`, `cloud_accounts`.

**Network devices (Cisco IOS / IOS-XE).** Same SSH-key and `known_hosts` setup as
Linux servers. The account needs permission to run `show running-config`,
`show ip ssh` and `show version` (often privilege 15 or a read-only role your
network team defines). Other vendors need a new profile in `network_collect.py`
(see `PROFILES`).

**Windows hosts.** Install the optional "OpenSSH Server" feature, add the public
key to `C:\ProgramData\ssh\administrators_authorized_keys` (for an administrator
account), and record the host key in `data/known_hosts`. BitLocker data needs
administrator rights; without it you simply get no BitLocker entries.
Needs Windows 10 / Server 2016 or newer for `Get-TlsCipherSuite`.

**Cloud accounts.** Install and log in to the provider's CLI (`aws`, `gcloud`
or `az`) using a dedicated READ-ONLY identity, for example:
- AWS: `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `acm:ListCertificates`, `acm:GetCertificate`
- Google Cloud: the "Cloud KMS Viewer" role
- Azure: a role that can list and read key metadata (e.g. "Key Vault Reader" or an access policy with only `get` and `list` on keys)
Key material is never requested, and cloud services would not release private
keys anyway.

## Quantum readiness
Each algorithm in the CBOM is tagged with CycloneDX's `nistQuantumSecurityLevel`:
- **0** = a quantum computer could break it. This covers RSA, DSA, Diffie-Hellman
  and all elliptic-curve schemes (ECDSA, ECDH, Ed25519, X25519 ...). These
  algorithms also get a `cbom-tool:quantum-vulnerable` property.
- **1-5** = a post-quantum algorithm and the NIST category its parameter set
  meets (e.g. ML-KEM-768 is 3, ML-DSA-87 is 5), including hybrids such as
  X25519MLKEM768.
- **AES with its key size in the name** gets the category NIST gives it in
  IR 8547 (final, October 2026), Table 6: AES-128 is 1, AES-192 is 3,
  AES-256 is 5.
- **Not set** = we can't be sure from the name alone. This includes plain
  "AES", SHA-2, and names like plain "ML-KEM" that don't say which parameter
  set is used.

This is separate from the "risk" flag: RSA-2048 is fine today (no risk flag)
but is still marked quantum-vulnerable because it must be replaced eventually.
The scan summary reports `quantum_vulnerable_algorithms` as a count. The static
scan also recognizes ML-KEM, ML-DSA, SLH-DSA/SPHINCS+ and X25519MLKEM768, so you
can see where post-quantum algorithms are already in use.

### Chrome and ECDSA P-256 certificate authorities
Chrome intends to stop
trusting CA keys using ECDSA P-256 as of 15 March 2027 (Chrome security blog,
"Keeping HTTPS Connections Safe in Chrome", 3 December 2026). Any CA
certificate the tool finds with a P-256 key gets a `cbom-tool:risk` property
saying so, and every CA certificate gets `cbom-tool:ca`. The TLS probe also
records the chain the server sends, so the issuing CA shows up, when it runs
on Python 3.13 or later. On older Python it sees only the server's own
certificate.

## Security design
- Every request needs an API key; keys are stored only as hashes.
- Roles: `reader` downloads reports, `scanner` can also start scans.
- Deny-by-default allowlist for hosts, ports and folders.
- Audit log (`data/audit.log`), rate limiting, input validation, UUID-only ids.
- To report a vulnerability, see [SECURITY.md](SECURITY.md).
- Before exposing beyond localhost, enable TLS (`CBOM_TLS_CERT`, `CBOM_TLS_KEY`
  environment variables) or put it behind a TLS reverse proxy.

## Known limitations
- Schema validation: output from a TLS probe plus a static scan validates
  against the official CycloneDX 1.6 JSON schema (bom-1.6.schema.json, checked
  with a JSON Schema Draft 7 validator, 0 errors). Output from the SSH, network,
  Windows and cloud collectors hasn't been schema-checked yet. To check your own
  output, use the CycloneDX CLI: `cyclonedx validate --input-file your.cbom.json`.
- TLS 1.3: only the server's preferred suite is recorded.
- The TLS probe can't see the key exchange group, because Python's `ssl` module
  doesn't report it. So it can't tell whether a server offers a post-quantum
  hybrid key exchange such as X25519MLKEM768. To check that by hand, use
  OpenSSL 3.5 or later: `openssl s_client -connect host:443 -groups X25519MLKEM768`.
- In Java, `Cipher.getInstance("AES")` with no mode means ECB by default. The
  static scan only catches ECB when it's written out (`AES/ECB/...`,
  `MODE_ECB`), so search Java code for `getInstance("AES")` by hand.
- Static scan finds *mentions*, not proof of use; expect false positives.
- The SSH-based collectors (Linux, network, Windows) and the cloud collector were tested only
  with stand-in programs that return realistic output. Expect small fixes on first contact with
  real devices, especially for the PowerShell scripts (not executed here) and other Cisco versions.
- Network support is Cisco IOS/IOS-XE only; no Palo Alto, Fortinet, Juniper etc. yet.
- Cloud: AWS covers KMS and ACM only (not load-balancer TLS policies or storage encryption settings);
  Google Cloud and Azure cover KMS / Key Vault keys only (not Azure certificates or managed HSM).
- Windows lists only EXPLICITLY configured SChannel protocols; unlisted ones use the OS default.
- Quantum levels come from algorithm NAMES. Hashes, and symmetric ciphers without a
  key size in the name, are left unmarked on purpose, so "not set" does not mean
  "safe against quantum computers".
- The TLS probe records the server's certificate chain only on Python 3.13 or later
  (`get_unverified_chain`). On 3.10 to 3.12 the issuing CA is not inventoried.
- Scans run synchronously; large scans will hold the request open.

## No warranty

**This software is provided "as is."** There is no warranty or guarantee of any kind, express or implied. That includes any promise that it works, that its results are accurate or complete, or that it is fit for any particular purpose. You use it at your own risk, and you are responsible for checking what it produces, including the CBOMs and risk flags, before you rely on them.

This matches the disclaimer in sections 7 and 8 of the Apache License. See the LICENSE file for the full legal text.

**Maintenance.** This project is maintained on a best-effort basis. There is no promise of updates, bug fixes, or support, and it may stop being maintained. If that happens, this README will say so. The Apache License lets you fork it and carry it on.

## Using this, and supporting it

This project is licensed under the Apache License 2.0. Use it, change it, ship it, and build on it. It's free, and you don't have to ask me first or pay me anything.

**Use matters more than payment.** I want this tool in as many hands as possible. My goal is to keep the good guys safe from the bad guys and help keep the free world free from their influence. This project does that.

**A voluntary request.** If you use it and never send a cent, that is still a win for me. At the same time, small maintainers rarely get paid for the time it takes to keep software working. That is true of most of the open-source projects you rely on, not just this one, and I think all of them deserve to be paid something. If this tool gives you or your organization real value, please consider a one-time contribution in an amount you consider appropriate. Anything beats nothing. Please consider doing the same for the other open-source projects you depend on.

GitHub Sponsors (pending approval): https://github.com/sponsors/garyrimar

Venmo: **@garyrimar**

This request is voluntary. It is not part of the license and does not change your rights under it.

Please run this tool only on systems you own or are authorized to assess.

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
cloud_collect.py - authenticated queries of CLOUD KEY SERVICES.

Supported:  AWS (KMS keys + ACM certificates)
            Google Cloud (Cloud KMS keys)
            Azure (Key Vault keys)

HOW IT AUTHENTICATES
--------------------
It runs each provider's own command-line tool (`aws`, `gcloud`, `az`) as
YOU, using whatever login that tool already has. This program never sees,
stores or logs a cloud secret. Best practice: give the CLI a dedicated
READ-ONLY identity (see the README for example permissions).

WHAT IT READS - METADATA ONLY
-----------------------------
Algorithm, key size, state (enabled/disabled), rotation settings, and public
certificates. It NEVER exports, decrypts, signs with, or downloads key
material - and cloud key services don't allow exporting private keys anyway.

SAFETY DESIGN (same spirit as the SSH collectors)
-------------------------------------------------
1. FIXED COMMANDS: only the read-only commands written in this file are run.
2. ACCOUNTS COME FROM YOUR INVENTORY (data/config.json); API callers only
   name an account, never supply projects, profiles or commands.
3. Values taken from the inventory or from cloud responses (key ids, names)
   are checked against a strict pattern before they are used in a command.
4. Commands are passed as a LIST, never through a shell, so a hostile value
   can't be interpreted as extra commands.
5. Output volume is capped (MAX_ITEMS) so a huge account can't run away.
"""

import base64
import json
import re
import subprocess

from cryptography import x509

# Strict pattern for anything we place into a command line. It must start with
# a letter/digit (so it can't look like a command-line option such as "-x").
SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")
ACM_ARN_RE = re.compile(r"^arn:aws[a-z\-]*:acm:[a-z0-9\-]+:\d{12}:certificate/[0-9a-f\-]{36}$")
MAX_ITEMS = 200       # most keys/certs examined per region/location/vault
CLI_TIMEOUT = 60      # seconds allowed per CLI call


def _safe(value, what):
    """Return `value` if it matches SAFE_RE, otherwise raise ValueError."""
    if not isinstance(value, str) or not SAFE_RE.match(value):
        raise ValueError(f"invalid {what}")
    return value


def run_cli(args):
    """Run one CLI command (given as a list) and return its parsed JSON.
    Raises RuntimeError with a short reason if the command fails."""
    try:
        proc = subprocess.run(args, capture_output=True, text=True,
                              timeout=CLI_TIMEOUT, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise RuntimeError(f"'{args[0]}' command-line tool is not installed")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"'{args[0]}' timed out")
    if proc.returncode != 0:
        lines = proc.stderr.strip().splitlines()
        raise RuntimeError((lines[-1] if lines else "command failed")[:200])
    try:
        return json.loads(proc.stdout) if proc.stdout.strip() else None
    except ValueError:
        raise RuntimeError("unexpected (non-JSON) output")


# ----------------------------------------------------------------------
# A normalised key record. Every provider's data is converted into this
# one shape, so the code that adds to the CBOM is written only once:
#   {"id", "name", "algo", "primitive", "bits", "material", "state",
#    "weak", "risks": [...], "props": {...}}
# ----------------------------------------------------------------------
def _rsa_ec_weakness(bits, family):
    if family == "RSA" and bits and bits < 2048:
        return "RSA key under 2048 bits is too small"
    return None


# ---------------------------- AWS -------------------------------------
def aws_key_record(meta, rotation_enabled):
    """Convert an AWS KMS `describe-key` result into a normalised record.
    rotation_enabled: True/False, or None when rotation doesn't apply."""
    spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or ""
    usage = meta.get("KeyUsage", "")
    risks, weak = [], None
    bits, material = None, "secret-key"

    if spec == "SYMMETRIC_DEFAULT":
        algo, primitive, bits = "AES-256-GCM", "ae", 256
    elif spec.startswith("HMAC_"):
        algo, primitive, bits = "HMAC-SHA-" + spec[5:], "mac", int(spec[5:])
    elif spec.startswith("RSA_"):
        bits = int(spec[4:])
        algo = f"RSA-{bits}"
        primitive = "signature" if usage == "SIGN_VERIFY" else "pke"
        material, weak = "private-key", _rsa_ec_weakness(bits, "RSA")
    elif spec.startswith("ECC_"):
        curve = spec[4:].replace("NIST_", "").replace("SECG_", "")
        algo = "Ed25519" if "EDWARDS25519" in curve else "EC-" + curve
        primitive = "key-agree" if usage == "KEY_AGREEMENT" else "signature"
        material = "private-key"
    else:
        algo, primitive, material = spec or "unknown", "unknown", "private-key"

    state = {"Enabled": "active", "Disabled": "suspended",
             "PendingDeletion": "deactivated", "PendingImport": "pre-activation",
             }.get(meta.get("KeyState"), None)
    if meta.get("KeyState") == "PendingDeletion":
        risks.append("Key is scheduled for deletion")
    if rotation_enabled is False:
        risks.append("Automatic key rotation is not enabled")
    props = {"key-spec": spec, "key-usage": usage,
             "managed-by": meta.get("KeyManager", ""),
             "key-origin": meta.get("Origin", "")}
    return {"id": meta.get("KeyId", ""), "name": f"AWS KMS key {meta.get('KeyId', '')[:8]}",
            "algo": algo, "primitive": primitive, "bits": bits,
            "material": material, "state": state, "weak": weak,
            "risks": risks, "props": props}


def collect_aws(name, account):
    out = {"keys": [], "certs": [], "errors": [], "ok": 0}
    profile = ["--profile", _safe(account["profile"], "profile")] if account.get("profile") else []
    for region in account.get("regions", []):
        region = _safe(region, "region")
        common = ["--region", region, "--output", "json"] + profile
        label = f"{name} (aws:{region})"
        try:
            # --- KMS keys ---
            listing = run_cli(["aws", "kms", "list-keys"] + common) or {}
            for item in listing.get("Keys", [])[:MAX_ITEMS]:
                key_id = _safe(item["KeyId"], "key id")
                meta = run_cli(["aws", "kms", "describe-key", "--key-id", key_id]
                               + common)["KeyMetadata"]
                rotation = None
                # Rotation status only applies to enabled, customer-managed,
                # symmetric keys that AWS itself generated.
                if (meta.get("KeyManager") == "CUSTOMER"
                        and meta.get("KeySpec") == "SYMMETRIC_DEFAULT"
                        and meta.get("Origin") == "AWS_KMS"
                        and meta.get("KeyState") == "Enabled"):
                    status = run_cli(["aws", "kms", "get-key-rotation-status",
                                      "--key-id", key_id] + common) or {}
                    rotation = bool(status.get("KeyRotationEnabled"))
                record = aws_key_record(meta, rotation)
                record["location"] = label
                out["keys"].append(record)
            # --- ACM certificates (public data only) ---
            certs = run_cli(["aws", "acm", "list-certificates"] + common) or {}
            for item in certs.get("CertificateSummaryList", [])[:MAX_ITEMS]:
                arn = item.get("CertificateArn", "")
                if not ACM_ARN_RE.match(arn):
                    continue
                got = run_cli(["aws", "acm", "get-certificate",
                               "--certificate-arn", arn] + common) or {}
                pem = got.get("Certificate", "")
                try:
                    cert = x509.load_pem_x509_certificate(pem.encode())
                except ValueError:
                    continue
                out["certs"].append((label + " ACM", cert))
            out["ok"] += 1
        except (RuntimeError, ValueError, KeyError) as err:
            out["errors"].append(f"{region}: {err}")
    return out


# ---------------------------- Google Cloud ----------------------------
def gcp_algorithm(alg):
    """Translate a Cloud KMS algorithm name into
    (name, primitive, bits, weakness)."""
    if alg == "GOOGLE_SYMMETRIC_ENCRYPTION":
        return "AES-256-GCM", "ae", 256, None
    m = re.match(r"^RSA_(SIGN|DECRYPT)_(?:PKCS1|PSS|OAEP)_(\d+)_(SHA\d+)$", alg)
    if m:
        use, bits, digest = m.group(1), int(m.group(2)), m.group(3)
        # Only key SIZE is judged here. The digest (SHA-1) is a property of
        # this one key, not of "RSA-2048" in general, so gcp_key_record()
        # flags it on the key instead.
        weak = _rsa_ec_weakness(bits, "RSA")
        return f"RSA-{bits}", ("signature" if use == "SIGN" else "pke"), bits, weak
    m = re.match(r"^EC_SIGN_(\w+?)_SHA\d+$", alg)
    if m:
        curve = m.group(1)
        return ("Ed25519", "signature", 256, None) if curve == "ED25519" \
            else ("EC-" + curve, "signature", None, None)
    if alg == "EC_SIGN_ED25519":
        return "Ed25519", "signature", 256, None
    m = re.match(r"^HMAC_SHA(\d+)$", alg)
    if m:
        return "HMAC-SHA-" + m.group(1), "mac", int(m.group(1)), None
    return alg.lower().replace("_", "-") or "unknown", "unknown", None, None


def gcp_key_record(item):
    """Convert one `gcloud kms keys list` entry into a normalised record."""
    primary = item.get("primary") or {}
    template = item.get("versionTemplate") or {}
    alg = primary.get("algorithm") or template.get("algorithm") or ""
    algo, primitive, bits, weak = gcp_algorithm(alg)
    purpose = item.get("purpose", "")
    risks = []
    if alg.endswith("_SHA1"):
        risks.append("Key signs/decrypts with SHA-1, which is weakened")
    # Only symmetric keys can rotate automatically in Cloud KMS.
    if purpose == "ENCRYPT_DECRYPT" and not item.get("rotationPeriod"):
        risks.append("Automatic key rotation is not enabled")
    state = {"ENABLED": "active", "DISABLED": "suspended",
             "DESTROYED": "destroyed", "DESTROY_SCHEDULED": "deactivated",
             "PENDING_GENERATION": "pre-activation"}.get(primary.get("state"))
    key_name = item.get("name", "")
    material = "secret-key" if purpose in ("ENCRYPT_DECRYPT", "MAC") else "private-key"
    props = {"purpose": purpose, "kms-algorithm": alg,
             "protection-level": primary.get("protectionLevel") or template.get("protectionLevel", "")}
    if item.get("rotationPeriod"):
        props["rotation-period"] = item["rotationPeriod"]
    return {"id": key_name, "name": "GCP KMS key " + key_name.split("/")[-1],
            "algo": algo, "primitive": primitive, "bits": bits,
            "material": material, "state": state, "weak": weak,
            "risks": risks, "props": props}


def collect_gcp(name, account):
    out = {"keys": [], "certs": [], "errors": [], "ok": 0}
    project = _safe(account.get("project"), "project")
    for location in account.get("locations", ["global"]):
        location = _safe(location, "location")
        label = f"{name} (gcp:{project}/{location})"
        try:
            rings = run_cli(["gcloud", "kms", "keyrings", "list", "--location", location,
                             "--project", project, "--format=json"]) or []
            for ring in rings[:MAX_ITEMS]:
                ring_name = _safe(ring.get("name", "").split("/")[-1], "keyring")
                keys = run_cli(["gcloud", "kms", "keys", "list", "--keyring", ring_name,
                                "--location", location, "--project", project,
                                "--format=json"]) or []
                for item in keys[:MAX_ITEMS]:
                    record = gcp_key_record(item)
                    record["location"] = label
                    out["keys"].append(record)
            out["ok"] += 1
        except (RuntimeError, ValueError) as err:
            out["errors"].append(f"{location}: {err}")
    return out


# ---------------------------- Azure -----------------------------------
def _b64url_len(text):
    """Number of bytes in a Base64URL string (used to size an RSA modulus)."""
    padded = text + "=" * (-len(text) % 4)
    return len(base64.urlsafe_b64decode(padded))


def azure_key_record(vault, shown, has_rotation_policy):
    """Convert `az keyvault key show` output into a normalised record.
    has_rotation_policy: True/False, or None if it couldn't be determined."""
    key = shown.get("key", {})
    attrs = shown.get("attributes", {})
    kty = (key.get("kty") or "").upper().replace("-HSM", "")
    bits, weak, material = None, None, "private-key"
    if kty == "RSA":
        bits = _b64url_len(key.get("n", "")) * 8 if key.get("n") else None
        algo, primitive = (f"RSA-{bits}" if bits else "RSA"), "pke"
        weak = _rsa_ec_weakness(bits, "RSA")
    elif kty == "EC":
        algo, primitive = "EC-" + (key.get("crv") or "unknown"), "signature"
    elif kty == "OCT":
        algo, primitive, material = "AES", "block-cipher", "secret-key"
    else:
        algo, primitive = kty or "unknown", "unknown"
    risks = []
    if has_rotation_policy is False:
        risks.append("No automatic rotation policy")
    name = (shown.get("name")
            or (key.get("kid", "").rstrip("/").split("/")[-2:-1] or ["key"])[0])
    props = {"key-type": key.get("kty", ""), "vault": vault}
    if attrs.get("expires"):
        props["expires"] = attrs["expires"]
    return {"id": key.get("kid", name), "name": f"Azure Key Vault key {name}",
            "algo": algo, "primitive": primitive, "bits": bits,
            "material": material,
            "state": "active" if attrs.get("enabled", True) else "suspended",
            "weak": weak, "risks": risks, "props": props}


def collect_azure(name, account):
    out = {"keys": [], "certs": [], "errors": [], "ok": 0}
    sub = ["--subscription", _safe(account["subscription"], "subscription")] \
        if account.get("subscription") else []
    for vault in account.get("vaults", []):
        vault = _safe(vault, "vault")
        label = f"{name} (azure:{vault})"
        try:
            listing = run_cli(["az", "keyvault", "key", "list", "--vault-name", vault,
                               "--output", "json"] + sub) or []
            for item in listing[:MAX_ITEMS]:
                key_name = _safe(item.get("name") or item.get("kid", "").rstrip("/").split("/")[-1],
                                 "key name")
                shown = run_cli(["az", "keyvault", "key", "show", "--vault-name", vault,
                                 "--name", key_name, "--output", "json"] + sub) or {}
                shown.setdefault("name", key_name)
                try:
                    policy = run_cli(["az", "keyvault", "key", "rotation-policy", "show",
                                      "--vault-name", vault, "--name", key_name,
                                      "--output", "json"] + sub) or {}
                    has_policy = bool(policy.get("lifetimeActions"))
                except RuntimeError:
                    has_policy = None   # older CLI or missing permission
                record = azure_key_record(vault, shown, has_policy)
                record["location"] = label
                out["keys"].append(record)
            out["ok"] += 1
        except (RuntimeError, ValueError) as err:
            out["errors"].append(f"{vault}: {err}")
    return out


PROVIDERS = {"aws": collect_aws, "gcp": collect_gcp, "azure": collect_azure}


def collect_cloud(name, account):
    """Collect from one inventory entry. Returns a plain dict."""
    result = {"name": name, "host": account.get("provider"), "reachable": True,
              "error": None, "keys": [], "certs": [], "notes": []}
    collector = PROVIDERS.get(account.get("provider"))
    if collector is None:
        result.update(reachable=False,
                      error=f"unsupported provider (supported: {', '.join(PROVIDERS)})")
        return result
    try:
        data = collector(name, account)
    except (ValueError, KeyError) as err:       # bad inventory entry
        result.update(reachable=False, error=f"invalid inventory entry: {err}")
        return result
    result["keys"], result["certs"] = data["keys"], data["certs"]
    result["notes"] = data["errors"]            # per-region problems
    if data["errors"] and data["ok"] == 0:
        result.update(reachable=False, error="; ".join(data["errors"])[:300], notes=[])
    if data["ok"] and (len(data["keys"]) >= MAX_ITEMS):
        result["notes"].append(f"Results capped at {MAX_ITEMS} items per location.")
    return result


def add_cloud_result_to_cbom(builder, result):
    if not result["reachable"]:
        return
    for rec in result["keys"]:
        builder.add_managed_key(
            rec["location"], rec["id"], rec["name"], rec["algo"], rec["primitive"],
            rec["material"], bits=rec["bits"], state=rec["state"],
            algo_weak_reason=rec["weak"], risks=rec["risks"], properties=rec["props"])
    for location, cert in result["certs"]:
        builder.add_certificate_from_x509(cert, location=location)

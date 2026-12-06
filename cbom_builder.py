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
cbom_builder.py - turns crypto findings into a CycloneDX 1.6 CBOM document.

WHY THIS FILE EXISTS
--------------------
Every discovery method (TLS probing, source-code scanning, and later
authenticated device queries) finds *different kinds* of facts, but they all
need to end up in ONE standard format. This file is that "funnel":
each scanner calls a simple method here ("I found algorithm X",
"I found a certificate"), and this file produces the final JSON.

PYTHON CONCEPTS YOU'LL SEE HERE
-------------------------------
- A *class* is a bundle of data plus the functions that work on that data.
  `CbomBuilder` holds the list of components found so far.
- A *dict* (dictionary) is a set of key/value pairs, written {"key": value}.
  CycloneDX JSON maps directly onto Python dicts and lists.
- `self` means "this particular builder object".
"""

import datetime
import hashlib
import re
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# Name prefix for the custom properties we add. CycloneDX lets tools add their
# own "properties" as long as the names are namespaced like this.
PROP = "cbom-tool:"


def _slug(text):
    """Make a safe identifier: 'AES-256-GCM' -> 'aes-256-gcm'.
    Used to build the unique 'bom-ref' id each CycloneDX component needs."""
    # re.sub replaces every run of characters that are NOT a-z or 0-9 with "-".
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")


def _short_hash(text):
    """A short, stable fingerprint of some text (used for file-based ids)."""
    return hashlib.sha256(text.encode()).hexdigest()[:12]


# ----------------------------------------------------------------------
# Quantum readiness
# ----------------------------------------------------------------------
# CycloneDX 1.6 has a field, algorithmProperties.nistQuantumSecurityLevel,
# that records the NIST post-quantum security category (1 to 5) an
# algorithm meets. 0 means "meets none of them", i.e. a quantum computer
# running Shor's algorithm could break it. That is true of every public-key
# algorithm in wide use today: RSA, DSA, Diffie-Hellman and all elliptic
# curve schemes (ECDSA, ECDH, Ed25519, X25519 ...).
#
# We only set the field when we are sure. Symmetric ciphers and hashes are
# left alone: their category depends on key and output size, and getting
# that wrong would be worse than leaving it blank.

# Post-quantum and hybrid names, with the category their parameter set meets
# (FIPS 203 for ML-KEM, FIPS 204 for ML-DSA, FIPS 205 for SLH-DSA).
_PQC_LEVELS = [
    (r"ml-?kem-?1024|kyber-?1024", 5),
    (r"ml-?kem-?768|kyber-?768", 3),   # also matches hybrids like X25519MLKEM768
    (r"ml-?kem-?512|kyber-?512", 1),
    (r"ml-?dsa-?87|dilithium-?5", 5),
    (r"ml-?dsa-?65|dilithium-?3", 3),
    (r"ml-?dsa-?44|dilithium-?2", 2),
    (r"slh-?dsa.*256|sphincs.*256", 5),
    (r"slh-?dsa.*192|sphincs.*192", 3),
    (r"slh-?dsa.*128|sphincs.*128", 1),
]
# AES with the key size in the name. NIST IR 8547 (final, October 2026),
# Table 6, places AES-128 in category 1, AES-192 in category 3 and AES-256
# in category 5. Plain "AES" (no size) stays unmarked.
_AES_LEVELS = re.compile(r"(?i)(?<![a-z0-9])aes[-_]?(128|192|256)(?![0-9])")
_AES_CATEGORY = {"128": 1, "192": 3, "256": 5}

# Names that are post-quantum or hybrid but whose category we can't tell
# from the name alone (e.g. plain "ML-KEM"): never mark these as vulnerable.
_PQC_FAMILY = re.compile(r"(?i)ml-?kem|kyber|ml-?dsa|dilithium|slh-?dsa|sphincs|sntrup|falcon|fn-?dsa|hqc")
# Classical public-key algorithms that a quantum computer would break.
_QUANTUM_VULNERABLE = re.compile(
    r"(?i)rsa|\bdsa|ecdsa|ecdh|\becc?(?:[-_]|$)|ed25519|ed448|x25519|x448|"
    r"curve25519|curve448|diffie|\bdhe?\b|\bdh[-_ ]|ecc_nist|nistp\d|secp\d|brainpool")


def quantum_level(name):
    """Return the NIST quantum security category for an algorithm name,
    0 if it is quantum-vulnerable, or None if we can't be sure."""
    for pattern, level in _PQC_LEVELS:
        if re.search(pattern, name, re.IGNORECASE):
            return level
    if _PQC_FAMILY.search(name):
        return None
    if _QUANTUM_VULNERABLE.search(name):
        return 0
    aes = _AES_LEVELS.search(name)
    if aes:
        return _AES_CATEGORY[aes.group(1)]
    return None


class CbomBuilder:
    """Collects crypto assets and outputs a CycloneDX CBOM dictionary."""

    def __init__(self):
        # Keyed by bom-ref so the same algorithm found 100 times is stored once.
        self.components = {}
        # "A depends on B" relationships, e.g. a TLS protocol depends on AES.
        self.dependencies = {}
        # How many times each static-scan finding was seen (for evidence).
        self._occurrence_counts = {}

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _register(self, component):
        """Store a component unless one with the same bom-ref already exists."""
        ref = component["bom-ref"]
        if ref not in self.components:
            self.components[ref] = component
        return ref

    def link(self, parent_ref, child_ref):
        """Record that `parent_ref` uses/depends on `child_ref`."""
        # A set can't hold duplicates, so repeated links are harmless.
        self.dependencies.setdefault(parent_ref, set()).add(child_ref)

    @staticmethod
    def _risk_property(reason):
        """Build a custom property that flags a weakness in plain English."""
        return {"name": PROP + "risk", "value": reason}

    # ------------------------------------------------------------------
    # Algorithms
    # ------------------------------------------------------------------
    def add_algorithm(self, name, primitive, weak_reason=None, oid=None,
                      functions=None):
        """Add (or fetch) an algorithm component and return its bom-ref.

        primitive: CycloneDX category, one of: hash, block-cipher,
            stream-cipher, signature, pke (public-key encryption), mac, kdf,
            key-agree, kem, ae (authenticated encryption), drbg, other, unknown.
        weak_reason: if not None, a short explanation of why it is risky.
        """
        ref = "crypto/algorithm/" + _slug(name)
        algo_props = {"primitive": primitive}
        if functions:
            algo_props["cryptoFunctions"] = functions
        # Record post-quantum readiness when we can tell (see quantum_level).
        q_level = quantum_level(name)
        if q_level is not None:
            algo_props["nistQuantumSecurityLevel"] = q_level
        crypto_props = {"assetType": "algorithm",
                        "algorithmProperties": algo_props}
        if oid:
            crypto_props["oid"] = oid
        component = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": crypto_props,
        }
        properties = []
        if weak_reason:
            properties.append(self._risk_property(weak_reason))
        if q_level == 0:
            # Kept separate from "risk": these are fine today, but must be
            # replaced before large quantum computers arrive.
            properties.append({"name": PROP + "quantum-vulnerable", "value": "true"})
        if properties:
            component["properties"] = properties
        return self._register(component)

    # ------------------------------------------------------------------
    # Certificates
    # ------------------------------------------------------------------
    @staticmethod
    def describe_public_key(public_key):
        """Look at a public key object and return
        (display_name, primitive, size_in_bits, weak_reason_or_None)."""
        # isinstance(x, T) asks "is x a T?" - this is how we tell key types apart.
        if isinstance(public_key, rsa.RSAPublicKey):
            bits = public_key.key_size
            weak = "RSA key under 2048 bits is too small" if bits < 2048 else None
            return f"RSA-{bits}", "pke", bits, weak
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            bits = public_key.curve.key_size
            weak = "Elliptic curve under 224 bits is too small" if bits < 224 else None
            return f"EC-{public_key.curve.name}", "signature", bits, weak
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            return "Ed25519", "signature", 256, None
        if isinstance(public_key, ed448.Ed448PublicKey):
            return "Ed448", "signature", 456, None
        if isinstance(public_key, dsa.DSAPublicKey):
            bits = public_key.key_size
            return f"DSA-{bits}", "signature", bits, "DSA is deprecated"
        return "unknown-public-key", "unknown", None, None

    @staticmethod
    def _cert_rsa_primitive(cert):
        """An RSA key can sign or encrypt, so its CycloneDX primitive depends
        on how the certificate says it may be used. Most RSA certificates
        today are used for signatures (TLS 1.3 and ECDHE handshakes, code
        signing), so we call it "signature" unless the certificate's
        KeyUsage extension allows encryption only (keyEncipherment or
        dataEncipherment, without digitalSignature)."""
        try:
            usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            return "signature"
        if usage.digital_signature:
            return "signature"
        if usage.key_encipherment or usage.data_encipherment:
            return "pke"
        return "signature"

    @staticmethod
    def _is_ca(cert):
        """True if the certificate says it is a certificate authority."""
        try:
            return cert.extensions.get_extension_for_class(
                x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            return False

    def add_certificate_from_x509(self, cert, location=None):
        """Add an X.509 certificate plus its signature algorithm and public
        key as linked components. Returns the certificate's bom-ref.

        cert: a `cryptography` x509.Certificate object.
        location: where we found it (e.g. 'example.com:443' or a file path).
        """
        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
        cert_ref = "crypto/certificate/" + fingerprint[:32]

        # --- The algorithm the CA used to sign this certificate ---
        oid = cert.signature_algorithm_oid
        # `_name` is a friendly name like 'sha256WithRSAEncryption'. It starts
        # with an underscore because the library considers it semi-private,
        # so we fall back to the numeric OID if it is ever missing.
        sig_name = getattr(oid, "_name", None) or oid.dotted_string
        sig_weak = None
        lowered = sig_name.lower()
        if "md5" in lowered or "sha1" in lowered:
            sig_weak = "Certificate signed with a broken hash (MD5/SHA-1)"
        sig_ref = self.add_algorithm(sig_name, "signature", sig_weak,
                                     oid=oid.dotted_string)

        # --- The certificate's public key ---
        key_name, key_primitive, key_bits, key_weak = \
            self.describe_public_key(cert.public_key())
        if key_primitive == "pke":
            key_primitive = self._cert_rsa_primitive(cert)
        key_algo_ref = self.add_algorithm(key_name, key_primitive, key_weak)
        key_ref = "crypto/key/" + fingerprint[:32] + "-public"
        key_component = {
            "type": "cryptographic-asset",
            "bom-ref": key_ref,
            "name": f"public key of certificate {fingerprint[:8]}",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": "public-key",
                    "algorithmRef": key_algo_ref,
                },
            },
        }
        if key_bits:
            key_component["cryptoProperties"][
                "relatedCryptoMaterialProperties"]["size"] = key_bits
        self._register(key_component)

        # --- The certificate itself ---
        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        properties = [
            {"name": PROP + "sha256-fingerprint", "value": fingerprint},
            {"name": PROP + "serial-number", "value": format(cert.serial_number, "x")},
        ]
        if location:
            properties.append({"name": PROP + "found-at", "value": location})
        if not_after < now:
            properties.append(self._risk_property("Certificate has expired"))
        if cert.subject == cert.issuer:
            properties.append({"name": PROP + "self-signed", "value": "true"})
        if self._is_ca(cert):
            properties.append({"name": PROP + "ca", "value": "true"})
            if key_name == "EC-secp256r1":
                # Chrome security blog, "Keeping HTTPS Connections Safe in
                # Chrome", 3 Dec 2026. The key is not weak today; it is flagged
                # because sites chaining to it need a new certificate first.
                properties.append(self._risk_property(
                    "CA key is ECDSA P-256: Chrome intends to stop trusting "
                    "these CA keys as of 15 March 2027"))

        iso = "%Y-%m-%dT%H:%M:%SZ"
        self._register({
            "type": "cryptographic-asset",
            "bom-ref": cert_ref,
            "name": cert.subject.rfc4514_string() or f"certificate {fingerprint[:8]}",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": cert.subject.rfc4514_string(),
                    "issuerName": cert.issuer.rfc4514_string(),
                    "notValidBefore": not_before.strftime(iso),
                    "notValidAfter": not_after.strftime(iso),
                    "signatureAlgorithmRef": sig_ref,
                    "subjectPublicKeyRef": key_ref,
                    "certificateFormat": "X.509",
                },
            },
            "properties": properties,
        })
        self.link(cert_ref, sig_ref)
        self.link(cert_ref, key_ref)
        self.link(key_ref, key_algo_ref)
        return cert_ref

    # ------------------------------------------------------------------
    # Protocols (TLS, SSH, IPsec ...)
    # ------------------------------------------------------------------
    def add_protocol(self, proto_type, version, name, cipher_suites,
                     weak_reason=None, location=None, extra_properties=None):
        """Add a protocol component (e.g. TLS 1.2 on a host).

        cipher_suites: list of dicts like
            {"name": "ECDHE-RSA-AES128-GCM-SHA256", "algorithms": [bom-refs]}
        Returns the protocol's bom-ref.
        """
        ref = "crypto/protocol/" + _slug(name)
        properties = []
        if weak_reason:
            properties.append(self._risk_property(weak_reason))
        if location:
            properties.append({"name": PROP + "found-at", "value": location})
        # Extra facts such as FIPS mode or OS version, as {name: value} pairs.
        for key, value in (extra_properties or {}).items():
            properties.append({"name": PROP + key, "value": str(value)})
        component = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": proto_type,
                    "cipherSuites": cipher_suites,
                },
            },
        }
        if version:  # some protocols (e.g. Windows SChannel) have no single version
            component["cryptoProperties"]["protocolProperties"]["version"] = version
        if properties:
            component["properties"] = properties
        self._register(component)
        # Record dependencies on every algorithm used by any cipher suite.
        for suite in cipher_suites:
            for algo_ref in suite.get("algorithms", []):
                self.link(ref, algo_ref)
        return ref

    # ------------------------------------------------------------------
    # Static-analysis findings
    # ------------------------------------------------------------------
    MAX_EVIDENCE = 50  # keep the output file from growing without limit

    def add_static_finding(self, name, primitive, weak_reason, location, line):
        """Record 'algorithm X is referenced in file F at line N'.
        CycloneDX stores this as `evidence.occurrences` on the algorithm."""
        ref = self.add_algorithm(name, primitive, weak_reason)
        component = self.components[ref]
        count = self._occurrence_counts.get(ref, 0) + 1
        self._occurrence_counts[ref] = count
        occurrences = component.setdefault("evidence", {}).setdefault(
            "occurrences", [])
        if len(occurrences) < self.MAX_EVIDENCE:
            occurrences.append({"location": location, "line": line})
        # Keep a running total, replacing any earlier copy of the property.
        props = [p for p in component.get("properties", [])
                 if p["name"] != PROP + "reference-count"]
        props.append({"name": PROP + "reference-count", "value": str(count)})
        component["properties"] = props
        return ref

    def add_host_key(self, location, key_type, bits, fingerprint):
        """Record a server's public host key (e.g. an SSH host key).
        key_type is the OpenSSH label: RSA, ECDSA, ED25519 or DSA."""
        key_type = key_type.upper()
        if key_type == "RSA":
            # SSH host keys only ever sign (to prove the server's identity).
            name, primitive = f"RSA-{bits}", "signature"
            weak = "RSA key under 2048 bits is too small" if bits < 2048 else None
        elif key_type == "ED25519":
            name, primitive, weak = "Ed25519", "signature", None
        elif key_type == "ECDSA":
            name, primitive, weak = f"ECDSA-{bits}", "signature", None
        elif key_type == "DSA":
            name, primitive, weak = f"DSA-{bits}", "signature", "DSA is deprecated"
        else:
            name, primitive, weak = f"{key_type}-{bits}", "unknown", None
        algo_ref = self.add_algorithm(name, primitive, weak)
        ref = "crypto/key/ssh-" + _short_hash(location + fingerprint)
        self._register({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"SSH host key ({name}) on {location}",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {
                    "type": "public-key", "algorithmRef": algo_ref, "size": bits},
            },
            "properties": [
                {"name": PROP + "found-at", "value": location},
                {"name": PROP + "fingerprint", "value": fingerprint},
            ],
        })
        self.link(ref, algo_ref)
        return ref

    def add_managed_key(self, location, key_id, name, algo_name, primitive,
                        material_type, bits=None, state=None,
                        algo_weak_reason=None, risks=(), properties=None):
        """Record a key held by a service (cloud KMS, BitLocker ...).
        We record METADATA only - algorithm, size, state, rotation. Key
        material is never retrieved (managed services don't allow it anyway).

        material_type: 'secret-key' (symmetric) or 'private-key' / 'public-key'.
        state: CycloneDX lifecycle word - active, suspended, deactivated ...
        risks: list of plain-English problems with THIS key (e.g. no rotation).
        properties: extra {name: value} facts."""
        algo_ref = self.add_algorithm(algo_name, primitive, algo_weak_reason)
        ref = "crypto/key/managed-" + _short_hash(location + key_id)
        material = {"type": material_type, "algorithmRef": algo_ref}
        if bits:
            material["size"] = bits
        if state:
            material["state"] = state
        props = [{"name": PROP + "found-at", "value": location}]
        props += [{"name": PROP + k, "value": str(v)}
                  for k, v in (properties or {}).items()]
        props += [self._risk_property(r) for r in risks]
        self._register({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": material,
            },
            "properties": props,
        })
        self.link(ref, algo_ref)
        return ref

    def add_private_key_file(self, location):
        """Note that a private key file exists. We NEVER read the key itself -
        only its presence and location are recorded."""
        ref = "crypto/key/file-" + _short_hash(location)
        self._register({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": "private key file",
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": "private-key"},
            },
            "properties": [
                {"name": PROP + "found-at", "value": location},
                self._risk_property("Private key stored as a file on disk"),
            ],
        })
        return ref

    # ------------------------------------------------------------------
    # Output
    # ------------------------------------------------------------------
    def build(self):
        """Assemble and return the complete CycloneDX document (a dict)."""
        known = self.components
        dependencies = [
            # Only keep links whose both ends exist in the document.
            {"ref": parent,
             "dependsOn": sorted(c for c in children if c in known)}
            for parent, children in sorted(self.dependencies.items())
            if parent in known
        ]
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
            "version": 1,
            "metadata": {
                "timestamp": datetime.datetime.now(datetime.timezone.utc)
                .strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tools": {"components": [{
                    "type": "application", "name": "cbom-tool",
                    "version": "0.1.0"}]},
            },
            "components": [known[r] for r in sorted(known)],
            "dependencies": dependencies,
        }

    def summary(self):
        """Quick human-friendly counts (used by the API and command line)."""
        by_type = {}
        risky = 0
        quantum_vulnerable = 0
        for comp in self.components.values():
            asset_type = comp["cryptoProperties"]["assetType"]
            by_type[asset_type] = by_type.get(asset_type, 0) + 1
            if any(p["name"] == PROP + "risk" for p in comp.get("properties", [])):
                risky += 1
            if any(p["name"] == PROP + "quantum-vulnerable"
                   for p in comp.get("properties", [])):
                quantum_vulnerable += 1
        return {"components": len(self.components),
                "by_asset_type": by_type,
                "flagged_as_risky": risky,
                "quantum_vulnerable_algorithms": quantum_vulnerable}

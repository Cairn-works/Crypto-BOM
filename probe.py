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
probe.py - DISCOVERY MODE 2: active probing of TLS services.

WHAT IT DOES
------------
Connects to a host:port and asks "which TLS versions and cipher suites will
you actually accept?" by attempting many handshakes. This shows what a server
REALLY does, which can differ from what its config file says.

IMPORTANT: this only ever performs TLS handshakes (like a browser does). It
sends no application data and tries no passwords or exploits. Even so, only
probe systems you own or are authorized to test. The API enforces an
allowlist for this reason (see security.py).

LIMITATION: Python's built-in `ssl` module can't restrict TLS 1.3 cipher
suites, so for TLS 1.3 we record only the suite the server picks.
"""

import socket
import ssl

from cryptography import x509

# Versions to test, newest first. TLS 1.0/1.1 are included on purpose,
# because finding servers that still accept them is a key goal.
TLS_VERSIONS = [
    ("TLSv1.3", "1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", "1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.1", "1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.0", "1.0", ssl.TLSVersion.TLSv1),
]

# Ciphers that belong to the old TLS 1.0/1.1 generation.
OLD_CIPHER_PROTOCOLS = {"SSLv3", "TLSv1", "TLSv1.0"}


def _new_context(version, cipher_string):
    """Build a client-side TLS configuration locked to ONE protocol version.

    We turn certificate verification OFF here. That sounds alarming, but we
    are not trusting the server - we are *inventorying* it, including servers
    with expired or self-signed certificates, which we want to record, not
    refuse to talk to."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = version
    ctx.maximum_version = version
    if version != ssl.TLSVersion.TLSv1_3:
        # "@SECLEVEL=0" tells OpenSSL to allow old/weak algorithms so we can
        # test whether the *server* still offers them.
        ctx.set_ciphers(f"{cipher_string}:@SECLEVEL=0")
    return ctx


def _chain_der(tls):
    """The certificates the server sent (leaf first), as DER bytes.
    Python 3.13 added get_unverified_chain(); on older versions we get only
    the leaf, so the issuing CA can't be inventoried from a probe."""
    getter = getattr(tls, "get_unverified_chain", None)
    if getter is None:
        return []
    try:
        return [c for c in (getter() or []) if isinstance(c, bytes)]
    except (ssl.SSLError, ValueError):
        return []


def _handshake(host, port, version, cipher_string, timeout):
    """Try ONE handshake. Returns (status, details) where status is:
       'accepted'    - server completed the handshake
       'rejected'    - server refused this version/cipher
       'untestable'  - THIS computer's OpenSSL can't speak that version
       'unreachable' - couldn't connect at all (details = error text)"""
    try:
        ctx = _new_context(version, cipher_string)
    except (ssl.SSLError, ValueError):
        return "untestable", None

    # Step 1: plain TCP connection. Failure here means host/port is down.
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError as err:
        return "unreachable", str(err)

    # Step 2: TLS handshake on top of that connection.
    try:
        with raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return "accepted", {
                    "version": tls.version(),
                    "cipher": tls.cipher()[0],  # (name, protocol, bits)
                    "cert_der": tls.getpeercert(binary_form=True),
                    "chain_der": _chain_der(tls),
                }
    except ssl.SSLError as err:
        if "NO_PROTOCOLS_AVAILABLE" in str(err):
            return "untestable", None
        return "rejected", None
    except OSError:
        # Some servers reject by simply dropping the connection.
        return "rejected", None


def _cipher_catalog():
    """Ask OpenSSL for every cipher it knows. Returns {name: info-dict}."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    return {c["name"]: c for c in ctx.get_ciphers()}


def probe_host(host, port, enumerate_ciphers=True, timeout=5.0):
    """Probe one host:port. Returns a plain dict describing what was found."""
    result = {"host": host, "port": port, "reachable": True, "error": None,
              "versions": {}, "ciphers": {}, "cert_der": None, "chain_der": [],
              "notes": []}
    catalog = _cipher_catalog()

    for label, _short, version in TLS_VERSIONS:
        status, details = _handshake(host, port, version, "ALL", timeout)
        if status == "unreachable":
            result.update(reachable=False, error=details)
            return result  # no point trying further versions
        result["versions"][label] = status
        if status != "accepted":
            continue

        # Keep the certificate from the newest accepted version.
        if result["cert_der"] is None:
            result["cert_der"] = details["cert_der"]
            result["chain_der"] = details.get("chain_der") or []
        found = {details["cipher"]}

        # For TLS 1.2 and older, try each cipher individually to learn the
        # full list the server accepts.
        if enumerate_ciphers and version != ssl.TLSVersion.TLSv1_3:
            for name, info in catalog.items():
                if info["protocol"] == "TLSv1.3" or name in found:
                    continue
                # TLS 1.0/1.1 can't use the newer TLS 1.2-only ciphers.
                if (version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1)
                        and info["protocol"] not in OLD_CIPHER_PROTOCOLS):
                    continue
                st, det = _handshake(host, port, version, name, timeout)
                if st == "accepted":
                    found.add(det["cipher"])
        elif version == ssl.TLSVersion.TLSv1_3:
            result["notes"].append(
                "TLS 1.3: only the server's preferred suite was recorded "
                "(Python cannot restrict TLS 1.3 suites).")
        result["ciphers"][label] = sorted(found)

    if all(s == "untestable" for s in result["versions"].values()):
        result["notes"].append("This computer's OpenSSL could not test any version.")
    return result


# ----------------------------------------------------------------------
# Turning raw probe results into CBOM components
# ----------------------------------------------------------------------
def _format_name(text):
    """'aes-256-gcm' -> 'AES-256-GCM'."""
    return text.upper()


def _algorithms_for_cipher(builder, info):
    """Break a cipher suite into its building blocks (key exchange,
    authentication, encryption, hash) and register each as an algorithm.
    `info` is one entry from OpenSSL's cipher catalog. Returns bom-refs."""
    refs = []

    # --- Key exchange: how the two sides agree on a secret key ---
    kea = (info.get("kea") or "").replace("kx-", "")
    if kea == "ecdhe":
        refs.append(builder.add_algorithm("ECDHE", "key-agree"))
    elif kea == "dhe":
        refs.append(builder.add_algorithm("DHE", "key-agree"))
    elif kea == "rsa":
        refs.append(builder.add_algorithm(
            "RSA-key-exchange", "pke",
            "RSA key exchange has no forward secrecy"))
    elif kea in ("ecdh", "dh"):
        refs.append(builder.add_algorithm(
            kea.upper() + "-static", "key-agree",
            "Static key agreement has no forward secrecy"))

    # --- Authentication: how the server proves who it is ---
    auth = (info.get("auth") or "").replace("auth-", "")
    if auth == "rsa":
        refs.append(builder.add_algorithm("RSA-signature", "signature"))
    elif auth == "ecdsa":
        refs.append(builder.add_algorithm("ECDSA", "signature"))
    elif auth == "null":
        refs.append(builder.add_algorithm(
            "no-authentication", "other", "Anonymous cipher: no server authentication"))

    # --- Bulk encryption: protects the actual data ---
    sym = (info.get("symmetric") or "").lower()
    if sym:
        weak = None
        if "rc4" in sym:
            weak, prim = "RC4 is broken", "stream-cipher"
        elif "3des" in sym or "des-ede3" in sym:
            weak, prim = "3DES is deprecated (Sweet32 attack)", "block-cipher"
        elif sym.startswith("des") or "rc2" in sym or "idea" in sym:
            weak, prim = "Obsolete cipher", "block-cipher"
        elif "null" in sym:
            weak, prim = "No encryption at all", "other"
        elif any(m in sym for m in ("gcm", "ccm", "poly1305")):
            prim = "ae"  # authenticated encryption
        elif "chacha" in sym:
            prim = "stream-cipher"
        else:
            prim = "block-cipher"
        refs.append(builder.add_algorithm(_format_name(sym), prim, weak))

    # --- Hash / integrity ---
    digest = (info.get("digest") or "").lower()
    if digest == "sha1":
        refs.append(builder.add_algorithm("SHA-1", "hash", "SHA-1 is weakened"))
    elif digest == "md5":
        refs.append(builder.add_algorithm("MD5", "hash", "MD5 is broken"))
    elif digest.startswith("sha"):
        refs.append(builder.add_algorithm("SHA-" + digest[3:], "hash"))
    return refs


def add_probe_result_to_cbom(builder, result):
    """Add everything learned from one probe_host() result to the builder."""
    if not result["reachable"]:
        return  # nothing to record for an unreachable host
    catalog = _cipher_catalog()
    location = f"{result['host']}:{result['port']}"

    # Certificate first, so protocols can link to it.
    cert_ref = None
    if result["cert_der"]:
        cert = x509.load_der_x509_certificate(result["cert_der"])
        cert_ref = builder.add_certificate_from_x509(cert, location=location)
        # The rest of the chain the server sent: intermediates (and sometimes
        # the root). Needed to see what kind of key the issuing CA uses.
        for der in result.get("chain_der", [])[1:]:
            ca = x509.load_der_x509_certificate(der)
            ca_ref = builder.add_certificate_from_x509(
                ca, location=location + " (chain)")
            builder.link(cert_ref, ca_ref)

    for label, short, _v in TLS_VERSIONS:
        if result["versions"].get(label) != "accepted":
            continue
        suites = []
        for cipher_name in result["ciphers"].get(label, []):
            info = catalog.get(cipher_name, {})
            suites.append({
                "name": cipher_name,
                "algorithms": _algorithms_for_cipher(builder, info),
            })
        weak = None
        if short in ("1.0", "1.1"):
            weak = f"TLS {short} is deprecated (RFC 8996)"
        proto_ref = builder.add_protocol(
            "tls", short, f"TLS {short} on {location}", suites,
            weak_reason=weak, location=location)
        if cert_ref:
            builder.link(proto_ref, cert_ref)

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
static_scan.py - DISCOVERY MODE 3: static analysis of files on disk.

WHAT IT DOES
------------
Walks through a folder and looks for:
  1. Mentions of crypto algorithms in source/config files (e.g. "md5",
     "AES/ECB", "RSA"), using regular expressions ("regex" = a text pattern).
  2. Certificate files (.pem/.crt/.cer/.der) - parsed fully.
  3. Private key files - we record that they EXIST and where, but we never
     read or copy the key material.

LIMITATION: pattern matching finds *mentions*, not proof of use. A comment
that says "don't use MD5" will still match. Treat results as leads to review.
"""

import os
import re

from cryptography import x509

# ----------------------------------------------------------------------
# The rule table. Each rule is:
#   (display name, CycloneDX primitive, weakness note or None, regex)
# `(?i)` makes a pattern case-insensitive. `\b` means "word boundary", so
# `\bmd5` matches "md5" at the start of a word. `(?![0-9])` means "not
# followed by a digit", which lets "SHA256withRSA" match SHA-256 but
# stops "SHA2560" from matching.
# ----------------------------------------------------------------------
RULES = [
    # --- Broken or deprecated: these get flagged ---
    ("MD5", "hash", "MD5 is broken", r"(?i)\bmd5(?![0-9]|sum)"),
    ("SHA-1", "hash", "SHA-1 is weakened", r"(?i)\bsha-?1(?![0-9])"),
    ("DES", "block-cipher", "DES is broken", r"\bDES(?:ede)?\b"),
    ("3DES", "block-cipher", "3DES is deprecated", r"(?i)\b3des\b|triple-?des|des-?ede3"),
    ("RC4", "stream-cipher", "RC4 is broken", r"(?i)\brc4\b|\barcfour\b"),
    ("Blowfish", "block-cipher", "Blowfish has a small block size", r"(?i)\bblowfish\b"),
    ("AES-ECB-mode", "block-cipher", "ECB mode leaks data patterns",
     r"(?i)aes[-_/]?(?:128|192|256)?[-_/]ecb|\bMODE_ECB\b"),
    ("DSA", "signature", "DSA is deprecated", r"\bDSA\b"),
    ("SSLv3", "other", "SSLv3 is broken", r"(?i)\bsslv?3\b"),
    ("TLS-1.0/1.1", "other", "TLS 1.0/1.1 are deprecated",
     r"(?i)\btlsv?1(?:\.0|\.1)?\b|tls_?1_[01]\b"),
    # --- Fine algorithms: inventoried, not flagged ---
    ("AES", "block-cipher", None, r"(?i)\baes[-_]?(?:128|192|256)?\b"),
    ("ChaCha20", "stream-cipher", None, r"(?i)\bchacha20\b"),
    ("RSA", "pke", None, r"(?i)\brsa\b|with-?rsa"),
    ("ECDSA", "signature", None, r"(?i)\becdsa\b|with-?ecdsa"),
    ("ECDH", "key-agree", None, r"(?i)\becdh\b"),
    ("Ed25519", "signature", None, r"(?i)\bed25519\b"),
    ("SHA-256", "hash", None, r"(?i)\bsha-?256(?![0-9])"),
    ("SHA-384", "hash", None, r"(?i)\bsha-?384(?![0-9])"),
    ("SHA-512", "hash", None, r"(?i)\bsha-?512(?![0-9])"),
    ("SHA-3", "hash", None, r"(?i)\bsha-?3\b"),
    ("HMAC", "mac", None, r"(?i)\bhmac\b"),
    ("PBKDF2", "kdf", None, r"(?i)\bpbkdf2\b"),
    ("bcrypt", "kdf", None, r"(?i)\bbcrypt\b"),
    ("scrypt", "kdf", None, r"(?i)\bscrypt\b"),
    ("Argon2", "kdf", None, r"(?i)\bargon2(?:id|i|d)?\b"),
    # --- Post-quantum: good to know where you already have these ---
    ("ML-KEM", "kem", None, r"(?i)\bml-?kem\b|\bkyber\b"),
    ("ML-DSA", "signature", None, r"(?i)\bml-?dsa\b|\bdilithium\b"),
    ("SLH-DSA", "signature", None, r"(?i)\bslh-?dsa\b|\bsphincs\+?"),
    ("X25519MLKEM768", "kem", None, r"(?i)\bx25519-?mlkem-?768\b|\bmlkem768x25519\b"),
]

# Compile each regex once up front (faster than re-reading it per line).
COMPILED_RULES = [(n, p, w, re.compile(rx)) for n, p, w, rx in RULES]

# File types we read as text. Everything else is skipped.
TEXT_EXTENSIONS = {
    ".py", ".java", ".js", ".ts", ".go", ".c", ".h", ".cpp", ".cs", ".rb",
    ".php", ".rs", ".kt", ".swift", ".sh", ".conf", ".cfg", ".ini", ".yaml",
    ".yml", ".json", ".xml", ".properties", ".toml", ".tf", ".gradle",
}
CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".der"}
KEY_EXTENSIONS = {".key", ".pem"}

# Folders full of third-party or generated code we don't want to scan.
SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", ".tox"}

MAX_FILE_BYTES = 1_000_000  # skip files over ~1 MB


def _scan_text_file(builder, path, rel_path):
    """Check every line of one text file against every rule."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            # enumerate(..., start=1) gives us line numbers starting at 1.
            for line_no, line in enumerate(handle, start=1):
                for name, primitive, weak, regex in COMPILED_RULES:
                    if regex.search(line):
                        builder.add_static_finding(
                            name, primitive, weak, rel_path, line_no)
    except OSError:
        pass  # unreadable file: skip quietly


def _scan_cert_file(builder, path, rel_path):
    """Parse a certificate file (PEM may hold several; DER holds one)."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return
    certs = []
    try:
        if b"BEGIN CERTIFICATE" in data:
            certs = x509.load_pem_x509_certificates(data)
        elif os.path.splitext(path)[1].lower() in (".der", ".cer", ".crt"):
            certs = [x509.load_der_x509_certificate(data)]
    except ValueError:
        return  # not a valid certificate; ignore
    for cert in certs:
        builder.add_certificate_from_x509(cert, location=rel_path)


def _has_private_key(path):
    """True if the file contains a PEM private-key header. We only check for
    the header text - the key itself is never parsed or stored."""
    try:
        with open(path, "rb") as handle:
            return b"PRIVATE KEY-----" in handle.read(MAX_FILE_BYTES)
    except OSError:
        return False


def scan_directory(builder, root):
    """Scan everything under `root` and add findings to `builder`.
    Returns a small stats dict."""
    root = os.path.realpath(root)
    stats = {"files_scanned": 0, "files_skipped": 0}

    # os.walk visits every folder under root. By default it does NOT follow
    # symlinks into other folders, which keeps us from wandering outside root.
    for folder, subdirs, files in os.walk(root):
        # Editing `subdirs` in place tells os.walk which folders to skip.
        subdirs[:] = [d for d in subdirs if d not in SKIP_DIRS]
        for filename in files:
            path = os.path.join(folder, filename)
            # Report paths relative to the scan root so we don't leak the
            # full directory layout of the machine.
            rel_path = os.path.relpath(path, root)
            if os.path.islink(path):
                stats["files_skipped"] += 1
                continue
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    stats["files_skipped"] += 1
                    continue
            except OSError:
                continue
            ext = os.path.splitext(filename)[1].lower()
            handled = False
            if ext in CERT_EXTENSIONS:
                _scan_cert_file(builder, path, rel_path)
                handled = True
            if ext in KEY_EXTENSIONS and _has_private_key(path):
                builder.add_private_key_file(rel_path)
                handled = True
            if ext in TEXT_EXTENSIONS:
                _scan_text_file(builder, path, rel_path)
                handled = True
            stats["files_scanned" if handled else "files_skipped"] += 1
    return stats

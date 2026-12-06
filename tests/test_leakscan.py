"""Tests for tools/leakscan.py and the S-01 hooks and workflows.

Every fixture is generated here, at test time, inside a temporary directory
that is removed afterwards; no key material is ever written into the
repository.  This file is scanned by the tool it tests, so every string the
scanner refuses is assembled from fragments, and no variable is named after a
JWK private member.

No network access: certificates, CRLs, key stores and keys are all made
locally with the `cryptography` package, and git runs against throwaway
repositories and a local bare remote.
"""

from __future__ import annotations

import base64
import bz2
import contextlib
import datetime as dt
import gzip
import hashlib
import http.server
import importlib.util
import io
import json
import lzma
import os
import random
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from unittest import mock

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parents[1]
# LEAKSCAN_UNDER_TEST runs the suite against another copy of the scanner (an
# older revision, or a mutant), to show which tests it fails.
TOOL = Path(os.environ.get("LEAKSCAN_UNDER_TEST") or REPO_ROOT / "tools" / "leakscan.py")
HOOKS = REPO_ROOT / ".githooks"
CHECK_HOOKS = REPO_ROOT / "tools" / "check-hooks.sh"
PINNED_GITLEAKS = re.search(
    r'^GITLEAKS_VERSION="([^"]+)"', (REPO_ROOT / "tools" / "ci" / "install-gitleaks.sh").read_text(), re.M
).group(1)

_spec = importlib.util.spec_from_file_location("leakscan_under_test", TOOL)
leakscan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(leakscan)

# Fragments, so this file stays clean under its own rules.
SECRET_WORD = "pass" + "word"
MEMBER_D = "d"
MEMBER_P = "p"
MEMBER_K = "k"
KTY = "kty"

# A 1x1 baseline JPEG, base64.  Data, not a fixture file.
JPEG_1X1 = base64.b64decode(
    "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0a"
    "HBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAA"
    "AAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AKp//2Q=="
)

NOW = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)

# git must not pick up the developer's global configuration (signing, hooks).
GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "leakscan test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "leakscan test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "PYTHONDONTWRITEBYTECODE": "1",
    "LEAKSCAN_PYTHON": sys.executable,
}
GIT_ENV.pop("GITLEAKS", None)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def b64url_int(value: int) -> str:
    return b64url(value.to_bytes((value.bit_length() + 7) // 8 or 1, "big"))


def make_cert(key, *, ca=False):
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lorem Ipsum Demo (TEST ONLY)"),
            x509.NameAttribute(NameOID.COMMON_NAME, "TEST ONLY leakscan fixture"),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(key, hashes.SHA256())


def make_crl(ca_key, ca_cert, entries=1):
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(NOW)
        .next_update(NOW + dt.timedelta(days=90))
    )
    for serial in range(1, entries + 1):
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(NOW).build()
        )
    return builder.sign(ca_key, hashes.SHA256())


def png_chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def make_png(*, extra=b"", trailing=b"") -> bytes:
    header = png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
    pixels = png_chunk(b"IDAT", zlib.compress(b"\x00\x80"))
    return b"\x89PNG\r\n\x1a\n" + header + extra + pixels + png_chunk(b"IEND", b"") + trailing


def make_fac(jpeg: bytes, *, magic=b"FAC\x00010\x00", length_delta=0) -> bytes:
    """An ISO/IEC 19794-5:2005 record with one frontal JPEG image."""
    block = 20 + 12 + len(jpeg)
    facial = struct.pack(">IHBBB3sh3s3s", block, 0, 0, 0, 0, b"\x00\x00\x00", 0, b"\x00\x00\x00", b"\x00\x00\x00")
    image = struct.pack(">BBHHBBHH", 1, 0, 1, 1, 1, 0, 0, 0)
    total = 14 + block
    return magic + struct.pack(">IH", total + length_delta, 1) + facial + image + jpeg


def to_indefinite(der: bytes) -> bytes:
    """Re-encode the outer SEQUENCE and its second child with BER indefinite lengths."""

    def split(data, off):
        first = data[off + 1]
        if first < 0x80:
            return off + 2, first
        count = first & 0x7F
        return off + 2 + count, int.from_bytes(data[off + 2 : off + 2 + count], "big")

    start, length = split(der, 0)
    content = der[start : start + length]
    version_end = 3  # INTEGER 3: 02 01 03
    inner_start, inner_length = split(content, version_end)
    inner = content[inner_start : inner_start + inner_length]
    rest = content[inner_start + inner_length :]
    return b"\x30\x80" + content[:version_end] + b"\x30\x80" + inner + b"\x00\x00" + rest + b"\x00\x00"


class Fixtures:
    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.cert = make_cert(self.key)
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        self.ca_cert = make_cert(self.ca_key, ca=True)
        self.crl = make_crl(self.ca_key, self.ca_cert)
        self.store_secret = "correct-horse-" + "battery"

        self.ec_private_pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        self.encrypted_pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(self.store_secret.encode()),
        )
        self.encrypted_pkcs8_der = self.key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(self.store_secret.encode()),
        )
        self.pkcs8_der = self.key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        self.sec1_der = self.key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        self.pkcs1_der = self.rsa_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        self.rsa_public_pkcs1_der = self.rsa_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.PKCS1
        )
        self.openssh_pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        self.pkcs12_der = pkcs12.serialize_key_and_certificates(
            name=b"test-only",
            key=self.key,
            cert=self.cert,
            cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(self.store_secret.encode()),
        )
        self.cert_pem = self.cert.public_bytes(serialization.Encoding.PEM)
        self.ca_cert_pem = self.ca_cert.public_bytes(serialization.Encoding.PEM)
        self.cert_der = self.cert.public_bytes(serialization.Encoding.DER)
        self.crl_der = self.crl.public_bytes(serialization.Encoding.DER)
        self.crl_pem = self.crl.public_bytes(serialization.Encoding.PEM)

        numbers = self.key.private_numbers()
        self.public_ec_jwk = {
            KTY: "EC",
            "crv": "P-256",
            "x": b64url_int(numbers.public_numbers.x),
            "y": b64url_int(numbers.public_numbers.y),
        }
        self.private_ec_jwk = dict(self.public_ec_jwk)
        self.private_ec_jwk[MEMBER_D] = b64url_int(numbers.private_value)
        self.scalar = numbers.private_value.to_bytes(32, "big")
        self.x = numbers.public_numbers.x.to_bytes(32, "big")
        self.y = numbers.public_numbers.y.to_bytes(32, "big")


def run_tool(*args: str, cwd: Path, env=None):
    result = subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        env=env or GIT_ENV,
    )
    findings = []
    for line in result.stdout.decode().splitlines():
        rule, path, detail = (line.split("\t", 2) + ["", ""])[:3]
        findings.append({"rule": rule, "path": path, "detail": detail, "raw": line})
    return result, findings


class ScanCase(unittest.TestCase):
    """Base: a temporary tree, a scanner invocation, and fixture helpers."""

    @classmethod
    def setUpClass(cls):
        cls.fx = Fixtures()

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="leakscan-tree-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def write(self, rel: str, data) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_bytes(data)
        return path

    def run_scan(self, *args: str, cwd: Path | None = None):
        return run_tool(*args, cwd=cwd or self.root)

    def rules_for(self, findings, rel_path):
        return {f["rule"] for f in findings if f["path"] == rel_path}

    def assert_rule(self, rel_path: str, rule: str, *args: str):
        result, findings = self.run_scan("--tree", str(self.root), *args)
        rules = self.rules_for(findings, rel_path)
        self.assertEqual(result.returncode, 1, f"{rel_path} should abort the scan: {result.stderr.decode()}")
        self.assertIn(rule, rules, f"expected {rule} for {rel_path}, got {sorted(rules)}")
        return findings

    def assert_clean(self, rel_path: str | None = None):
        result, findings = self.run_scan("--tree", str(self.root))
        if rel_path is not None:
            offending = [f["raw"] for f in findings if f["path"] == rel_path]
            self.assertEqual(offending, [], f"{rel_path} should pass")
        self.assertEqual(result.returncode, 0, f"scan should be clean: {findings} {result.stderr.decode()}")


# --------------------------------------------------------------------------
# Planted secrets: each must abort, under its own rule.
# --------------------------------------------------------------------------


class PlantedSecretTests(ScanCase):
    def test_pem_ec_private_key_aborts(self):
        self.write("keys/ec-private.txt", self.fx.ec_private_pem.decode() + "\n")
        self.assert_rule("keys/ec-private.txt", "text.private-key")

    def test_encrypted_pem_key_aborts(self):
        self.write("keys/encrypted.pem", self.fx.encrypted_pem)
        findings = self.assert_rule("keys/encrypted.pem", "text.encrypted-key")
        self.assertIn("text.private-key", self.rules_for(findings, "keys/encrypted.pem"))

    def test_putty_key_file_aborts(self):
        self.write("keys/session.txt", "PuTTY-User-" + "Key-File-3: ecdsa-sha2-nistp256\n")
        self.assert_rule("keys/session.txt", "text.putty-key")

    def test_pkcs8_der_renamed_der_under_site_aborts(self):
        self.write("site/trust/misnamed.der", self.fx.pkcs8_der)
        self.assert_rule("site/trust/misnamed.der", "bin.pkcs8-private-key")

    def test_pkcs1_rsa_der_aborts(self):
        self.write("keys/rsa.der", self.fx.pkcs1_der)
        self.assert_rule("keys/rsa.der", "bin.rsa-private-key")

    def test_sec1_ec_der_aborts(self):
        self.write("keys/ec.der", self.fx.sec1_der)
        self.assert_rule("keys/ec.der", "bin.ec-private-key")

    def test_pkcs1_rsa_public_key_passes(self):
        # An RSAPublicKey starts with the modulus, not a one-byte version.
        self.write("keys/rsa-public.der", self.fx.rsa_public_pkcs1_der)
        self.assert_clean("keys/rsa-public.der")

    def test_pkcs12_renamed_der_aborts(self):
        self.write("keys/store.der", self.fx.pkcs12_der)
        self.assert_rule("keys/store.der", "bin.pkcs12")

    def test_pkcs12_renamed_jpg_aborts(self):
        self.write("site/credentials/face.jpg", self.fx.pkcs12_der)
        findings = self.assert_rule("site/credentials/face.jpg", "bin.pkcs12")
        self.assertIn("format.jpeg", self.rules_for(findings, "site/credentials/face.jpg"))

    def test_ec_jwk_with_private_member_aborts(self):
        self.write("site/verify/holder.json", json.dumps(self.fx.private_ec_jwk, indent=2))
        self.assert_rule("site/verify/holder.json", "json.jwk-private-member")

    def test_rsa_jwk_with_private_member_aborts(self):
        public = self.fx.rsa_key.public_key().public_numbers()
        jwk = {KTY: "RSA", "n": b64url_int(public.n), "e": b64url_int(public.e)}
        jwk[MEMBER_P] = b64url_int(self.fx.rsa_key.private_numbers().p)
        self.write("holder/jwk.json", json.dumps(jwk))
        self.assert_rule("holder/jwk.json", "json.jwk-private-member")

    def test_oct_jwk_with_only_k_aborts(self):
        jwk = {KTY: "oct"}
        jwk[MEMBER_K] = b64url(os.urandom(32))
        self.write("holder/mac.json", json.dumps(jwk))
        self.assert_rule("holder/mac.json", "json.jwk-private-member")

    def test_jwk_private_member_in_plain_text_aborts(self):
        self.write("notes/holder.txt", "holder key: " + '{"' + MEMBER_D + '": ' + "12345}\n")
        self.assert_rule("notes/holder.txt", "text.jwk-private-member")

    def test_p12_name_aborts(self):
        self.write("keys/signing.p12", b"not even a real store")
        self.assert_rule("keys/signing.p12", "path.forbidden-name")

    def test_symlink_aborts(self):
        self.write("outside.pem", self.fx.cert_pem)
        (self.root / "site/trust").mkdir(parents=True)
        os.symlink(self.root / "outside.pem", self.root / "site/trust/iaca.pem")
        self.assert_rule("site/trust/iaca.pem", "path.symlink")

    def test_certify_secret_property_aborts(self):
        line = "CERTIFY_KEYSTORE_" + SECRET_WORD.upper() + "=hunter2\n"
        self.write("config/application.properties", line)
        findings = self.assert_rule("config/application.properties", "text.certify-secret")
        self.assertIn("text.secret-word", self.rules_for(findings, "config/application.properties"))
        self.assertNotIn("hunter2", "\n".join(f["raw"] for f in findings))

    def test_custody_path_marker_aborts(self):
        self.write("~/.certify-mdl/offline/iaca.pem", self.fx.cert_pem)
        self.assert_rule("~/.certify-mdl/offline/iaca.pem", "path.custody")

    def test_holder_directory_marker_aborts(self):
        self.write("backup/.vc-trust-samples/holders/holder-1.txt", "nothing\n")
        self.assert_rule("backup/.vc-trust-samples/holders/holder-1.txt", "path.custody")


class SecretWordTests(ScanCase):
    """m4: the secret-word rules are case-insensitive and cover key-tool options."""

    def test_lower_case_property_aborts(self):
        self.write("config/keystore.properties", "keystore." + SECRET_WORD + "=hunter2\n")
        self.assert_rule("config/keystore.properties", "text.secret-word")

    def test_capitalised_label_aborts(self):
        self.write("notes/login.txt", SECRET_WORD.capitalize() + ": hunter2\n")
        self.assert_rule("notes/login.txt", "text.secret-word")

    def test_key_tool_options_abort(self):
        for word in ("store" + "pass", "key" + "pass", "pass" + "phrase", "PASS" + "WD"):
            with self.subTest(word=word):
                self.write("notes/cmd.txt", f"keytool -{word} changeit\n")
                self.assert_rule("notes/cmd.txt", "text.secret-word")

    def test_lower_case_certify_property_aborts(self):
        self.write("config/env.txt", "certify_keystore_" + SECRET_WORD + "=x\n")
        self.assert_rule("config/env.txt", "text.certify-secret")


# --------------------------------------------------------------------------
# M2: deny patterns over raw bytes and wide encodings.
# --------------------------------------------------------------------------


class EncodingTests(ScanCase):
    def test_pem_key_with_trailing_invalid_utf8_aborts(self):
        self.write("keys/key.txt", self.fx.ec_private_pem + b"\xff")
        self.assert_rule("keys/key.txt", "text.private-key")

    def test_pem_key_in_utf16_le_with_bom_aborts(self):
        self.write("keys/key-le.txt", self.fx.ec_private_pem.decode().encode("utf-16"))
        self.assert_rule("keys/key-le.txt", "text.private-key")

    def test_pem_key_in_utf16_be_without_bom_aborts(self):
        self.write("keys/key-be.txt", self.fx.ec_private_pem.decode().encode("utf-16-be"))
        self.assert_rule("keys/key-be.txt", "text.private-key")

    def test_utf16_jwk_aborts(self):
        self.write("holder/jwk.json", json.dumps(self.fx.private_ec_jwk).encode("utf-16"))
        self.assert_rule("holder/jwk.json", "json.jwk-private-member")


# --------------------------------------------------------------------------
# M3: encoded and embedded key material.
# --------------------------------------------------------------------------


class EmbeddedKeyTests(ScanCase):
    def test_pkcs8_der_at_an_offset_aborts(self):
        self.write("blobs/prefixed.bin", os.urandom(37) + self.fx.pkcs8_der + os.urandom(11))
        self.assert_rule("blobs/prefixed.bin", "bin.pkcs8-private-key")

    def test_pkcs8_base64_inside_json_aborts(self):
        self.write("data/blob.json", json.dumps({"blob": b64(self.fx.pkcs8_der)}))
        self.assert_rule("data/blob.json", "bin.pkcs8-private-key")

    def test_pkcs12_base64_in_text_aborts(self):
        self.write("notes/store.txt", "store: " + b64(self.fx.pkcs12_der) + "\n")
        self.assert_rule("notes/store.txt", "bin.pkcs12")

    def test_misaligned_base64_aborts(self):
        self.write("notes/glued.txt", "x" + b64(self.fx.pkcs8_der) + "\n")
        self.assert_rule("notes/glued.txt", "bin.pkcs8-private-key")

    def test_armourless_pem_body_aborts(self):
        body = b"".join(
            line + b"\n"
            for line in self.fx.ec_private_pem.splitlines()
            if not line.startswith(b"-----")
        )
        self.write("notes/body.txt", body)
        self.assert_rule("notes/body.txt", "bin.ec-private-key")

    def test_double_base64_aborts(self):
        self.write("notes/twice.txt", b64(b64(self.fx.pkcs8_der).encode()))
        self.assert_rule("notes/twice.txt", "bin.pkcs8-private-key")

    def test_hex_encoded_key_aborts(self):
        self.write("notes/hex.txt", ":".join(f"{byte:02x}" for byte in self.fx.pkcs8_der) + "\n")
        self.assert_rule("notes/hex.txt", "bin.pkcs8-private-key")

    def test_gzip_of_a_pem_key_named_png_aborts(self):
        # gzip is read, not refused (D-S01-6): the key inside is the finding.
        packed = gzip.compress(self.fx.ec_private_pem * 2)
        self.assertNotIn(b"PRIV", packed)
        self.write("images/face.png", packed)
        self.assert_rule("images/face.png", "text.private-key")
        self.write("site/credentials/face.png", packed)
        findings = self.assert_rule("site/credentials/face.png", "format.png")
        self.assertIn("text.private-key", self.rules_for(findings, "site/credentials/face.png"))

    def test_every_compression_format_aborts(self):
        payload = self.fx.ec_private_pem
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr("x.txt", payload)
        samples = {
            "zip": archive.getvalue(),
            "xz": lzma.compress(payload),
            "bzip2": bz2.compress(payload),
            "7z": b"7z" b"\xbc\xaf\x27\x1c\x00\x04" + os.urandom(64),
            "zstd": b"\x28\xb5" b"\x2f\xfd" + os.urandom(64),
        }
        for name, packed in samples.items():
            with self.subTest(format=name):
                shutil.rmtree(self.root / "blobs", ignore_errors=True)
                self.write(f"blobs/{name}.bin", packed)
                self.assert_rule(f"blobs/{name}.bin", "bin.compressed")

    def test_pkcs12_after_jpeg_eoi_aborts(self):
        self.write("images/face.jpg", JPEG_1X1 + self.fx.pkcs12_der)
        self.assert_rule("images/face.jpg", "bin.pkcs12")
        self.write("site/credentials/face-1.jpg", JPEG_1X1 + self.fx.pkcs12_der)
        findings = self.assert_rule("site/credentials/face-1.jpg", "format.jpeg")
        self.assertIn("bin.pkcs12", self.rules_for(findings, "site/credentials/face-1.jpg"))

    def test_private_jwk_inside_a_jwt_header_aborts(self):
        header = {"alg": "ES256", "typ": "dc+sd-jwt", "jwk": self.fx.private_ec_jwk}
        token = ".".join(
            [b64url(json.dumps(header).encode()), b64url(b'{"iss":"https://example.invalid"}'), b64url(os.urandom(64))]
        )
        self.write("notes/token.txt", token + "\n")
        self.assert_rule("notes/token.txt", "json.jwk-private-member")

    def test_stringified_jwk_inside_json_aborts(self):
        self.write("data/wrapped.json", json.dumps({"holder": json.dumps(self.fx.private_ec_jwk)}))
        self.assert_rule("data/wrapped.json", "json.jwk-private-member")

    def test_doubly_stringified_jwk_aborts(self):
        inner = json.dumps({"holder": json.dumps(self.fx.private_ec_jwk)})
        self.write("data/wrapped2.json", json.dumps([inner]))
        self.assert_rule("data/wrapped2.json", "json.jwk-private-member")

    def test_js_object_literal_aborts(self):
        source = "const holder = {" + KTY + ":'EC', crv:'P-256', " + MEMBER_D + ":'" + self.fx.private_ec_jwk[MEMBER_D] + "'};\n"
        self.write("site/verify/holder.js", source)
        self.assert_rule("site/verify/holder.js", "text.jwk-member-near-kty")

    def test_python_dict_repr_aborts(self):
        self.write("notes/repr.txt", repr(self.fx.private_ec_jwk) + "\n")
        self.assert_rule("notes/repr.txt", "text.jwk-member-near-kty")

    def test_oct_key_in_html_aborts(self):
        jwk = {KTY: "oct", "alg": "HS256"}
        jwk[MEMBER_K] = b64url(os.urandom(32))
        page = "<!DOCTYPE html><title>t</title><script>const key = " + json.dumps(jwk) + ";</script>\n"
        self.write("site/verify/index.html", page)
        findings = self.assert_rule("site/verify/index.html", "json.jwk-private-member")
        self.assertIn("text.jwk-member-near-kty", self.rules_for(findings, "site/verify/index.html"))

    def test_ndjson_aborts(self):
        lines = [json.dumps({"n": 1}), json.dumps(self.fx.private_ec_jwk), json.dumps({"n": 3})]
        self.write("data/holders.ndjson", "\n".join(lines) + "\n")
        self.assert_rule("data/holders.ndjson", "json.jwk-private-member")

    def test_bom_and_escaped_member_name_aborts(self):
        text = json.dumps(self.fx.public_ec_jwk)[:-1] + ', "\\u00' + '64": "' + self.fx.private_ec_jwk[MEMBER_D] + '"}'
        self.write("data/escaped.json", b"\xef\xbb\xbf" + text.encode())
        self.assert_rule("data/escaped.json", "json.jwk-private-member")

    def test_base64_nested_beyond_the_bound_aborts(self):
        blob = b"nothing secret, just deep"
        for _ in range(leakscan.MAX_DEPTH + 2):
            blob = base64.b64encode(blob + b" padding to stay above the run length")
        self.write("notes/deep.txt", blob)
        self.assert_rule("notes/deep.txt", "scan.limit")

    def test_deeply_nested_json_aborts(self):
        self.write("data/deep.json", '[["' + "[" * 200000 + "]" * 200000 + '"]]')
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertIn("scan.limit", self.rules_for(findings, "data/deep.json"))

    # -- what must still pass ---------------------------------------------

    def test_certificate_chain_inside_json_passes(self):
        header = {"alg": "ES256", "x5c": [b64(self.fx.cert_der), b64(self.fx.ca_cert.public_bytes(serialization.Encoding.DER))]}
        self.write("site/trust/chain.json", json.dumps(header))
        self.assert_clean("site/trust/chain.json")

    def test_public_jwk_in_jwt_header_passes(self):
        header = {"alg": "ES256", "jwk": self.fx.public_ec_jwk}
        token = ".".join([b64url(json.dumps(header).encode()), b64url(b'{"iss":"x"}'), b64url(os.urandom(64))])
        self.write("site/credentials/sample.jwt", token)
        self.assert_clean("site/credentials/sample.jwt")

    def test_css_and_js_without_kty_pass(self):
        self.write("site/verify/page.css", "p:first-child { color: red }\nd: none;\n")
        self.write("site/verify/page.js", "const d = {p: 1, q: 2, k: 3};\n")
        self.assert_clean()

    def test_large_crl_passes(self):
        crl = make_crl(self.fx.ca_key, self.fx.ca_cert, entries=3000)
        self.write("site/trust/big.crl", crl.public_bytes(serialization.Encoding.DER))
        self.assert_clean("site/trust/big.crl")


# --------------------------------------------------------------------------
# M4: key stores.
# --------------------------------------------------------------------------


class KeyStoreTests(ScanCase):
    def test_ber_indefinite_pkcs12_aborts(self):
        ber = to_indefinite(self.fx.pkcs12_der)
        self.assertEqual(ber[:7], b"\x30\x80\x02\x01\x03\x30\x80")
        # bin.pkcs12 is the structural check; the bag OIDs fire a separate rule.
        self.write("keys/store.bin", ber)
        self.assert_rule("keys/store.bin", "bin.pkcs12")

    def test_encrypted_private_key_info_aborts(self):
        self.write("keys/enc.der", self.fx.encrypted_pkcs8_der)
        findings = self.assert_rule("keys/enc.der", "bin.encrypted-private-key")
        self.assertIn("bin.key-container-oid", self.rules_for(findings, "keys/enc.der"))

    def test_pkcs12_with_broken_head_still_aborts(self):
        broken = b"\x31" + self.fx.pkcs12_der[1:]
        self.write("keys/broken.bin", broken)
        self.assert_rule("keys/broken.bin", "bin.key-container-oid")

    def test_jks_magic_aborts(self):
        self.write("keys/trust.bin", b"\xfe\xed" b"\xfe\xed\x00\x00\x00\x02\x00\x00\x00\x01" + os.urandom(64))
        self.assert_rule("keys/trust.bin", "bin.jks")

    def test_jceks_magic_aborts(self):
        self.write("keys/trust2.bin", b"\xce\xce" b"\xce\xce\x00\x00\x00\x02\x00\x00\x00\x01" + os.urandom(64))
        self.assert_rule("keys/trust2.bin", "bin.jceks")

    def test_openssh_key_body_aborts(self):
        body = b"".join(line for line in self.fx.openssh_pem.splitlines() if not line.startswith(b"-----"))
        self.write("keys/ssh.bin", base64.b64decode(body))
        self.assert_rule("keys/ssh.bin", "bin.openssh-key")


# --------------------------------------------------------------------------
# m5: COSE_Key private labels.
# --------------------------------------------------------------------------


class CoseKeyTests(ScanCase):
    def cose_key(self, private: bool):
        key = {1: 2, -1: 1, -2: self.fx.x, -3: self.fx.y}
        if private:
            key[-4] = self.fx.scalar
        return key

    def test_cbor_cose_key_with_private_label_aborts(self):
        self.write("keys/holder.cbor", cbor2.dumps(self.cose_key(True)))
        self.assert_rule("keys/holder.cbor", "bin.cose-key-private")

    def test_embedded_cose_key_aborts(self):
        wrapped = cbor2.dumps({"deviceKeyInfo": cbor2.CBORTag(24, cbor2.dumps({"deviceKey": self.cose_key(True)}))})
        self.write("keys/wrapped.cbor", os.urandom(9) + wrapped)
        self.assert_rule("keys/wrapped.cbor", "bin.cose-key-private")

    def test_public_cose_key_passes(self):
        self.write("site/credentials/key.cwt", cbor2.dumps(self.cose_key(False)))
        self.assert_clean("site/credentials/key.cwt")

    def test_cose_key_in_diagnostic_notation_aborts(self):
        diag = "{1: 2, -1: 1, -2: h'" + self.fx.x.hex() + "', -3: h'" + self.fx.y.hex() + "', -" + "4: h'" + self.fx.scalar.hex() + "'}\n"
        self.write("notes/key.diag", diag)
        self.assert_rule("notes/key.diag", "text.cose-key-private")

    def test_cose_key_projected_to_json_aborts(self):
        projected = {"1": 2, "-1": 1, "-2": b64url(self.fx.x), "-3": b64url(self.fx.y)}
        projected["-" + "4"] = b64url(self.fx.scalar)
        self.write("data/key.json", json.dumps(projected))
        self.assert_rule("data/key.json", "json.cose-key-private")


# --------------------------------------------------------------------------
# M5: published formats.
# --------------------------------------------------------------------------


class SiteFormatTests(ScanCase):
    def jws(self, header=None, payload=None) -> str:
        header = header or {"alg": "ES256", "typ": "statuslist+jwt"}
        payload = payload or {"sub": "https://credentials.example.invalid/status/1", "iat": 1767225600}
        return ".".join([b64url(json.dumps(header).encode()), b64url(json.dumps(payload).encode()), b64url(os.urandom(64))])

    # -- positives ----------------------------------------------------------

    def test_valid_published_material_passes(self):
        self.write("site/CNAME", "pki.loremipsum.co.in\n")
        self.write("site/.nojekyll", "")
        self.write("site/trust/iaca/lorem-ipsum-demo.pem", self.fx.cert_pem)
        self.write("site/trust/dsc/chain.pem", self.fx.cert_pem + b"\n" + self.fx.ca_cert_pem)
        self.write("site/trust/dsc/nid-dsc.der", self.fx.cert_der)
        self.write("site/trust/sd-jwt-issuer/a.crl", self.fx.crl_der)
        self.write("site/trust/sd-jwt-issuer/b.crl", self.fx.crl_pem)
        self.write("site/trust/sd-jwt-issuer/c.der", self.fx.crl_der)
        self.write("site/credentials/face-1.jpg", JPEG_1X1)
        self.write("site/credentials/qr-1.png", make_png())
        self.write("site/credentials/face-1.fac", make_fac(JPEG_1X1))
        device_key = {1: 2, -1: 1, -2: self.fx.x, -3: self.fx.y}
        self.write(
            "site/credentials/mdl-1.mdoc",
            cbor2.dumps({"docType": "org.iso.18013.5.1.mDL", "deviceKey": device_key, "x5chain": self.fx.cert_der}),
        )
        self.write("site/status/snapshots/2026-12-01/mdl.cwt", cbor2.dumps(cbor2.CBORTag(18, [b"\xa1\x01\x26", {}, b"\x00" * 16, os.urandom(64)])))
        self.write("site/status/snapshots/2026-12-01/nid.jwt", self.jws())
        disclosure = b64url(json.dumps(["salt-salt-salt", "fullName", "TEST ONLY Erika"]).encode())
        self.write("site/credentials/nid-1.sdjwt", self.jws({"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [b64(self.fx.cert_der)]}) + "~" + disclosure + "~")
        self.write("site/vct/demo-national-id/v1.json", json.dumps({"vct": "https://pki.loremipsum.co.in/vct/demo-national-id/v1.json"}))
        self.write("site/vct/demo-national-id/v1.cddl", "national-id = { * tstr => any }\n")
        self.write("site/index.html", "<!DOCTYPE html><title>test only</title>\n")
        self.write("site/verify/app.css", "body { margin: 0 }\n")
        self.assert_clean()

    # -- .pem, .der, .crl ---------------------------------------------------

    def test_pem_with_trailing_text_aborts(self):
        self.write("site/trust/a.pem", self.fx.cert_pem + b"subject=CN = x\n")
        self.assert_rule("site/trust/a.pem", "x509.pem")

    def test_pem_with_bag_attributes_aborts(self):
        self.write("site/trust/b.pem", b"Bag Attributes\n    friendlyName: issuer\n" + self.fx.cert_pem)
        self.assert_rule("site/trust/b.pem", "x509.pem")

    def test_pem_with_a_crl_block_aborts(self):
        self.write("site/trust/c.pem", self.fx.cert_pem + self.fx.crl_pem)
        self.assert_rule("site/trust/c.pem", "x509.pem")

    def test_pem_private_key_under_site_aborts(self):
        self.write("site/trust/iaca.pem", self.fx.ec_private_pem)
        findings = self.assert_rule("site/trust/iaca.pem", "x509.pem")
        self.assertIn("text.private-key", self.rules_for(findings, "site/trust/iaca.pem"))

    def test_der_with_trailing_bytes_aborts(self):
        self.write("site/trust/d.der", self.fx.cert_der + b"\x00")
        self.assert_rule("site/trust/d.der", "x509.der")

    def test_unparseable_der_aborts(self):
        self.write("site/trust/broken.der", b"\x30\x03\x02\x01")
        self.assert_rule("site/trust/broken.der", "x509.der")

    def test_crl_that_is_not_a_crl_aborts(self):
        self.write("site/trust/e.crl", b"\x30\x03\x02\x01\x01")
        self.assert_rule("site/trust/e.crl", "x509.crl")

    def test_pem_crl_file_holding_a_certificate_aborts(self):
        self.write("site/trust/f.crl", self.fx.cert_pem)
        self.assert_rule("site/trust/f.crl", "x509.crl")

    # -- images and records ---------------------------------------------------

    def test_jpeg_without_soi_aborts(self):
        self.write("site/credentials/g.jpg", b"\x00" + JPEG_1X1)
        self.assert_rule("site/credentials/g.jpg", "format.jpeg")

    def test_jpeg_with_trailing_bytes_aborts(self):
        self.write("site/credentials/h.jpg", JPEG_1X1 + b"trailing")
        self.assert_rule("site/credentials/h.jpg", "format.jpeg")

    def test_png_with_a_bad_crc_aborts(self):
        png = bytearray(make_png())
        png[-1] ^= 0xFF  # IEND's CRC
        self.write("site/credentials/i.png", bytes(png))
        self.assert_rule("site/credentials/i.png", "format.png")

    def test_png_with_bytes_after_iend_aborts(self):
        self.write("site/credentials/j.png", make_png(trailing=b"\x00"))
        self.assert_rule("site/credentials/j.png", "format.png")

    def test_png_with_compressed_text_aborts(self):
        ztxt = png_chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(b"hidden"))
        self.write("site/credentials/l.png", make_png(extra=ztxt))
        self.assert_rule("site/credentials/l.png", "format.png")

    def test_fac_with_wrong_magic_aborts(self):
        self.write("site/credentials/m.fac", make_fac(JPEG_1X1, magic=b"FAC\x00020\x00"))
        self.assert_rule("site/credentials/m.fac", "format.fac")

    def test_fac_with_wrong_length_aborts(self):
        self.write("site/credentials/n.fac", make_fac(JPEG_1X1, length_delta=4))
        self.assert_rule("site/credentials/n.fac", "format.fac")

    def test_fac_with_trailing_bytes_after_its_jpeg_aborts(self):
        self.write("site/credentials/o.fac", make_fac(JPEG_1X1 + b"x"))
        self.assert_rule("site/credentials/o.fac", "format.fac")

    # -- CBOR -----------------------------------------------------------------

    def test_mdoc_with_trailing_bytes_aborts(self):
        self.write("site/credentials/p.mdoc", cbor2.dumps({"docType": "x"}) + b"\x00")
        self.assert_rule("site/credentials/p.mdoc", "format.cbor")

    def test_cwt_that_is_not_cbor_aborts(self):
        self.write("site/status/q.cwt", b"\xa2\x01\x02\x03")  # a map cut short
        self.assert_rule("site/status/q.cwt", "format.cbor")

    # -- JWT and SD-JWT -----------------------------------------------------

    def test_jwt_with_bad_grammar_aborts(self):
        self.write("site/status/r.jwt", self.jws() + ".extra")
        self.assert_rule("site/status/r.jwt", "format.jwt")

    def test_jwt_with_a_private_jwk_in_its_header_aborts(self):
        self.write("site/status/s.jwt", self.jws({"alg": "ES256", "jwk": self.fx.private_ec_jwk}))
        self.assert_rule("site/status/s.jwt", "json.jwk-private-member")

    def test_sdjwt_disclosure_is_rescanned(self):
        disclosure = b64url(json.dumps(["salt", "note", self.fx.ec_private_pem.decode()]).encode())
        self.write("site/credentials/t.sdjwt", self.jws() + "~" + disclosure + "~")
        self.assert_rule("site/credentials/t.sdjwt", "text.private-key")

    def test_short_sdjwt_disclosure_is_rescanned(self):
        # Shorter than the generic base64 run length: only the grammar decode sees it.
        disclosure = b64url(json.dumps(["s", SECRET_WORD, "x"]).encode())
        self.assertLess(len(disclosure), leakscan.MIN_BASE64_RUN)
        self.write("site/credentials/u.sdjwt", self.jws() + "~" + disclosure + "~")
        self.assert_rule("site/credentials/u.sdjwt", "text.secret-word")

    def test_sdjwt_with_bad_grammar_aborts(self):
        self.write("site/credentials/v.sdjwt", self.jws())
        self.assert_rule("site/credentials/v.sdjwt", "format.jwt")

    # -- text formats -------------------------------------------------------

    def test_invalid_json_aborts(self):
        self.write("site/w.json", "{not json")
        self.assert_rule("site/w.json", "format.json")

    def test_non_utf8_script_aborts(self):
        self.write("site/verify/x.js", b"const a = '\xff';\n")
        self.assert_rule("site/verify/x.js", "format.text")

    def test_txt_and_md_are_not_published(self):
        for name in ("notes.txt", "README.md"):
            with self.subTest(name=name):
                self.write(f"site/{name}", "hello\n")
                self.assert_rule(f"site/{name}", "path.extension")

    def test_disallowed_extension_under_site_aborts(self):
        self.write("site/credentials/mdl.cbor.thing", b"\x00\x01\x02")
        self.assert_rule("site/credentials/mdl.cbor.thing", "path.extension")

    def test_extensionless_file_under_site_aborts(self):
        self.write("site/trust/kid", "abc")
        self.assert_rule("site/trust/kid", "path.extension")

    def test_cname_and_nojekyll_must_be_plain(self):
        self.write("site/CNAME", "pki.loremipsum.co.in\nextra line\n")
        self.write("site/.nojekyll", "not empty")
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn("format.cname", self.rules_for(findings, "site/CNAME"))
        self.assertIn("format.nojekyll", self.rules_for(findings, "site/.nojekyll"))


# --------------------------------------------------------------------------
# M1 and the tree walk.
# --------------------------------------------------------------------------


class TreeModeTests(ScanCase):
    def plant_bad_site(self, base: Path):
        site = base / "site"
        site.mkdir(parents=True, exist_ok=True)
        (site / "evil.exe").write_bytes(b"MZ")
        (site / "broken.der").write_bytes(b"\x30\x03\x02\x01")
        (site / "notpem.pem").write_text("hello\n")

    def assert_bad_site(self, result, findings):
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        by_path = {f["path"]: f["rule"] for f in findings}
        self.assertEqual(by_path.get("site/evil.exe"), "path.extension", findings)
        self.assertEqual(by_path.get("site/broken.der"), "x509.der", findings)
        self.assertEqual(by_path.get("site/notpem.pem"), "x509.pem", findings)

    def git(self, *args, cwd):
        result = subprocess.run(["git", *args], cwd=str(cwd), env=GIT_ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout.decode()

    def test_tree_site_outside_git_applies_site_rules(self):
        self.plant_bad_site(self.root)
        self.assert_bad_site(*self.run_scan("--tree", str(self.root / "site")))

    def test_tree_site_inside_git_applies_site_rules(self):
        repo = self.root / "repo"
        repo.mkdir()
        self.git("init", "-q", "-b", "main", ".", cwd=repo)
        self.plant_bad_site(repo)
        self.assert_bad_site(*run_tool("--tree", "site", cwd=repo))
        self.assert_bad_site(*run_tool("--tree", str(repo / "site"), cwd=self.root))
        self.assert_bad_site(*run_tool(cwd=repo))

    def test_root_git_directory_is_skipped_but_a_nested_one_is_not(self):
        repo = self.root / "repo"
        repo.mkdir()
        self.git("init", "-q", "-b", "main", ".", cwd=repo)
        result, findings = run_tool(cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))
        nested = repo / "vendor" / "lib"
        nested.mkdir(parents=True)
        self.git("init", "-q", ".", cwd=nested)
        result, findings = run_tool(cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("path.submodule", self.rules_for(findings, "vendor/lib/.git"))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read anything")
    def test_unreadable_directory_is_a_finding(self):
        locked = self.root / "locked"
        locked.mkdir()
        (locked / "x.txt").write_text("x")
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, stat.S_IRWXU)
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertIn("path.unreadable", self.rules_for(findings, "locked"))

    def test_fifo_is_a_finding_and_is_not_read(self):
        os.mkfifo(self.root / "pipe")
        self.assert_rule("pipe", "path.special")

    def test_oversized_file_is_refused_unread(self):
        with open(self.root / "huge.bin", "wb") as handle:
            handle.truncate(leakscan.MAX_READ + 1)
        self.assert_rule("huge.bin", "path.unscannable")

    def test_forbidden_names_abort_in_any_case(self):
        names = [
            "a.p12", "a.PFX", "a.pkcs12", "a.jks", "a.JCEKS", "a.keystore", "a.bks", "a.bcfks",
            "a.key", "a.p8", "a.pk8", "a.pkcs8", "a.ppk", "id_rsa", "ID_ECDSA", "id_ed25519", ".env", ".ENV.local",
        ]
        for name in names:
            with self.subTest(name=name):
                shutil.rmtree(self.root / "n", ignore_errors=True)
                self.write(f"n/{name}", "x")
                self.assert_rule(f"n/{name}", "path.forbidden-name")

    def test_risky_gitattributes_abort(self):
        self.write(".gitattributes", "*.der filter=lfs diff=lfs merge=lfs -text\n")
        self.assert_rule(".gitattributes", "path.gitattributes")

    def test_plain_gitattributes_passes(self):
        self.write(".gitattributes", "*.der -text -diff\n*.json text eol=lf\n")
        self.assert_clean(".gitattributes")

    def test_lfs_pointer_aborts(self):
        pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:" + "0" * 64 + "\nsize 1234\n"
        self.write("site/trust/iaca.der", pointer)
        self.assert_rule("site/trust/iaca.der", "path.lfs-pointer")

    def test_escaping_path_is_refused(self):
        findings = leakscan.scan_file("../outside.pem", b"")
        self.assertIn("path.escapes-repo", {finding.rule for finding in findings})
        findings = leakscan.scan_unreadable("/etc/x", "path.special", "x")
        self.assertIn("path.escapes-repo", {finding.rule for finding in findings})


# --------------------------------------------------------------------------
# m6: exit codes.
# --------------------------------------------------------------------------


class ExitStatusTests(ScanCase):
    def test_staged_outside_git_exits_2(self):
        result, _ = self.run_scan("--staged")
        self.assertEqual(result.returncode, 2, result.stderr.decode())

    def test_bad_revision_exits_2(self):
        repo = self.root / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", "."], cwd=repo, env=GIT_ENV, check=True)
        result, _ = run_tool("--range", "no-such-revision", cwd=repo)
        self.assertEqual(result.returncode, 2, result.stderr.decode())

    def test_option_shaped_revision_exits_2(self):
        result, _ = run_tool("--range=--all", cwd=REPO_ROOT)
        self.assertEqual(result.returncode, 2, result.stderr.decode())

    def test_unexpected_exceptions_exit_2(self):
        for error in (RecursionError("deep"), ValueError("Exceeds the limit (4300 digits)"), OSError(5, "I/O error")):
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(leakscan, "scan_tree", side_effect=error), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(leakscan.main(["--tree", str(self.root)]), 2)

    def test_missing_cbor2_exits_2_when_cbor_is_published(self):
        self.write("site/credentials/a.mdoc", cbor2.dumps({"a": 1}))
        code = (
            "import runpy, sys; sys.modules['cbor2'] = None; "
            f"sys.argv = ['leakscan', '--tree', {str(self.root)!r}]; "
            f"runpy.run_path({str(TOOL)!r}, run_name='__main__')"
        )
        result = subprocess.run([sys.executable, "-c", code], env=GIT_ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(result.returncode, 2, result.stderr.decode())
        self.assertIn("cbor2", result.stderr.decode())


# --------------------------------------------------------------------------
# Git: staged mode, commit ranges and the hooks, in throwaway repositories.
# --------------------------------------------------------------------------


class GitCase(ScanCase):
    def setUp(self):
        super().setUp()
        self.env = dict(GIT_ENV)

    def git(self, *args: str, cwd: Path, check=True):
        result = subprocess.run(
            ["git", *args], cwd=str(cwd), env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False
        )
        if check:
            self.assertEqual(result.returncode, 0, result.stderr.decode() + result.stdout.decode())
        return result

    def make_repo(self, name="throwaway") -> Path:
        repo = self.root / name
        repo.mkdir()
        self.git("init", "-q", "-b", "main", ".", cwd=repo)
        (repo / "site").mkdir()
        (repo / "site" / "CNAME").write_text("pki.loremipsum.co.in\n", encoding="utf-8")
        self.git("add", "site/CNAME", cwd=repo)
        self.git("commit", "-q", "--no-verify", "-m", "init", cwd=repo)
        return repo

    def commit_file(self, repo: Path, rel: str, data: bytes, message: str):
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.git("add", rel, cwd=repo)
        self.git("commit", "-q", "--no-verify", "-m", message, cwd=repo)

    def delete_file(self, repo: Path, rel: str, message: str):
        self.git("rm", "-q", rel, cwd=repo)
        self.git("commit", "-q", "--no-verify", "-m", message, cwd=repo)

    def head(self, repo: Path, rev="HEAD") -> str:
        return self.git("rev-parse", rev, cwd=repo).stdout.decode().strip()


class StagedModeTests(GitCase):
    def test_staged_clean_commit_passes(self):
        repo = self.make_repo()
        (repo / "site" / "index.html").write_text("<!DOCTYPE html><title>t</title>\n")
        self.git("add", "-A", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))

    def test_staged_private_key_aborts(self):
        repo = self.make_repo()
        (repo / "keystore").mkdir()
        (repo / "keystore" / "leaked.der").write_bytes(self.fx.pkcs8_der)
        self.git("add", "-A", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("bin.pkcs8-private-key", self.rules_for(findings, "keystore/leaked.der"))

    def test_staged_in_a_repository_without_commits(self):
        repo = self.root / "empty"
        repo.mkdir()
        self.git("init", "-q", "-b", "main", ".", cwd=repo)
        (repo / "a.der").write_bytes(self.fx.pkcs8_der)
        self.git("add", "-A", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertIn("bin.pkcs8-private-key", self.rules_for(findings, "a.der"))

    def test_staged_ignores_what_is_not_staged(self):
        repo = self.make_repo()
        (repo / "untracked.der").write_bytes(self.fx.pkcs12_der)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))

    def test_staged_symlink_aborts(self):
        repo = self.make_repo()
        (repo / "target.pem").write_bytes(self.fx.cert_pem)
        os.symlink("target.pem", repo / "site" / "iaca.pem")
        self.git("add", "-A", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("path.symlink", self.rules_for(findings, "site/iaca.pem"))

    def test_staged_type_change_to_symlink_aborts(self):
        repo = self.make_repo()
        self.commit_file(repo, "site/iaca.pem", self.fx.cert_pem, "cert")
        (repo / "site" / "iaca.pem").unlink()
        os.symlink("/etc/hosts", repo / "site" / "iaca.pem")
        self.git("add", "-A", cwd=repo)
        status = self.git("diff", "--cached", "--name-status", cwd=repo).stdout.decode()
        self.assertTrue(status.startswith("T"), status)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("path.symlink", self.rules_for(findings, "site/iaca.pem"))

    def test_staged_gitlink_aborts(self):
        repo = self.make_repo()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.head(repo)},vendor/lib", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertIn("path.submodule", self.rules_for(findings, "vendor/lib"))

    def test_staged_forbidden_name_aborts(self):
        repo = self.make_repo()
        (repo / "issuer.key").write_bytes(b"x")
        self.git("add", "-A", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("path.forbidden-name", self.rules_for(findings, "issuer.key"))

    def test_staged_deletion_passes(self):
        repo = self.make_repo()
        self.git("rm", "-q", "site/CNAME", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))


class RangeModeTests(GitCase):
    """M6: a key committed and deleted in the next commit still fails."""

    def plant_and_delete(self, repo: Path):
        self.commit_file(repo, "keys/leak.der", self.fx.pkcs8_der, "add a key")
        leak = self.head(repo)
        self.delete_file(repo, "keys/leak.der", "remove it again")
        return leak

    def test_key_added_then_deleted_fails_the_range(self):
        repo = self.make_repo()
        base = self.head(repo)
        leak = self.plant_and_delete(repo)
        self.assertFalse((repo / "keys" / "leak.der").exists())
        result, findings = run_tool(cwd=repo)
        self.assertEqual(result.returncode, 0, "the tip itself is clean")
        for revision in ("HEAD", f"{base}..HEAD"):
            with self.subTest(revision=revision):
                result, findings = run_tool("--range", revision, cwd=repo)
                self.assertEqual(result.returncode, 1, result.stderr.decode())
                self.assertIn("bin.pkcs8-private-key", self.rules_for(findings, f"{leak[:12]}:keys/leak.der"))

    def test_range_after_the_leak_passes(self):
        repo = self.make_repo()
        self.plant_and_delete(repo)
        after = self.head(repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        result, findings = run_tool("--range", f"{after}..HEAD", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))

    def test_key_on_a_merged_branch_fails(self):
        repo = self.make_repo()
        self.git("checkout", "-q", "-b", "side", cwd=repo)
        self.plant_and_delete(repo)
        self.git("checkout", "-q", "main", cwd=repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        self.git("merge", "-q", "--no-ff", "--no-verify", "-m", "merge", "side", cwd=repo)
        result, findings = run_tool("--range", "HEAD^1..HEAD", cwd=repo)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertTrue(any(f["rule"] == "bin.pkcs8-private-key" for f in findings), findings)

    def test_exclude_remote_skips_published_commits(self):
        repo = self.make_repo()
        self.plant_and_delete(repo)
        remote = self.root / "remote.git"
        self.git("init", "-q", "--bare", str(remote), cwd=self.root)
        self.git("remote", "add", "origin", str(remote), cwd=repo)
        self.git("push", "-q", "--no-verify", "origin", "main", cwd=repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        result, findings = run_tool("--range", "HEAD", "--exclude-remote", "origin", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))
        result, _ = run_tool("--range", "HEAD", cwd=repo)
        self.assertEqual(result.returncode, 1)

    def test_ci_range_script(self):
        repo = self.make_repo()
        first = self.head(repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        second = self.head(repo)
        script = REPO_ROOT / "tools" / "ci" / "push-range.sh"

        def range_for(**env):
            result = subprocess.run(["sh", str(script)], cwd=repo, env={**GIT_ENV, **env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            return result.stdout.decode().strip()

        self.assertEqual(range_for(EVENT="push", BEFORE=first, SHA=second), f"{first}..{second}")
        self.assertEqual(range_for(EVENT="push", BEFORE="0" * 40, SHA=second), second)
        self.assertEqual(range_for(EVENT="push", BEFORE="", SHA=second), second)
        self.assertEqual(range_for(EVENT="push", BEFORE="f" * 40, SHA=second), second)  # unknown: forced
        self.assertEqual(range_for(EVENT="push", BEFORE=second, SHA=first), first)  # not an ancestor: forced
        self.assertEqual(range_for(EVENT="pull_request", PR_BASE=first, PR_HEAD=second, SHA="x"), f"{first}..{second}")


FAKE_GITLEAKS = """#!/bin/sh
if [ "$1" = version ]; then echo "$FAKE_GITLEAKS_VERSION"; exit 0; fi
printf '%s\\n' "$*" >> "$FAKE_GITLEAKS_LOG"
exit "${FAKE_GITLEAKS_EXIT:-0}"
"""


class HookCase(GitCase):
    """The hooks themselves, run by git in throwaway repositories.

    gitleaks is a stand-in script (GITLEAKS), so the result does not depend
    on whether or which gitleaks the machine has; RealGitleaksHookTest runs
    the real binary when one is named.
    """

    def setUp(self):
        super().setUp()
        fake = self.root / "bin" / "gitleaks"
        fake.parent.mkdir()
        fake.write_text(FAKE_GITLEAKS)
        fake.chmod(0o755)
        self.gitleaks_log = self.root / "gitleaks.log"
        self.env.update(
            GITLEAKS=str(fake),
            FAKE_GITLEAKS_VERSION=PINNED_GITLEAKS,
            FAKE_GITLEAKS_LOG=str(self.gitleaks_log),
        )

    def make_hooked_repo(self, name="hooked") -> Path:
        repo = self.make_repo(name)
        (repo / "tools" / "ci").mkdir(parents=True)
        shutil.copy2(TOOL, repo / "tools" / "leakscan.py")
        shutil.copy2(REPO_ROOT / "tools" / "ci" / "install-gitleaks.sh", repo / "tools" / "ci" / "install-gitleaks.sh")
        shutil.copytree(HOOKS, repo / ".githooks")
        self.git("config", "core.hooksPath", ".githooks", cwd=repo)
        return repo

    def repo_with_remote(self):
        repo = self.make_hooked_repo()
        remote = self.root / "remote.git"
        self.git("init", "-q", "--bare", str(remote), cwd=self.root)
        self.git("remote", "add", "origin", str(remote), cwd=repo)
        return repo, remote


class HookTests(HookCase):
    def test_pre_commit_refuses_a_key_and_accepts_a_clean_commit(self):
        repo = self.make_hooked_repo()
        (repo / "keys").mkdir()
        (repo / "keys" / "leak.der").write_bytes(self.fx.pkcs8_der)
        self.git("add", "keys/leak.der", cwd=repo)
        refused = self.git("commit", "-q", "-m", "leak", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"bin.pkcs8-private-key", refused.stdout + refused.stderr)
        self.git("rm", "-q", "--cached", "keys/leak.der", cwd=repo)
        (repo / "site" / "index.html").write_text("<!DOCTYPE html><title>t</title>\n")
        self.git("add", "site/index.html", cwd=repo)
        self.git("commit", "-q", "-m", "clean", cwd=repo)

    def test_pre_push_refuses_a_key_hidden_in_history(self):
        repo = self.make_hooked_repo()
        remote = self.root / "remote.git"
        self.git("init", "-q", "--bare", str(remote), cwd=self.root)
        self.git("remote", "add", "origin", str(remote), cwd=repo)
        self.git("push", "-q", "--no-verify", "origin", "main", cwd=repo)
        published = self.head(repo)
        self.commit_file(repo, "keys/leak.der", self.fx.pkcs8_der, "add a key")
        self.delete_file(repo, "keys/leak.der", "remove it again")
        refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"bin.pkcs8-private-key", refused.stdout + refused.stderr)
        self.assertEqual(self.head(remote, "main"), published)
        # A new branch is checked against what the remote already has.
        refused = self.git("push", "-q", "origin", "main:topic", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)

    def test_pre_push_allows_a_clean_push(self):
        repo = self.make_hooked_repo()
        remote = self.root / "remote.git"
        self.git("init", "-q", "--bare", str(remote), cwd=self.root)
        self.git("remote", "add", "origin", str(remote), cwd=repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        self.git("push", "-q", "origin", "main", cwd=repo)

    def test_pre_push_refuses_a_tag_that_points_at_a_blob(self):
        repo, remote = self.repo_with_remote()
        (self.root / "outside.der").write_bytes(self.fx.pkcs8_der)
        blob = self.git("hash-object", "-w", str(self.root / "outside.der"), cwd=repo).stdout.decode().strip()
        for tag in ("light", "annotated"):
            with self.subTest(tag=tag):
                if tag == "light":
                    self.git("tag", tag, blob, cwd=repo)
                else:
                    self.git("tag", "-a", "-m", "a tag", tag, blob, cwd=repo)
                refused = self.git("push", "-q", "origin", f"refs/tags/{tag}", cwd=repo, check=False)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(b"not a commit", refused.stderr)
                listed = self.git("ls-remote", "--tags", str(remote), cwd=repo).stdout.decode()
                self.assertNotIn(tag, listed)

    def test_pre_push_refuses_a_key_in_a_commit_message(self):
        repo, remote = self.repo_with_remote()
        message = "notes\n\n" + self.fx.ec_private_pem.decode()
        self.git("commit", "-q", "--no-verify", "--allow-empty", "-m", message, cwd=repo)
        refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"(commit message)", refused.stdout + refused.stderr)

    def test_pre_push_runs_the_pinned_gitleaks_over_the_pushed_commits(self):
        repo, remote = self.repo_with_remote()
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        self.git("push", "-q", "origin", "main", cwd=repo)
        tip = self.head(repo)
        self.assertIn(f"git --no-banner --redact --log-opts={tip} --not --remotes=origin", self.gitleaks_log.read_text())
        self.commit_file(repo, "site/trust-list.json", b'{"version": 1, "entries": []}', "list")
        self.git("push", "-q", "origin", "main", cwd=repo)
        self.assertIn(f"--log-opts={tip}..{self.head(repo)}", self.gitleaks_log.read_text())

    def test_pre_push_refuses_when_gitleaks_finds_something(self):
        repo, remote = self.repo_with_remote()
        self.env["FAKE_GITLEAKS_EXIT"] = "1"
        refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(self.git("ls-remote", str(remote), cwd=repo).stdout, b"")

    def test_pre_push_refuses_an_unpinned_gitleaks(self):
        repo, remote = self.repo_with_remote()
        self.env["FAKE_GITLEAKS_VERSION"] = "8.0.0"
        refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"not the pinned", refused.stderr)
        self.assertFalse(self.gitleaks_log.exists())

    def test_pre_push_without_gitleaks_still_runs_leakscan(self):
        repo, remote = self.repo_with_remote()
        del self.env["GITLEAKS"]
        self.env["PATH"] = os.pathsep.join(
            entry for entry in self.env.get("PATH", "").split(os.pathsep) if not (Path(entry) / "gitleaks").exists()
        )
        pushed = self.git("push", "-q", "origin", "main", cwd=repo)
        self.assertIn(b"gitleaks is not installed", pushed.stderr)
        self.commit_file(repo, "keys/leak.der", self.fx.pkcs8_der, "add a key")
        refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"bin.pkcs8-private-key", refused.stdout + refused.stderr)

    def test_pre_merge_commit_refuses_a_branch_with_a_key_in_its_history(self):
        repo = self.make_hooked_repo()
        self.git("checkout", "-q", "-b", "side", cwd=repo)
        self.commit_file(repo, "keys/leak.der", self.fx.pkcs8_der, "add a key")
        self.delete_file(repo, "keys/leak.der", "remove it again")
        self.git("checkout", "-q", "main", cwd=repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        before = self.head(repo)
        refused = self.git("merge", "--no-ff", "-m", "merge", "side", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"bin.pkcs8-private-key", refused.stdout + refused.stderr)
        self.assertEqual(self.head(repo), before)


# --------------------------------------------------------------------------
# Review round 2, Ma1: key material behind compression, CBOR and member names.
# One test per case of the reviewer's generator; each one fails on the
# round-1 scanner (f14227d9).
# --------------------------------------------------------------------------

B45_DIGITS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
B58_DIGITS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
# Member names assembled from fragments (see the module docstring).
PRIVATE_KEY_NAME = "private" + "Key"
SECRET_KEY_MULTIBASE = "secret" + "KeyMultibase"
SEED = "se" + "ed"


def base45(data: bytes) -> str:
    out = []
    for index in range(0, len(data), 2):
        pair = data[index : index + 2]
        value = int.from_bytes(pair, "big")
        digits = 3 if len(pair) == 2 else 2
        for _ in range(digits):
            value, digit = divmod(value, 45)
            out.append(B45_DIGITS[digit])
    return "".join(out)


def base58(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, digit = divmod(number, 58)
        out = B58_DIGITS[digit] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


def deflate(data: bytes, wbits: int = 15) -> bytes:
    """zlib (wbits 15) or raw deflate (-15) with fixed Huffman codes."""
    packer = zlib.compressobj(9, zlib.DEFLATED, wbits, 9, zlib.Z_FIXED)
    return packer.compress(data) + packer.flush()


def raw_deflate(data: bytes) -> bytes:
    return deflate(data, -15)


class CompressedKeyTests(ScanCase):
    def packed(self, packer) -> bytes:
        """The key, compressed so that none of its bytes survive verbatim.

        For a short incompressible input such as one DER key, zlib emits a
        stored block (even with Z_FIXED, when storing is smaller), which
        leaves the key verbatim in the stream; the round-1 scanner then
        finds it by accident.  Two copies make Huffman coding the cheaper
        block, so the first copy is coded and the second is a match."""
        packed = packer(self.fx.pkcs8_der * 2)
        for start in range(0, len(self.fx.pkcs8_der) - 8, 8):
            self.assertNotIn(self.fx.pkcs8_der[start : start + 8], packed)
        return packed

    def test_zlib_of_pkcs8_in_base64_in_json_aborts(self):  # gen a1
        self.write("site/a1.json", json.dumps({"blob": b64(self.packed(deflate))}))
        self.assert_rule("site/a1.json", "bin.pkcs8-private-key")

    def test_raw_deflate_of_pkcs8_in_base64_in_json_aborts(self):  # gen a2
        self.write("site/a2.json", json.dumps({"blob": b64(self.packed(raw_deflate))}))
        self.assert_rule("site/a2.json", "bin.pkcs8-private-key")

    def test_zlib_in_a_private_png_chunk_aborts(self):  # gen a12
        self.write("site/a12.png", make_png(extra=png_chunk(b"prVt", self.packed(deflate))))
        self.assert_rule("site/a12.png", "bin.pkcs8-private-key")

    def test_raw_deflate_in_a_private_png_chunk_aborts(self):
        self.write("images/raw.png", make_png(extra=png_chunk(b"prVt", raw_deflate(self.fx.ec_private_pem))))
        self.assert_rule("images/raw.png", "text.private-key")

    def test_raw_deflate_in_a_jpeg_comment_aborts(self):
        comment = raw_deflate(self.fx.ec_private_pem)
        segment = b"\xff\xfe" + struct.pack(">H", len(comment) + 2) + comment
        self.write("site/credentials/c.jpg", JPEG_1X1[:2] + segment + JPEG_1X1[2:])
        self.assert_rule("site/credentials/c.jpg", "text.private-key")

    def test_zlib_in_a_byte_string_of_an_mdoc_aborts(self):  # gen a14
        inner = cbor2.dumps({"k": self.packed(deflate)})
        self.write("site/a14.mdoc", cbor2.dumps({"x": cbor2.CBORTag(24, inner)}))
        self.assert_rule("site/a14.mdoc", "bin.pkcs8-private-key")

    def test_cut_short_zlib_stream_still_aborts(self):
        packed = self.packed(deflate)[:-6]  # no Adler-32, last bytes lost
        self.write("data/cut.json", json.dumps({"blob": b64(packed)}))
        self.assert_rule("data/cut.json", "bin.pkcs8-private-key")

    def test_zlib_stream_at_an_offset_of_a_binary_aborts(self):
        self.write("blobs/offset.bin", os.urandom(33) + deflate(self.fx.ec_private_pem) + os.urandom(7))
        self.assert_rule("blobs/offset.bin", "text.private-key")

    def test_raw_lzma2_aborts(self):  # gen a9, with content LZMA2 actually compresses
        packed = lzma.compress(self.fx.ec_private_pem * 2, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2}])
        self.assertNotIn(b"PRIV", packed)
        self.write("site/a9.json", json.dumps({"b": b64(packed)}))
        self.assert_rule("site/a9.json", "text.private-key")

    def test_lzma_alone_aborts(self):
        packed = lzma.compress(self.fx.ec_private_pem * 2, format=lzma.FORMAT_ALONE)
        self.write("blobs/key.lzma.bin", packed)
        self.assert_rule("blobs/key.lzma.bin", "text.private-key")

    def test_inflation_bomb_is_a_limit(self):
        self.write("blobs/bomb.bin", zlib.compress(b"\x00" * (leakscan.MAX_READ + 1024), 9))
        self.assert_rule("blobs/bomb.bin", "scan.limit")


class CborKeyTests(ScanCase):
    def test_jwk_as_a_text_keyed_cbor_map_in_a_cwt_aborts(self):  # gen a5
        self.write("site/a5.cwt", cbor2.dumps(self.fx.private_ec_jwk))
        self.assert_rule("site/a5.cwt", "cbor.jwk-private-member")

    def test_text_keyed_cbor_jwk_at_an_offset_aborts(self):
        self.write("blobs/jwk.bin", b"\x00" * 9 + cbor2.dumps(self.fx.private_ec_jwk) + b"\x00" * 5)
        self.assert_rule("blobs/jwk.bin", "cbor.jwk-private-member")

    def test_non_canonical_cose_key_aborts(self):  # gen a6
        # Label -4 as 0x38 0x03, kty as 0x18 0x02; byte strings that keep the
        # round-1 pre-filter from matching by chance.
        x, y, scalar = bytes(range(0x30, 0x50)), bytes(range(0x01, 0x21)), bytes(range(0x21, 0x41))
        key = b"\xa5\x01\x18\x02\x20\x01\x21\x58\x20" + x + b"\x22\x58\x20" + y + b"\x38\x03\x58\x20" + scalar
        self.assertEqual(cbor2.loads(key)[-4], scalar)
        self.write("site/a6.cwt", key)
        findings = self.assert_rule("site/a6.cwt", "bin.cose-key-private")
        self.assertIn("cbor.cose-key-private", self.rules_for(findings, "site/a6.cwt"))

    def test_symmetric_cose_key_at_an_offset_aborts(self):  # mutant J
        key = cbor2.dumps({1: 4, -1: os.urandom(32)})
        self.write("blobs/mac.bin", b"\x00" * 9 + key + b"\x00" * 3)
        self.assert_rule("blobs/mac.bin", "bin.cose-key-private")

    def test_cose_key_behind_a_tag_cbor2_rejects_aborts(self):
        # An epoch date cbor2 cannot interpret stops cbor2; the structural
        # reader still walks the map next to it.
        key = {1: 2, -1: 1, -2: self.fx.x, -3: self.fx.y, -4: self.fx.scalar}
        blob = b"\x82" + b"\xc1\x1b\xff\xff\xff\xff\xff\xff\xff\xff" + cbor2.dumps(key)
        self.write("blobs/odd.cbor", blob)
        self.assert_rule("blobs/odd.cbor", "cbor.cose-key-private")

    def test_rsa_cose_key_with_d_only_aborts(self):
        public = self.fx.rsa_key.public_key().public_numbers()
        n = public.n.to_bytes(256, "big")
        key = {1: 3, -1: n, -2: b"\x01\x00\x01", -3: self.fx.rsa_key.private_numbers().d.to_bytes(256, "big")}
        self.write("blobs/rsa.cbor", cbor2.dumps(key))
        self.assert_rule("blobs/rsa.cbor", "cbor.cose-key-private")

    def test_secret_member_in_cbor_aborts(self):
        self.write("site/credentials/k.cwt", cbor2.dumps({"holder": {PRIVATE_KEY_NAME: self.fx.scalar}}))
        self.assert_rule("site/credentials/k.cwt", "cbor.private-member-name")

    def test_shared_reference_cycle_terminates(self):
        self.write("blobs/cycle.cbor", b"\xd8\x1c\x82\xd8\x1d\x00" + cbor2.dumps(self.fx.private_ec_jwk))
        self.assert_rule("blobs/cycle.cbor", "cbor.jwk-private-member")


class MemberNameTests(ScanCase):
    def test_multikey_secret_key_multibase_aborts(self):  # gen a3
        public = b"\x80\x24\x02" + self.fx.x
        document = {"type": "Multikey", "publicKeyMultibase": "z" + base58(public)}
        document[SECRET_KEY_MULTIBASE] = "z" + base58(b"\x86\x26" + self.fx.scalar)
        self.write("site/a3.json", json.dumps(document))
        findings = self.assert_rule("site/a3.json", "json.private-member-name")
        self.assertIn("multibase.private-key", self.rules_for(findings, "site/a3.json"))

    def test_multibase_private_key_under_any_name_aborts(self):
        for value in ("z" + base58(b"\x80\x26" + self.fx.scalar), "u" + b64url(b"\x86\x26" + self.fx.scalar)):
            with self.subTest(prefix=value[0]):
                self.write("site/m.json", json.dumps({"value": value}))
                self.assert_rule("site/m.json", "multibase.private-key")

    def test_private_key_and_seed_members_abort(self):  # gen a4
        for name, value in ((PRIVATE_KEY_NAME, b64(self.fx.scalar)), (SEED, self.fx.scalar.hex()), ("Mne" + "monic", " ".join(["abandon"] * 12))):
            with self.subTest(name=name):
                self.write("site/a4.json", json.dumps({name: value}))
                self.assert_rule("site/a4.json", "json.private-member-name")

    def test_secret_member_assigned_in_javascript_aborts(self):
        self.write("site/verify/k.js", "const holder = { " + PRIVATE_KEY_NAME + ': "' + b64(self.fx.scalar) + '" };\n')
        self.assert_rule("site/verify/k.js", "text.private-member-assignment")

    def test_members_that_cannot_hold_a_key_stay_clean(self):
        self.write("site/s.json", json.dumps({SEED: 42, PRIVATE_KEY_NAME: None, "faceSeed": "TEST-NID-0001-portrait", "seedling": "x" * 40}))
        self.write("site/verify/s.js", "const " + SEED + " = 42; let " + PRIVATE_KEY_NAME + ' = "pkcs8";\n')
        self.assert_clean()


class LooseAndSplitKeyTests(ScanCase):
    def test_js_member_assignments_abort(self):  # gen a7
        x, y, scalar = (b64url(v) for v in (self.fx.x, self.fx.y, self.fx.scalar))
        source = f'const j = {{}}; j.{KTY} = "EC"; j.crv = "P-256"; j.x = "{x}"; j.y = "{y}"; j.{MEMBER_D} = "{scalar}";\n'
        self.write("site/a7.js", source)
        self.assert_rule("site/a7.js", "text.jwk-member-near-kty")

    def test_key_sized_member_far_from_kty_aborts(self):  # gen a17
        page = "<!-- " + MEMBER_D + ": " + b64url(self.fx.scalar) + " -->" + " " * 5000
        page += "<script>const jwk = {" + KTY + ': "EC"};</script>\n'
        self.write("site/a17.html", page)
        self.assert_rule("site/a17.html", "text.jwk-member-key-sized")

    def test_key_split_across_short_json_strings_aborts(self):  # gen a8
        body = b64(self.fx.pkcs8_der)
        self.write("site/a8.json", json.dumps({"parts": [body[i : i + 12] for i in range(0, len(body), 12)]}))
        self.assert_rule("site/a8.json", "bin.pkcs8-private-key")

    def test_key_split_across_js_concatenation_aborts(self):
        body = self.fx.pkcs8_der.hex()
        source = "const k = " + " + ".join(f'"{body[i : i + 10]}"' for i in range(0, len(body), 10)) + ";\n"
        self.write("site/verify/split.js", source)
        self.assert_rule("site/verify/split.js", "bin.pkcs8-private-key")


class MoreEncodingTests(ScanCase):
    def test_base32_aborts(self):  # gen a10
        self.write("site/a10.json", json.dumps({"b": base64.b32encode(self.fx.pkcs8_der).decode()}))
        self.assert_rule("site/a10.json", "bin.pkcs8-private-key")

    def test_lower_case_base32_aborts(self):
        self.write("notes/b32.txt", base64.b32encode(self.fx.pkcs8_der).decode().lower().rstrip("=") + "\n")
        self.assert_rule("notes/b32.txt", "bin.pkcs8-private-key")

    def test_base85_and_ascii85_literals_abort(self):  # gen a11
        for name, encode in (("b85", base64.b85encode), ("a85", base64.a85encode)):
            with self.subTest(encoding=name):
                text = encode(self.fx.pkcs8_der).decode()
                self.write("site/a11.json", json.dumps({"b": text}))
                self.write("site/verify/a11.js", "const b = " + json.dumps(text) + ";\n")
                for rel in ("site/a11.json", "site/verify/a11.js"):
                    self.assert_rule(rel, "bin.pkcs8-private-key")

    def test_base45_aborts(self):  # gen a15
        self.write("site/a15.json", json.dumps({"qr": base45(self.fx.pkcs8_der)}))
        self.assert_rule("site/a15.json", "bin.pkcs8-private-key")

    def test_base45_glued_to_text_aborts(self):
        self.write("notes/qr.txt", "QR: " + base45(deflate(self.fx.pkcs8_der)) + "\n")
        self.assert_rule("notes/qr.txt", "bin.pkcs8-private-key")

    def test_percent_encoded_pem_key_aborts(self):  # mutant I
        encoded = "".join(f"%{byte:02X}" for byte in self.fx.ec_private_pem)
        self.write("notes/link.txt", "https://example.invalid/?k=" + encoded + "\n")
        self.assert_rule("notes/link.txt", "text.private-key")


# --------------------------------------------------------------------------
# Review round 2, m1 and nits: the vendor manifest, .wasm, CNAME and .diag.
# --------------------------------------------------------------------------

PK_LABEL = "PRIV" + "ATE KEY"
VENDOR_LIB = "site/vendor/demo-lib-1.0.0.min.js"
# The tool's constants, restated so the tests also run against older copies.
VENDOR_MANIFEST = "tools/vendor-manifest.txt"
EXPECTED_CNAME = "pki.loremipsum.co.in"


def manifest_line(rel: str, data: bytes) -> str:
    return f"{hashlib.sha256(data).hexdigest()}  {rel}\n"


def vendor_library() -> bytes:
    """What the S-04 libraries legitimately carry (measured on pkijs 4.0.1,
    @peculiar/x509 3.1.0, @owf/mdoc 0.11.0, zxing-wasm 3.1.8 and
    barcode-detector 3.2.5): option names with the secret words, a constant
    whose value is the word itself (pkijs), a JSON-quoted member named like a
    JWK private member in an object that is no JWK, a minifier's one-letter
    variable holding a 64-hex digest in a template literal, and the PEM
    armour strings a parser looks for."""
    return (
        "/*! demo-lib 1.0.0 | MIT */\n"
        "function load(o){if(!o." + SECRET_WORD + ")throw new Error('" + SECRET_WORD.capitalize() + " required');}\n"
        "const " + SECRET_WORD.upper() + ' = "' + SECRET_WORD + '";\n'
        'var T={"' + MEMBER_D + '":0,"x":1};\n'
        "var " + MEMBER_D + "=`" + hashlib.sha256(b"demo.wasm").hexdigest() + "`;\n"
        "var H='-----BEGIN " + PK_LABEL + "-----',F='-----END " + PK_LABEL + "-----';\n"
    ).encode()


def keyed_vendor_library(fx) -> bytes:
    """The review's repro (Mi1): a library with a JWK written as a JS literal,
    a seed and a key-store secret appended."""
    jwk = (
        KTY + ':"EC",crv:"P-256",x:"' + b64url(fx.x) + '",y:"' + b64url(fx.y) + '",'
        + MEMBER_D + ':"' + b64url(fx.scalar) + '"'
    )
    return vendor_library() + (
        "var K={" + jwk + "};\n"
        'var S={"' + SEED + '":"' + fx.scalar.hex() + '"};\n'
        'var C={"keystore' + SECRET_WORD.capitalize() + '":"' + fx.store_secret + '"};\n'
    ).encode()


class VendorManifestTests(ScanCase):
    # What the narrow set switches off (VENDOR_NARROWED_RULES and the PEM
    # marker); vendor_library() trips each of them when it is not listed.
    HEURISTICS = {"text.secret-word", "text.private-key", "text.jwk-private-member", "text.jwk-member-key-sized"}

    def vendor(self, data: bytes, *, listed: bytes | None = None, manifest: str | None = None):
        self.write(VENDOR_LIB, data)
        self.write(VENDOR_MANIFEST, manifest if manifest is not None else manifest_line(VENDOR_LIB, data if listed is None else listed))

    def test_unlisted_vendored_file_gets_every_rule(self):
        self.write(VENDOR_LIB, vendor_library())
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertTrue(self.HEURISTICS <= self.rules_for(findings, VENDOR_LIB), findings)

    def test_listed_vendored_file_with_word_triggers_passes(self):
        self.vendor(vendor_library())
        self.assert_clean()

    def test_listed_file_with_a_pem_key_appended_aborts(self):
        data = vendor_library() + b"\n/*\n" + self.fx.ec_private_pem + b"*/\n"
        self.vendor(data)  # the manifest even names the new bytes
        self.assert_rule(VENDOR_LIB, "text.private-key")

    def test_listed_file_keeps_the_key_material_rules(self):
        library = vendor_library()
        for name, tail, rule in (
            ("pkcs8 base64", b"var k='" + b64(self.fx.pkcs8_der).encode() + b"';\n", "bin.pkcs8-private-key"),
            ("jwk json", b"var k=" + json.dumps(self.fx.private_ec_jwk).encode() + b";\n", "json.jwk-private-member"),
            ("zlib", b"var z='" + b64(deflate(self.fx.sec1_der)).encode() + b"';\n", "bin.ec-private-key"),
            ("encrypted pem", self.fx.encrypted_pem, "text.private-key"),
        ):
            with self.subTest(name=name):
                self.vendor(library + tail)
                self.assert_rule(VENDOR_LIB, rule)

    def test_hash_mismatch_gets_every_rule(self):
        self.vendor(vendor_library() + b"// one more line\n", listed=vendor_library())
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertTrue(self.HEURISTICS <= self.rules_for(findings, VENDOR_LIB), findings)

    def test_a_bad_manifest_is_a_finding_and_narrows_nothing(self):
        data = vendor_library()
        line = manifest_line(VENDOR_LIB, data)
        sha = line.split()[0]
        for name, manifest in (
            ("outside site/vendor", line + f"{sha}  site/verify/app.js\n"),
            ("dot-dot", line + f"{sha}  site/vendor/../verify/app.js\n"),
            ("itself", line + f"{sha}  {VENDOR_MANIFEST}\n"),
            ("duplicate", line + line),
            ("malformed", line + "not a manifest line\n"),
            ("upper-case hash", line.replace(sha, sha.upper())),
        ):
            with self.subTest(name=name):
                self.vendor(data, manifest=manifest)
                result, findings = self.run_scan("--tree", str(self.root))
                self.assertEqual(result.returncode, 1)
                self.assertIn("vendor.manifest", self.rules_for(findings, VENDOR_MANIFEST))
                self.assertIn("text.secret-word", self.rules_for(findings, VENDOR_LIB))

    def test_listing_a_file_outside_site_vendor_narrows_nothing(self):
        data = vendor_library()
        self.write("site/verify/lib.js", data)
        self.write(VENDOR_MANIFEST, manifest_line("site/verify/lib.js", data))
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertIn("text.secret-word", self.rules_for(findings, "site/verify/lib.js"))

    def test_the_repository_manifest_parses(self):
        # A listing is pushed before its file (it counts only once it is
        # published, D-S01-1), so a listed path may not exist yet; one that
        # exists must match.
        entries, problem = leakscan.parse_vendor_manifest((REPO_ROOT / VENDOR_MANIFEST).read_bytes())
        self.assertIsNone(problem)
        for rel, sha in entries.items():
            with self.subTest(path=rel):
                if (REPO_ROOT / rel).exists():
                    self.assertEqual(hashlib.sha256((REPO_ROOT / rel).read_bytes()).hexdigest(), sha)


class SurvivingMutantTests(ScanCase):
    """m5: the review's mutants that the round-1 suite let through."""

    def test_utf16_jwk_with_non_latin_text_aborts(self):  # mutant B
        # U+2022 and U+201C are 22 20 and 1C 20 in UTF-16-LE: stripping the
        # NULs leaves a stray quote, so only the UTF-16 decode parses as JSON.
        jwk = dict(self.fx.private_ec_jwk, kid="\u2022 holder \u201c1\u201d")
        self.write("holder/jwk16.json", json.dumps(jwk, ensure_ascii=False).encode("utf-16"))
        self.assert_rule("holder/jwk16.json", "json.jwk-private-member")

    def test_cose_key_with_a_text_crv_aborts(self):
        # crv is int / tstr (RFC 9053 section 7.1); a text curve name is legal.
        key = cbor2.dumps({1: 2, -1: "P-256", -2: self.fx.x, -3: self.fx.y, -4: self.fx.scalar})
        self.write("site/k.cwt", key)
        findings = self.assert_rule("site/k.cwt", "cbor.cose-key-private")
        self.assertIn("bin.cose-key-private", self.rules_for(findings, "site/k.cwt"))
        self.write("site/k.cwt", b"\x82\x01" + key)  # not at offset 0
        self.assert_rule("site/k.cwt", "bin.cose-key-private")

    def test_maps_without_a_cose_key_shape_pass(self):  # mutant AN
        # An RSA kty with no modulus, an EC2 kty whose -1 is a byte string:
        # what random bytes in a photo look like, not a COSE_Key.
        for name, value in (
            ("rsa without n", {1: 3, -5: bytes(range(16))}),
            ("ec2 with a byte-string -1", {1: 2, -1: bytes(range(8)), -4: bytes(range(32))}),
        ):
            with self.subTest(name=name):
                self.write("blobs/noise.bin", b"\x00" * 5 + cbor2.dumps(value) + b"\x00" * 5)
                self.write("site/credentials/n.cwt", cbor2.dumps([value]))
                self.assert_clean()

    def test_short_curve_ec_private_key_aborts(self):  # mutant P
        # SEC1 ECPrivateKey on secp192r1: a 24-byte scalar.
        body = b"\x02\x01\x01\x04\x18" + os.urandom(24) + b"\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x01"
        self.write("keys/p192.der", b"\x30" + bytes([len(body)]) + body)
        self.assert_rule("keys/p192.der", "bin.ec-private-key")


class VendorManifestGitTests(GitCase):
    def test_staged_mode_reads_the_manifest_from_the_index(self):
        repo = self.make_repo()
        data = vendor_library()
        (repo / "site" / "vendor").mkdir()
        (repo / VENDOR_LIB).write_bytes(data)
        (repo / "tools").mkdir()
        (repo / VENDOR_MANIFEST).write_text(manifest_line(VENDOR_LIB, data))
        self.git("add", "-A", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))
        # The work-tree manifest does not count, only the staged one.
        (repo / VENDOR_MANIFEST).write_text("")
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))
        self.git("add", "-A", cwd=repo)
        result, findings = run_tool("--staged", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("text.secret-word", self.rules_for(findings, VENDOR_LIB))

    def test_range_mode_judges_commits_by_the_listings_published_before_it(self):  # Mi1
        repo = self.make_repo()
        start = self.head(repo)
        data = vendor_library()
        self.commit_file(repo, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data).encode(), "manifest")
        listed = self.head(repo)
        self.commit_file(repo, VENDOR_LIB, data, "vendor")
        vendored = self.head(repo)
        # One push holding the listing and the file: the listing does not count yet.
        result, findings = run_tool("--range", f"{start}..HEAD", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("text.secret-word", self.rules_for(findings, f"{vendored[:12]}:{VENDOR_LIB}"))
        # The next push: the listing is in the range's base.
        result, findings = run_tool("--range", f"{listed}..HEAD", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))
        # A changed file gets every rule again, whatever the manifest says.
        self.commit_file(repo, VENDOR_LIB, data + b"// patched\n", "patch without the manifest")
        patched = self.head(repo)
        result, findings = run_tool("--range", f"{vendored}..HEAD", cwd=repo)
        self.assertIn("text.secret-word", self.rules_for(findings, f"{patched[:12]}:{VENDOR_LIB}"))
        # Approving a key by updating the manifest does not help either.
        keyed = data + b"\n" + self.fx.ec_private_pem
        self.git("reset", "-q", "--hard", vendored, cwd=repo)
        self.commit_file(repo, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, keyed).encode(), "approve the next bytes")
        self.commit_file(repo, VENDOR_LIB, keyed, "key")
        approved = self.head(repo)
        result, findings = run_tool("--range", f"{approved}~1..HEAD", cwd=repo)
        rules = self.rules_for(findings, f"{approved[:12]}:{VENDOR_LIB}")
        self.assertIn("text.private-key", rules)
        self.assertNotIn("text.secret-word", rules, "the listing did narrow the file")

    def test_a_whole_history_approves_nothing_unless_told_what_is_published(self):  # Mi1
        repo = self.make_repo()
        data = vendor_library()
        self.commit_file(repo, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data).encode(), "manifest")
        listed = self.head(repo)
        self.commit_file(repo, VENDOR_LIB, data, "vendor")
        vendored = self.head(repo)
        result, findings = run_tool("--range", "HEAD", cwd=repo)  # a new repository's first push
        self.assertIn("text.secret-word", self.rules_for(findings, f"{vendored[:12]}:{VENDOR_LIB}"))
        for published in (listed, "HEAD"):
            with self.subTest(approved_from=published):
                result, findings = run_tool("--range", "HEAD", "--approved-from", published, cwd=repo)
                self.assertEqual((result.returncode, findings), (0, []))
        result, _ = run_tool("--range", "HEAD", "--approved-from", f"{listed}~1", cwd=repo)
        self.assertEqual(result.returncode, 1)
        result, _ = run_tool("--range", "HEAD", "--approved-from", "no-such-revision", cwd=repo)
        self.assertEqual(result.returncode, 2)

    def test_listings_count_from_every_published_manifest_version(self):  # Mi1
        # An upgrade drops the old line; the old file in history stays approved.
        repo = self.make_repo()
        old, new = vendor_library(), vendor_library() + b"// 1.0.1\n"
        old_lib, new_lib = "site/vendor/demo-lib-1.0.0.min.js", "site/vendor/demo-lib-1.0.1.min.js"
        self.commit_file(repo, VENDOR_MANIFEST, manifest_line(old_lib, old).encode(), "list 1.0.0")
        self.commit_file(repo, old_lib, old, "vendor 1.0.0")
        self.commit_file(repo, VENDOR_MANIFEST, manifest_line(new_lib, new).encode(), "list 1.0.1 instead")
        self.git("rm", "-q", old_lib, cwd=repo)
        self.commit_file(repo, new_lib, new, "vendor 1.0.1")
        result, findings = run_tool("--range", "HEAD", "--approved-from", "HEAD", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))

    def test_a_malformed_manifest_in_the_range_is_reported(self):
        repo = self.make_repo()
        self.commit_file(repo, VENDOR_MANIFEST, b"not a manifest line\n", "bad manifest")
        bad = self.head(repo)
        result, findings = run_tool("--range", "HEAD~1..HEAD", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("vendor.manifest", self.rules_for(findings, f"{bad[:12]}:{VENDOR_MANIFEST}"))


class NitFormatTests(ScanCase):
    WASM = b"\x00asm\x01\x00\x00\x00" + b"\x01\x04\x01\x60\x00\x00"

    def test_wasm_is_allowed_only_under_site_vendor(self):
        self.write("site/vendor/claim169_bg.wasm", self.WASM)
        self.assert_clean()
        self.write("site/verify/claim169_bg.wasm", self.WASM)
        self.assert_rule("site/verify/claim169_bg.wasm", "path.extension")

    def test_wasm_needs_the_magic_and_version_1(self):
        for name, data in (("version 2", b"\x00asm\x02\x00\x00\x00"), ("pe", b"MZ" + b"\x00" * 62), ("empty", b"")):
            with self.subTest(name=name):
                self.write("site/vendor/x.wasm", data)
                self.assert_rule("site/vendor/x.wasm", "format.wasm")

    def test_wasm_is_still_scanned_for_keys(self):
        self.write("site/vendor/x.wasm", self.WASM + self.fx.pkcs8_der)
        self.assert_rule("site/vendor/x.wasm", "bin.pkcs8-private-key")

    def test_cname_is_pinned_to_the_pages_host(self):
        for text in (EXPECTED_CNAME, EXPECTED_CNAME + "\n"):
            with self.subTest(text=text):
                self.write("site/CNAME", text)
                self.assert_clean()
        for text in (
            "credentials.loremipsum.co.in\n",
            EXPECTED_CNAME.upper() + "\n",
            EXPECTED_CNAME + ".\n",
            EXPECTED_CNAME + "\r\n",
            EXPECTED_CNAME + "\n\n",
            " " + EXPECTED_CNAME + "\n",
            "example.org\n",
        ):
            with self.subTest(text=text):
                self.write("site/CNAME", text)
                self.assert_rule("site/CNAME", "format.cname")

    def test_diag_is_published_as_text(self):
        device_key = "{1: 2, -1: 1, -2: h'" + self.fx.x.hex() + "', -3: h'" + self.fx.y.hex() + "'}"
        self.write("site/credentials/mdl-1.diag", '{"deviceKeyInfo": {"deviceKey": ' + device_key + "}}\n")
        self.assert_clean()
        self.write("site/credentials/bad.diag", b"{}\x00\n")
        self.assert_rule("site/credentials/bad.diag", "format.text")

    def test_diag_with_a_private_cose_key_aborts(self):
        key = "{1: 2, -1: 1, -2: h'" + self.fx.x.hex() + "', -3: h'" + self.fx.y.hex() + "', -" + "4: h'" + self.fx.scalar.hex() + "'}"
        self.write("site/credentials/mdl-1.diag", key + "\n")
        self.assert_rule("site/credentials/mdl-1.diag", "text.cose-key-private")


# --------------------------------------------------------------------------
# Review round 2, m3, m4, m5: refs that are not commits, messages, merges and
# the tree base.
# --------------------------------------------------------------------------


class RangeRoundTwoTests(GitCase):
    def key_blob(self, repo: Path) -> str:
        path = self.root / "outside.der"
        path.write_bytes(self.fx.pkcs8_der)
        return self.git("hash-object", "-w", str(path), cwd=repo).stdout.decode().strip()

    def test_tag_pointing_at_a_blob_or_a_tree_is_refused(self):  # m3
        repo = self.make_repo()
        blob = self.key_blob(repo)
        self.git("tag", "light-blob", blob, cwd=repo)
        self.git("tag", "-a", "-m", "a tag", "annotated-blob", blob, cwd=repo)
        self.git("tag", "light-tree", "HEAD^{tree}", cwd=repo)
        for revision in ("light-blob", "annotated-blob", "light-tree", "main..light-blob", blob):
            with self.subTest(revision=revision):
                result, findings = run_tool("--range", revision, cwd=repo)
                self.assertEqual(result.returncode, 1, (findings, result.stderr.decode()))
                self.assertIn("ref.not-a-commit", {f["rule"] for f in findings})

    def test_tag_message_is_scanned(self):  # m4
        repo = self.make_repo()
        self.git("tag", "-a", "-m", "release 1", "v1", cwd=repo)
        result, findings = run_tool("--range", "v1", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))
        self.git("tag", "-a", "-m", "release 2\n\n" + self.fx.ec_private_pem.decode(), "v2", cwd=repo)
        tag = self.head(repo, "refs/tags/v2")
        result, findings = run_tool("--range", "v2", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("text.private-key", self.rules_for(findings, f"{tag[:12]}:(tag message)"))

    def test_commit_message_is_scanned(self):  # m4
        repo = self.make_repo()
        self.git("commit", "-q", "--no-verify", "--allow-empty", "-m", "notes\n\n" + self.fx.ec_private_pem.decode(), cwd=repo)
        commit = self.head(repo)
        self.git("commit", "-q", "--no-verify", "--allow-empty", "-m", "later", cwd=repo)
        result, findings = run_tool("--range", "HEAD", cwd=repo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("text.private-key", self.rules_for(findings, f"{commit[:12]}:(commit message)"))
        result, findings = run_tool("--range", f"{commit}..HEAD", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))

    def test_key_written_by_a_merge_resolution_fails(self):  # m5, mutant C
        repo = self.make_repo()
        self.commit_file(repo, "notes/a.txt", b"base\n", "base")
        self.git("checkout", "-q", "-b", "side", cwd=repo)
        self.commit_file(repo, "notes/a.txt", b"side\n", "side")
        self.git("checkout", "-q", "main", cwd=repo)
        self.commit_file(repo, "notes/a.txt", b"main\n", "main")
        conflicted = self.git("merge", "-q", "--no-ff", "side", cwd=repo, check=False)
        self.assertNotEqual(conflicted.returncode, 0)
        (repo / "notes" / "a.txt").write_bytes(self.fx.ec_private_pem)
        self.git("add", "notes/a.txt", cwd=repo)
        self.git("commit", "-q", "--no-verify", "-m", "merge", cwd=repo)
        merge = self.head(repo)
        result, findings = run_tool("--range", "HEAD^1..HEAD", cwd=repo)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertIn("text.private-key", self.rules_for(findings, f"{merge[:12]}:notes/a.txt"))

    def test_merge_is_diffed_against_every_parent(self):
        # A file the merge takes unchanged from its second parent is not in a
        # combined (--cc) diff; -m still shows it against the first parent.
        repo = self.make_repo()
        self.git("checkout", "-q", "-b", "side", cwd=repo)
        self.commit_file(repo, "keys/k.der", self.fx.pkcs8_der, "side key")
        self.git("checkout", "-q", "main", cwd=repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        self.git("merge", "-q", "--no-ff", "--no-verify", "-m", "merge", "side", cwd=repo)
        merge = self.head(repo)
        result, findings = run_tool("--range", "side..HEAD", cwd=repo)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertIn("bin.pkcs8-private-key", self.rules_for(findings, f"{merge[:12]}:keys/k.der"))


class TreeBaseTests(GitCase):
    def plant(self, directory: Path):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "evil.exe").write_bytes(b"MZ")

    def test_subdirectory_of_site_inside_git_is_published(self):  # m5, mutant F
        repo = self.make_repo()
        self.plant(repo / "site" / "x509")
        for args, cwd in ((("--tree", "site/x509"), repo), (("--tree", str(repo / "site" / "x509")), self.root)):
            with self.subTest(args=args):
                result, findings = run_tool(*args, cwd=cwd)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(self.rules_for(findings, "site/x509/evil.exe"), {"path.extension"})

    def test_a_site_directory_elsewhere_in_git_is_not_published(self):  # m5, mutant F
        repo = self.make_repo()
        self.plant(repo / "docs" / "site")
        result, findings = run_tool("--tree", "docs/site", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))
        result, findings = run_tool("--tree", "docs", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))

    def test_subdirectory_of_site_outside_git_is_published(self):
        base = self.root / "x"
        self.plant(base / "site" / "sub")
        result, findings = run_tool("--tree", str(base / "site" / "sub"), cwd=self.root)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.rules_for(findings, "site/sub/evil.exe"), {"path.extension"})


# --------------------------------------------------------------------------
# Review round 2, m6: tools/check-hooks.sh.
# --------------------------------------------------------------------------


class CheckHooksTests(GitCase):
    def hooked(self) -> Path:
        repo = self.make_repo()
        shutil.copytree(HOOKS, repo / ".githooks")
        return repo

    def check(self, cwd: Path):
        return subprocess.run(["sh", str(CHECK_HOOKS)], cwd=str(cwd), env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

    def test_unset_hooks_path_fails(self):
        repo = self.hooked()
        for cwd in (repo, repo / ".githooks"):  # even run from inside .githooks
            with self.subTest(cwd=cwd.name):
                result = self.check(cwd)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"config core.hooksPath .githooks", result.stderr)

    def test_hooks_path_set_passes(self):
        repo = self.hooked()
        for value in (".githooks", str(repo / ".githooks"), "./.githooks/"):
            with self.subTest(value=value):
                self.git("config", "core.hooksPath", value, cwd=repo)
                self.assertEqual(self.check(repo).returncode, 0)
                (repo / "site" / "deep").mkdir(exist_ok=True)
                self.assertEqual(self.check(repo / "site" / "deep").returncode, 0)

    def test_hooks_path_elsewhere_fails(self):
        repo = self.hooked()
        (repo / "other").mkdir()
        for value in (".git/hooks", "other", "missing"):
            with self.subTest(value=value):
                self.git("config", "core.hooksPath", value, cwd=repo)
                self.assertEqual(self.check(repo).returncode, 1)

    def test_missing_or_non_executable_hook_fails(self):
        repo = self.hooked()
        self.git("config", "core.hooksPath", ".githooks", cwd=repo)
        (repo / ".githooks" / "pre-push").chmod(0o644)
        self.assertEqual(self.check(repo).returncode, 1)
        (repo / ".githooks" / "pre-push").unlink()
        self.assertEqual(self.check(repo).returncode, 1)

    def test_outside_git_exits_2(self):
        plain = self.root / "plain"
        plain.mkdir()
        self.assertEqual(self.check(plain).returncode, 2)


# --------------------------------------------------------------------------
# Review round 3 (of b10f7a75).  Each test fails on b10f7a75's scanner,
# hooks, scripts or workflows; README "Decisions" D-S01-1 and D-S01-6.
# --------------------------------------------------------------------------


def gzip_member(data: bytes, *, xfl=None, os_byte=None, name=None) -> bytes:
    """gzip.compress with mtime 0, with the header bytes an encoder chooses
    patched: XFL (byte 8), OS (byte 9) and an FNAME field.  zlib 1.2.12 and
    later write OS 0x13 on Apple, so the unpatched header differs by
    platform; every test patches it."""
    packed = bytearray(gzip.compress(data, mtime=0))
    if xfl is not None:
        packed[8] = xfl
    if os_byte is not None:
        packed[9] = os_byte
    if name is not None:
        packed[3] |= 0x08
        packed[10:10] = name + b"\0"
    return bytes(packed)


class GzipTests(ScanCase):  # Ma2
    VARIANTS = {
        "OS 0x13 (zlib on Apple)": dict(os_byte=0x13),
        "OS 0x0e": dict(os_byte=0x0E),
        "XFL 0x01": dict(xfl=0x01),
        "FNAME, OS 0x13": dict(name=b"a.txt", os_byte=0x13),
    }

    def pem_member(self, **header) -> bytes:
        packed = gzip_member(self.fx.ec_private_pem * 2, **header)
        self.assertNotIn(b"PRIV", packed)
        return packed

    def test_every_header_variant_is_read_wherever_it_sits(self):
        for variant, header in self.VARIANTS.items():
            packed = self.pem_member(**header)
            placements = {
                "blobs/k.gz.bin": packed,
                "site/k.json": json.dumps({"b": b64(packed)}),
                "site/k.png": make_png(extra=png_chunk(b"prVt", packed)),
                "site/k.cwt": cbor2.dumps({"b": packed}),
                "blobs/k-prefixed.bin": b"\x07" * 7 + packed + b"\x00" * 5,
                "blobs/k-second-member.bin": gzip_member(b"TEST ONLY " * 8, **header) + packed,
            }
            for rel, data in placements.items():
                with self.subTest(variant=variant, placement=rel):
                    shutil.rmtree(self.root, ignore_errors=True)
                    self.write(rel, data)
                    self.assert_rule(rel, "text.private-key")

    def test_a_cut_short_member_at_offset_0_still_aborts(self):
        packed = self.pem_member(os_byte=0x13)[:-12]  # the trailer and the tail are lost
        self.write("site/cut.json", json.dumps({"b": b64(packed)}))
        self.assert_rule("site/cut.json", "text.private-key")

    def test_away_from_offset_0_only_a_verified_member_is_decoded_further(self):
        # D-S01-4: away from offset 0 a member is decoded further only when
        # its CRC-32 and ISIZE verify, so random bytes that merely start like
        # a member never snowball into decodes; a broken one gets the binary
        # rules on its output and nothing else (round 4, m4; README, Limits).
        packed = self.pem_member(os_byte=0x13)
        self.write("blobs/member.bin", b"\x07" * 7 + packed)
        self.assert_rule("blobs/member.bin", "text.private-key")
        broken = bytearray(packed)
        broken[-8] ^= 0xFF  # the CRC-32
        self.write("blobs/member.bin", b"\x07" * 7 + bytes(broken))
        self.assert_clean("blobs/member.bin")

    def test_raw_deflate_inside_gzip_is_inflated_too(self):
        # gzip output is headed data, as zlib output is: the headerless
        # decoders still run on it.
        inner = raw_deflate(self.fx.ec_private_pem * 2)
        self.assertNotIn(b"PRIV", inner)
        self.write("blobs/twice.bin", gzip_member(inner, os_byte=0x13))
        self.assert_rule("blobs/twice.bin", "text.private-key")

    def test_gzip_magic_in_random_bytes_is_not_a_finding(self):
        rnd = random.Random(1952)
        for index in range(40):
            junk = bytearray(rnd.randbytes(rnd.randrange(64, 4096)))
            for _ in range(3):
                at = rnd.randrange(0, len(junk) - 10)
                junk[at : at + 4] = b"\x1f\x8b\x08" + bytes([rnd.randrange(32)])
            junk[0:4] = b"\x1f\x8b\x08\x00"
            self.write(f"blobs/junk-{index}.bin", bytes(junk))
        self.assert_clean()


class VendorNarrowingTests(ScanCase):  # Mi1, round 4 m2
    def test_a_listing_narrows_word_and_literal_rules_and_switches_none_off(self):
        self.assertEqual(
            leakscan.VENDOR_NARROWED_RULES,
            {"text.private-key", "text.encrypted-key", "text.secret-word", "text.jwk-private-member", "text.jwk-member-key-sized"},
        )
        self.assertEqual(leakscan.VENDOR_OFF_RULES, frozenset())

    def test_a_listed_file_keeps_the_rules_that_find_keys_written_as_code(self):
        cose = "{1: 2, -1: 1, -" + "4: h'" + self.fx.scalar.hex() + "'}"
        for name, data, expected in (
            (
                "the review's repro",
                keyed_vendor_library(self.fx),
                # The key-store secret is an assignment: the narrowed
                # secret-word rule refuses it too (round 4, m2).
                {"text.jwk-member-near-kty", "json.private-member-name", "text.private-member-assignment", "text.secret-word"},
            ),
            ("COSE_Key in diagnostic notation", vendor_library() + ("var c=`" + cose + "`;\n").encode(), {"text.cose-key-private"}),
        ):
            with self.subTest(name=name):
                self.write(VENDOR_LIB, data)
                self.write(VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data))
                result, findings = self.run_scan("--tree", str(self.root))
                rules = self.rules_for(findings, VENDOR_LIB)
                self.assertEqual(result.returncode, 1)
                self.assertLessEqual(expected, rules)
                if name.startswith("COSE"):
                    # The library's own words stay narrowed.
                    self.assertNotIn("text.secret-word", rules)


class VendorApprovalHookTests(HookCase):  # Mi1, with the real hooks
    def put_listing(self, repo: Path, *pairs):
        (repo / "tools").mkdir(exist_ok=True)
        (repo / VENDOR_MANIFEST).write_text("".join(manifest_line(rel, data) for rel, data in pairs))
        self.git("add", VENDOR_MANIFEST, cwd=repo)

    def put_file(self, repo: Path, rel: str, data: bytes):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
        self.git("add", rel, cwd=repo)

    def commit(self, repo: Path, message: str):
        self.git("commit", "-q", "--no-verify", "-m", message, cwd=repo)

    def push(self, repo: Path, *refs: str):
        return self.git("push", "-q", "origin", *refs, cwd=repo, check=False)

    def test_the_review_repro_is_refused(self):
        repo, _ = self.repo_with_remote()
        self.assertEqual(self.push(repo, "main").returncode, 0)
        data = keyed_vendor_library(self.fx)
        self.put_listing(repo, (VENDOR_LIB, data))
        self.put_file(repo, VENDOR_LIB, data)
        self.commit(repo, "vendor a library")
        refused = self.push(repo, "main")
        self.assertNotEqual(refused.returncode, 0)
        output = refused.stdout + refused.stderr
        for rule in (b"text.jwk-member-near-kty", b"json.private-member-name", b"text.secret-word"):
            self.assertIn(rule, output)

    def test_a_listing_takes_effect_in_the_next_push(self):
        repo, _ = self.repo_with_remote()
        self.assertEqual(self.push(repo, "main").returncode, 0)
        data = vendor_library()
        self.put_listing(repo, (VENDOR_LIB, data))
        self.commit(repo, "list the library")
        self.put_file(repo, VENDOR_LIB, data)
        self.commit(repo, "vendor it")
        refused = self.push(repo, "main")  # both commits in one push
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"text.secret-word", refused.stdout + refused.stderr)
        pushed = self.push(repo, "HEAD~1:main")  # the listing alone
        self.assertEqual(pushed.returncode, 0, pushed.stderr.decode())
        pushed = self.push(repo, "main")  # then the file
        self.assertEqual(pushed.returncode, 0, pushed.stdout.decode() + pushed.stderr.decode())

    def test_a_new_branch_is_judged_by_what_the_remote_already_has(self):
        repo, _ = self.repo_with_remote()
        data = vendor_library()
        self.put_listing(repo, (VENDOR_LIB, data))
        self.commit(repo, "list the library")
        self.assertEqual(self.push(repo, "main").returncode, 0)
        self.git("checkout", "-q", "-b", "feature", cwd=repo)
        self.put_file(repo, VENDOR_LIB, data)
        self.commit(repo, "vendor it")
        pushed = self.push(repo, "feature")
        self.assertEqual(pushed.returncode, 0, pushed.stdout.decode() + pushed.stderr.decode())
        other_lib, other = "site/vendor/other-1.0.0.min.js", vendor_library() + b"// other\n"
        self.git("checkout", "-q", "-b", "other", "main", cwd=repo)
        self.put_listing(repo, (VENDOR_LIB, data), (other_lib, other))
        self.commit(repo, "list another library")
        self.put_file(repo, other_lib, other)
        self.commit(repo, "vendor it")
        refused = self.push(repo, "other")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"text.secret-word", refused.stdout + refused.stderr)

    def test_a_listing_published_on_another_branch_approves_nothing(self):  # round 4 m1
        # The listing went out on its own branch, not on main; the commit that
        # vendors the file sits on a rebased copy of it.  Only main as the
        # remote has it counts, so both pre-push branches refuse.
        repo, _ = self.repo_with_remote()
        self.assertEqual(self.push(repo, "main").returncode, 0)
        data = vendor_library()
        self.git("checkout", "-q", "-b", "listing", cwd=repo)
        self.put_listing(repo, (VENDOR_LIB, data))
        self.commit(repo, "list the library")
        self.assertEqual(self.push(repo, "listing").returncode, 0)
        listed = self.head(repo)
        self.git("checkout", "-q", "main", cwd=repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        self.assertEqual(self.push(repo, "main").returncode, 0)
        self.git("checkout", "-q", "-b", "feature", cwd=repo)
        self.git("cherry-pick", listed, cwd=repo)
        self.assertNotEqual(self.head(repo), listed)
        self.put_file(repo, VENDOR_LIB, data)
        self.commit(repo, "vendor it")
        for refs in ("feature", "feature:main"):  # a new branch, a known one
            with self.subTest(refs=refs):
                refused = self.push(repo, refs)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(b"text.secret-word", refused.stdout + refused.stderr)
        # Once the listing is on main, the same commits pass.
        self.assertEqual(self.push(repo, "feature~1:main").returncode, 0)
        pushed = self.push(repo, "feature:main")
        self.assertEqual(pushed.returncode, 0, pushed.stdout.decode() + pushed.stderr.decode())

    def test_a_merge_accepts_published_listings_only(self):
        repo, _ = self.repo_with_remote()
        self.assertEqual(self.push(repo, "main").returncode, 0)
        self.git("checkout", "-q", "-b", "feature", cwd=repo)
        self.commit_file(repo, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        self.git("checkout", "-q", "main", cwd=repo)
        data = vendor_library()
        self.put_listing(repo, (VENDOR_LIB, data))
        self.commit(repo, "list the library")
        self.assertEqual(self.push(repo, "main").returncode, 0)
        self.put_file(repo, VENDOR_LIB, data)
        self.commit(repo, "vendor it")
        self.assertEqual(self.push(repo, "main").returncode, 0)
        self.git("checkout", "-q", "feature", cwd=repo)
        merged = self.git("merge", "-q", "--no-ff", "-m", "merge main", "main", cwd=repo, check=False)
        self.assertEqual(merged.returncode, 0, merged.stdout.decode() + merged.stderr.decode())
        # A local branch that lists and vendors a file in its own commits.
        other_lib, other = "site/vendor/other-1.0.0.min.js", vendor_library() + b"// other\n"
        self.git("checkout", "-q", "-b", "side", "main", cwd=repo)
        self.put_listing(repo, (VENDOR_LIB, data), (other_lib, other))
        self.commit(repo, "list another library")
        self.put_file(repo, other_lib, other)
        self.commit(repo, "vendor it")
        self.git("checkout", "-q", "feature", cwd=repo)
        before = self.head(repo)
        refused = self.git("merge", "--no-ff", "-m", "merge side", "side", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"text.secret-word", refused.stdout + refused.stderr)
        self.assertEqual(self.head(repo), before)

    def test_a_merge_is_not_approved_by_a_listing_on_heads_side(self):  # round 5 nit
        # HEAD holds a listing that was never pushed; the merged branch
        # vendors the file.  Only the remote's main approves.
        repo, _ = self.repo_with_remote()
        self.assertEqual(self.push(repo, "main").returncode, 0)
        data = vendor_library()
        self.git("checkout", "-q", "-b", "side", cwd=repo)
        self.put_file(repo, VENDOR_LIB, data)
        self.commit(repo, "vendor it")
        self.git("checkout", "-q", "main", cwd=repo)
        self.put_listing(repo, (VENDOR_LIB, data))
        self.commit(repo, "list the library, not pushed")
        before = self.head(repo)
        refused = self.git("merge", "--no-ff", "-m", "merge side", "side", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"text.secret-word", refused.stdout + refused.stderr)
        self.assertEqual(self.head(repo), before)
        self.git("merge", "--abort", cwd=repo, check=False)
        self.assertEqual(self.push(repo, "main").returncode, 0)  # the listing is published
        merged = self.git("merge", "--no-ff", "-m", "merge side", "side", cwd=repo, check=False)
        self.assertEqual(merged.returncode, 0, merged.stdout.decode() + merged.stderr.decode())


class CiApprovalTests(GitCase):  # Mi1, round 4 m1, round 5 MAJ-1, round 6 MINOR 1: tools/ci/push-range.sh --approved-from
    def test_push_range_names_what_is_published_before_the_run(self):
        origin = self.root / "origin.git"
        self.git("init", "-q", "--bare", "-b", "main", str(origin), cwd=self.root)
        work = self.make_repo("work")
        self.git("remote", "add", "origin", str(origin), cwd=work)
        self.git("push", "-q", "origin", "main", cwd=work)
        self.git("checkout", "-q", "-b", "other", cwd=work)
        self.commit_file(work, "site/other.html", b"<!DOCTYPE html><title>o</title>\n", "other")
        self.git("push", "-q", "origin", "other", cwd=work)
        self.git("checkout", "-q", "main", cwd=work)
        self.commit_file(work, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        self.git("push", "-q", "origin", "main", cwd=work)
        # A clone shaped like actions/checkout with fetch-depth 0.
        self.git("clone", "-q", str(origin), "ci", cwd=self.root)
        ci = self.root / "ci"
        # A clone has origin/HEAD, a symbolic ref to the default branch; it
        # must not count as a branch of its own.
        self.assertEqual(self.git("symbolic-ref", "refs/remotes/origin/HEAD", cwd=ci).stdout.strip(), b"refs/remotes/origin/main")
        main_tip, other_tip = self.head(ci, "origin/main"), self.head(ci, "origin/other")
        before = self.head(ci, "origin/main~1")
        script = REPO_ROOT / "tools" / "ci" / "push-range.sh"

        def approved(mode="--approved-from", **env):
            result = subprocess.run(["sh", str(script), mode], cwd=ci, env={**GIT_ENV, **env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            return set(result.stdout.decode().split())

        zero = "0" * 40
        for name, env, expected in (
            # Round 6 MINOR 1: what Pages last deployed and nothing else, for
            # every event and every ref.  Never BEFORE (a branch's previous
            # tip may be a push every check refused), PR_BASE, the run's own
            # commit or origin/main.
            ("push to main", dict(EVENT="push", BEFORE=before, SHA=main_tip, REF="refs/heads/main", DEPLOYED=before), {before}),
            ("push to main, nothing deployed", dict(EVENT="push", BEFORE=before, SHA=main_tip, REF="refs/heads/main"), set()),
            ("push to main, deployed elsewhere", dict(EVENT="push", BEFORE=main_tip, SHA=main_tip, REF="refs/heads/main", DEPLOYED=other_tip), {other_tip}),
            ("first push of main", dict(EVENT="push", BEFORE=zero, SHA=main_tip, REF="refs/heads/main"), set()),
            ("forced push to main", dict(EVENT="push", BEFORE="f" * 40, SHA=main_tip, REF="refs/heads/main"), set()),
            ("push to main, abbreviated deployment", dict(EVENT="push", BEFORE=before, SHA=main_tip, REF="refs/heads/main", DEPLOYED=before[:39]), set()),
            ("new branch", dict(EVENT="push", BEFORE=zero, SHA=other_tip, REF="refs/heads/other"), set()),
            ("new branch, deployed", dict(EVENT="push", BEFORE=zero, SHA=other_tip, REF="refs/heads/other", DEPLOYED=before), {before}),
            ("known branch", dict(EVENT="push", BEFORE=before, SHA=other_tip, REF="refs/heads/other"), set()),
            ("known branch, deployed", dict(EVENT="push", BEFORE=before, SHA=other_tip, REF="refs/heads/other", DEPLOYED=main_tip), {main_tip}),
            ("tag", dict(EVENT="push", BEFORE=zero, SHA=main_tip, REF="refs/tags/v1"), set()),
            ("tag, deployed", dict(EVENT="push", BEFORE=zero, SHA=main_tip, REF="refs/tags/v1", DEPLOYED=before), {before}),
            ("pull request", dict(EVENT="pull_request", PR_BASE=before, PR_HEAD=other_tip, SHA="x"), set()),
            ("pull request, deployed", dict(EVENT="pull_request", PR_BASE=before, PR_HEAD=other_tip, SHA="x", DEPLOYED=main_tip), {main_tip}),
            ("manual run", dict(EVENT="workflow_dispatch", BEFORE="", SHA=main_tip, REF="refs/heads/main", DEPLOYED=before), {before}),
            ("manual run, nothing deployed", dict(EVENT="workflow_dispatch", SHA=main_tip, REF="refs/heads/main", DEPLOYED=""), set()),
            ("manual run, unknown commit", dict(EVENT="workflow_dispatch", SHA=main_tip, REF="refs/heads/main", DEPLOYED="e" * 40), set()),
            ("manual run, not a commit name", dict(EVENT="workflow_dispatch", SHA=main_tip, REF="refs/heads/main", DEPLOYED="main"), set()),
            ("the sweep", dict(EVENT="schedule", SHA=main_tip, REF="refs/heads/main", DEPLOYED=before), {before}),
        ):
            with self.subTest(name=name):
                self.assertEqual(approved(**env), expected)
        # One mode: the old --pages is gone, and an unknown option fails
        # rather than printing a range a caller might read as approvals.
        result = subprocess.run(["sh", str(script), "--pages"], cwd=ci, env={**GIT_ENV, "DEPLOYED": before}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual((result.returncode, result.stdout), (2, b""))


def workflow_steps(text: str):
    """The steps of a workflow file, as text, in order."""
    return re.split(r"\n(?=      - name: )", text)[1:]


def run_scripts(step: str):
    """The shell script of every run: key in a step or a workflow, inline or block."""
    lines = step.splitlines()
    scripts = []
    for index, line in enumerate(lines):
        match = re.match(r"^(\s*)run:\s*(.*)$", line)
        if match is None:
            continue
        indent, rest = len(match.group(1)), match.group(2)
        if rest not in ("|", "|-", ">", ">-"):
            scripts.append(rest + "\n")
            continue
        body = []
        for following in lines[index + 1 :]:
            if following.strip() and len(following) - len(following.lstrip()) <= indent:
                break
            body.append(following)
        depth = min(len(line) - len(line.lstrip()) for line in body if line.strip())
        scripts.append("\n".join(line[depth:] for line in body) + "\n")
    return scripts


class WorkflowTagScanTests(GitCase):  # Mi2
    MARKER = 'leakscan.py --range "$RANGE"'

    def step(self) -> str:
        scan = (REPO_ROOT / ".github" / "workflows" / "leakscan.yml").read_text()
        steps = [step for step in workflow_steps(scan) if self.MARKER in step]
        self.assertEqual(len(steps), 1)
        return steps[0]

    def test_the_step_takes_the_ref_from_the_environment_only(self):
        step = self.step()
        self.assertIn("REF: ${{ github.ref }}", step)
        self.assertIn("AFTER: ${{ github.event.after }}", step)
        script = "".join(run_scripts(step))
        self.assertIn("refs/tags/*)", script)
        self.assertIn('--range "$AFTER"', script)
        self.assertNotIn('--range "$REF"', script)  # a lightweight tag after actions/checkout
        for script in run_scripts(step):
            self.assertNotIn("${{", script)

    def test_no_expression_reaches_a_shell_script_in_either_workflow(self):
        # Multi-line run blocks included; WorkflowTests checks one-line runs.
        for name in ("leakscan.yml", "pages.yml"):
            text = (REPO_ROOT / ".github" / "workflows" / name).read_text()
            scripts = [script for step in workflow_steps(text) for script in run_scripts(step)]
            self.assertGreater(len(scripts), 3, name)
            for script in scripts:
                with self.subTest(workflow=name, script=script.splitlines()[0]):
                    self.assertNotIn("${{", script)

    def test_both_workflows_pass_the_published_history_as_approvals(self):
        scan = (REPO_ROOT / ".github" / "workflows" / "leakscan.yml").read_text()
        self.assertIn("push-range.sh --approved-from", scan)
        self.assertIn('--approved-from "$rev"', "".join(run_scripts(self.step())))
        self.assertNotIn("github.head_ref", scan)  # round 4 m1: no sibling branch approves
        pages = (REPO_ROOT / ".github" / "workflows" / "pages.yml").read_text()
        steps = [step for step in workflow_steps(pages) if "leakscan.py --range" in step]
        self.assertEqual(len(steps), 1)
        script = "".join(run_scripts(steps[0]))
        # Round 5 MAJ-1: the Pages build approves from what Pages deployed
        # alone, on every event, and never from main before the push.
        self.assertIn("push-range.sh --approved-from", script)
        self.assertIn("set -- --approved-only", script)
        self.assertIn('--approved-from "$rev"', script)
        self.assertIn("DEPLOYED: ${{ needs.deployed.outputs.deployed }}", steps[0])
        for variable in ("EVENT:", "BEFORE:", "REF:"):
            self.assertNotIn(variable, steps[0])

    def test_both_workflow_steps_hand_the_approvals_to_the_scanner(self):
        # Executes the two range-scan steps on a whole history whose listing
        # was published before the library: clean only when the approvals
        # reach leakscan.py.
        repo = self.make_repo()
        data = vendor_library()
        self.commit_file(repo, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data).encode(), "list the library")
        listed = self.head(repo)
        self.commit_file(repo, VENDOR_LIB, data, "vendor it")
        (repo / "tools" / "ci").mkdir()
        shutil.copy2(TOOL, repo / "tools" / "leakscan.py")  # as in a checkout of the pushed tree
        shutil.copy2(REPO_ROOT / "tools" / "ci" / "push-range.sh", repo / "tools" / "ci" / "push-range.sh")
        shim = self.root / "pybin" / "python"
        shim.parent.mkdir()
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        shim.chmod(0o755)
        pages = (REPO_ROOT / ".github" / "workflows" / "pages.yml").read_text()
        pages_step = [step for step in workflow_steps(pages) if "leakscan.py --range" in step]
        scripts = {"leakscan.yml": run_scripts(self.step())[0], "pages.yml": run_scripts(pages_step[0])[0]}
        tip = self.head(repo)

        def run_step(workflow, **env):
            script = self.root / "step.sh"
            script.write_text(scripts[workflow])
            env = {**self.env, "PATH": f"{shim.parent}{os.pathsep}{os.environ['PATH']}", "GITHUB_SHA": tip, "SHA": tip, "REF": "refs/heads/main", **env}
            return subprocess.run(["sh", str(script)], cwd=repo, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

        for workflow, published, unpublished in (
            ("leakscan.yml", dict(RANGE=tip, APPROVED=listed), dict(RANGE=tip, APPROVED="")),
            ("pages.yml", dict(DEPLOYED=listed), dict(EVENT="push", BEFORE=listed, DEPLOYED="")),
        ):
            with self.subTest(workflow=workflow):
                result = run_step(workflow, **published)
                self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
                refused = run_step(workflow, **unpublished)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(b"text.secret-word", refused.stdout)


class RoundThreeEncodingTests(ScanCase):
    def test_zlib_split_across_indefinite_byte_string_chunks_aborts(self):  # Mi3
        packed = deflate(self.fx.ec_private_pem * 2)
        self.assertNotIn(b"PRIV", packed)
        half = len(packed) // 2
        value = b"\x5f" + cbor2.dumps(packed[:half]) + cbor2.dumps(packed[half:]) + b"\xff"
        blob = b"\xa1" + cbor2.dumps("b") + value
        self.assertEqual(cbor2.loads(blob), {"b": packed})
        self.write("site/credentials/split.cwt", blob)
        self.assert_rule("site/credentials/split.cwt", "text.private-key")

    def test_byte_value_lists_are_decoded(self):  # nit: JS, Python, C and Java byte arrays
        der = self.fx.pkcs8_der
        for name, text in (
            ("decimal Uint8Array", "const k = new Uint8Array([" + ", ".join(str(b) for b in der) + "]);\n"),
            ("0x hex", "static const unsigned char k[] = {" + ",".join(f"0x{b:02X}" for b in der) + "};\n"),
            ("Java signed bytes", "byte[] k = {" + ", ".join(str(b - 256 if b > 127 else b) for b in der) + "};\n"),
            ("wrapped JSON array", json.dumps({"k": list(der)}, indent=1)),
        ):
            with self.subTest(name=name):
                self.write("notes/k.js", text)
                self.assert_rule("notes/k.js", "bin.pkcs8-private-key")

    def test_numeric_tables_that_are_not_byte_lists_pass(self):
        rnd = random.Random(169)
        crc_table = [zlib.crc32(bytes([n])) for n in range(256)]  # values beyond a byte
        byte_table = [rnd.randrange(256) for _ in range(4096)]  # a lookup table
        # Three-digit values beyond 255 make a list of something else, even
        # when each is a byte plus 256: only byte lists are decoded.
        index_table = [b + 256 for b in self.fx.pkcs8_der]
        self.write("site/verify/index.js", "export const idx = [" + ", ".join(map(str, index_table)) + "];\n")
        self.write("site/verify/tables.js", "export const crc = [" + ",".join(map(str, crc_table)) + "];\nexport const t = new Uint8Array([" + ",".join(map(str, byte_table)) + "]);\n")
        self.assert_clean()


# --------------------------------------------------------------------------
# Review round 4 (of 78ef5e96).  Each test fails on 78ef5e96's scanner,
# hooks, scripts or workflows; README "Decisions" D-S01-1 and D-S01-4.
# --------------------------------------------------------------------------

LEAKSCAN_YML = REPO_ROOT / ".github" / "workflows" / "leakscan.yml"
PAGES_YML = REPO_ROOT / ".github" / "workflows" / "pages.yml"
SWEEP_YML = REPO_ROOT / ".github" / "workflows" / "sweep.yml"
PAGES_DEPLOYED = REPO_ROOT / "tools" / "ci" / "pages-deployed.py"
FILLER = b"TEST ONLY lorem ipsum dolor sit amet " * 40


def step_env_names(step: str) -> set:
    """The variable names a workflow step's env: block declares."""
    match = re.search(r"^(\s+)env:\n((?:\1  .*\n)+)", step, re.M)
    return set(re.findall(r"^\s+([A-Z_][A-Z0-9_]*):", match.group(2), re.M)) if match else set()


def workflow_script(path: Path, marker: str) -> str:
    """The run script of the one step of a workflow that contains marker."""
    steps = [step for step in workflow_steps(path.read_text()) if marker in step]
    assert len(steps) == 1, (path.name, marker, len(steps))
    return run_scripts(steps[0])[0]


def gzip_raw(data: bytes, *, flags=0, extra=b"", comment=b"", hcrc=None, crc=None, isize=None) -> bytes:
    """A gzip member (RFC 1952) built by hand: any FLG bits, FEXTRA and
    FCOMMENT fields, a header CRC (True for the right one, an int to XOR
    into it), and the trailer's CRC-32 and ISIZE overridden at will."""
    flg = flags | (0x04 if extra else 0) | (0x10 if comment else 0) | (0x02 if hcrc is not None else 0)
    header = b"\x1f\x8b\x08" + bytes([flg]) + bytes(4) + b"\x00\x03"
    if extra:
        header += struct.pack("<H", len(extra)) + extra
    if comment:
        header += comment + b"\x00"
    if hcrc is not None:
        right = zlib.crc32(header) & 0xFFFF
        header += struct.pack("<H", right if hcrc is True else right ^ hcrc)
    crc = zlib.crc32(data) if crc is None else crc
    size = len(data) & 0xFFFFFFFF if isize is None else isize
    return header + raw_deflate(data) + struct.pack("<II", crc, size)


class CheckoutCase(HookCase):
    """CI clones made the way actions/checkout v4.4.0 (11d5960a) makes them
    with fetch-depth 0, and the workflow steps run in them.

    checkout fetches every branch and every tag (+refs/heads/*:refs/remotes/
    origin/* and +refs/tags/*:refs/tags/*); then, unless refs/tags/X already
    names the pushed commit (testRef, src/ref-helper.ts), it fetches again
    with --no-tags and +<commit>:refs/tags/X (getRefSpec), which leaves an
    annotated tag lightweight.  The tag object stays in the object store.
    """

    def setUp(self):
        super().setUp()
        self.origin = self.root / "origin.git"
        self.git("init", "-q", "--bare", "-b", "main", str(self.origin), cwd=self.root)
        shim = self.root / "pybin" / "python"
        shim.parent.mkdir()
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        shim.chmod(0o755)
        self.step_env = {**self.env, "PATH": f"{shim.parent}{os.pathsep}{os.environ['PATH']}"}
        self.clones = 0

    def checkout(self, ref: str, commit: str | None) -> Path:
        """A clone of origin for a run on ref at commit (None: a tag that
        names no commit, so origin/main is what gets checked out)."""
        self.clones += 1
        ci = self.root / f"ci-{self.clones}"
        ci.mkdir()
        self.git("init", "-q", cwd=ci)
        self.git("remote", "add", "origin", str(self.origin), cwd=ci)
        fetch = ("-c", "protocol.version=2", "fetch", "-q")
        options = ("--prune", "--no-recurse-submodules", "origin")
        self.git(*fetch, *options, "+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*", cwd=ci)
        if commit is None:
            commit = self.head(ci, "refs/remotes/origin/main")
        elif ref.startswith("refs/tags/") and self.rev(ci, ref) != commit:
            # Also a tag the push deleted: the run's commit is then the
            # default branch's, fetched under the tag's name.
            self.git(*fetch, "--no-tags", *options, f"+{commit}:{ref}", cwd=ci)
        self.git("checkout", "-q", "--force", commit, cwd=ci)
        (ci / "tools" / "ci").mkdir(parents=True, exist_ok=True)
        shutil.copy2(TOOL, ci / "tools" / "leakscan.py")  # as in a checkout of the pushed tree
        for script in ("push-range.sh", "sweep.sh"):
            if (REPO_ROOT / "tools" / "ci" / script).exists():
                shutil.copy2(REPO_ROOT / "tools" / "ci" / script, ci / "tools" / "ci" / script)
        return ci

    def rev(self, repo: Path, name: str):
        """The object a name resolves to, or None."""
        result = self.git("rev-parse", "-q", "--verify", name, cwd=repo, check=False)
        return result.stdout.decode().strip() or None

    def run_script(self, script: str, ci: Path, **env):
        path = self.root / "step.sh"
        path.write_text(script)
        return subprocess.run(
            ["sh", str(path)], cwd=ci, env={**self.step_env, **env},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )

    def run_step(self, path: Path, marker: str, ci: Path, **env):
        """The one step of a workflow that contains marker, with only the
        variables its env: block declares (and the runner's GITHUB_*), as
        the runner gives them."""
        steps = [step for step in workflow_steps(path.read_text()) if marker in step]
        assert len(steps) == 1, (path.name, marker, len(steps))
        declared = step_env_names(steps[0])
        env = {name: value for name, value in env.items() if name in declared or name.startswith("GITHUB_")}
        return self.run_script(run_scripts(steps[0])[0], ci, **env)

    def leakscan_job(self, ci: Path, tree: bool = False, **event):
        """leakscan.yml: the range step, then the scan step with its outputs
        (and, with tree, the whole-tree scan after it).  DEPLOYED is what the
        `deployed` job gives main's runs."""
        output = self.root / "github-output"
        output.write_text("")
        ranged = self.run_step(LEAKSCAN_YML, "range=$(sh tools/ci/push-range.sh)", ci, GITHUB_OUTPUT=str(output), **event)
        self.assertEqual(ranged.returncode, 0, ranged.stderr.decode())
        outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
        result = self.run_step(
            LEAKSCAN_YML,
            'leakscan.py --range "$RANGE"',
            ci,
            RANGE=outputs["range"],
            APPROVED=outputs["approved"],
            REF=event.get("REF", ""),
            AFTER=event.get("AFTER", ""),
            DELETED=event.get("DELETED", ""),
        )
        if tree and result.returncode == 0:
            result = self.run_step(LEAKSCAN_YML, "- name: Leak scan, whole tree\n", ci, APPROVED=outputs["approved"])
        return result

    def pages_step(self, ci: Path, **event):
        """pages.yml: the history scan (DEPLOYED is the output of the step
        "The commit Pages last deployed")."""
        return self.run_step(PAGES_YML, "leakscan.py --range", ci, GITHUB_SHA=event["SHA"], **event)

    PAGES_SCANS = ("every commit in the history", "whole tree", "the published tree on its own")

    def pages_build(self, ci: Path, sha: str, deployed: str, **event):
        """pages.yml: each leak-scan step of `build`, by name, run on its own
        with DEPLOYED as the step "The commit Pages last deployed" gives it."""
        return {
            name: self.run_step(PAGES_YML, f"- name: Leak scan, {name}", ci, GITHUB_SHA=sha, DEPLOYED=deployed, **event)
            for name in self.PAGES_SCANS
        }


class WorkflowTagReplayTests(CheckoutCase):  # M1
    """A pushed tag's message is scanned in the clone actions/checkout leaves."""

    def setUp(self):
        super().setUp()
        self.work = self.make_repo("work")
        self.git("remote", "add", "origin", str(self.origin), cwd=self.work)
        self.git("push", "-q", "origin", "main", cwd=self.work)
        self.commit = self.head(self.work)

    def push_tag(self, name: str, message: str | None = None, target: str = "HEAD") -> str:
        """Tags target and force-pushes the tag; returns github.event.after."""
        annotate = ["-a", "-m", message] if message is not None else []
        self.git("tag", "-f", *annotate, name, target, cwd=self.work)
        self.git("push", "-q", "--force", "origin", f"refs/tags/{name}", cwd=self.work)
        return self.head(self.work, f"refs/tags/{name}")

    def tag_event(self, name: str, after: str) -> dict:
        return dict(EVENT="push", BEFORE="0" * 40, SHA=self.commit, REF=f"refs/tags/{name}", AFTER=after)

    def test_checkout_leaves_an_annotated_tag_lightweight(self):
        after = self.push_tag("v1", "release 1")
        ci = self.checkout("refs/tags/v1", self.commit)
        self.assertEqual(self.git("cat-file", "-t", "refs/tags/v1", cwd=ci).stdout.strip(), b"commit")
        self.assertEqual(self.git("cat-file", "-t", after, cwd=ci).stdout.strip(), b"tag")

    def test_a_key_in_a_pushed_tag_message_is_refused(self):
        clean = self.push_tag("v1", "release 1")
        result = self.leakscan_job(self.checkout("refs/tags/v1", self.commit), **self.tag_event("v1", clean))
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
        keyed = self.push_tag("v2", "release 2\n\n" + self.fx.ec_private_pem.decode())
        refused = self.leakscan_job(self.checkout("refs/tags/v2", self.commit), **self.tag_event("v2", keyed))
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"text.private-key", refused.stdout)
        self.assertIn(f"{keyed[:12]}:(tag message)".encode(), refused.stdout)

    def test_every_tag_of_a_chain_is_scanned(self):
        inner = self.push_tag("inner", "inner\n\n" + self.fx.ec_private_pem.decode())
        self.git("push", "-q", "origin", "--delete", "refs/tags/inner", cwd=self.work)
        outer = self.push_tag("outer", "outer, clean", target=inner)
        refused = self.leakscan_job(self.checkout("refs/tags/outer", self.commit), **self.tag_event("outer", outer))
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(f"{inner[:12]}:(tag message)".encode(), refused.stdout)

    def test_the_pushed_object_must_be_in_the_clone(self):
        self.push_tag("v1", "release 1")
        ci = self.checkout("refs/tags/v1", self.commit)
        for after in ("", "f" * 40, "--version", "HEAD"):
            with self.subTest(after=after):
                refused = self.leakscan_job(ci, **self.tag_event("v1", after))
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(b"not in this clone", refused.stderr)

    def test_a_lightweight_tag_is_read_back_from_the_remote(self):
        after = self.push_tag("light")
        self.assertEqual(after, self.commit)
        ci = self.checkout("refs/tags/light", self.commit)
        result = self.leakscan_job(ci, **self.tag_event("light", after))
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
        # The payload names the commit, but the remote's tag is now an
        # annotated one with a key in its message: the step asks the remote.
        moved = self.push_tag("light", "moved\n\n" + self.fx.ec_private_pem.decode())
        refused = self.leakscan_job(ci, **self.tag_event("light", after))
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(f"{moved[:12]}:(tag message)".encode(), refused.stdout)

    def test_a_tag_deletion_passes_and_says_so(self):  # round 5 MINOR 1
        after = self.push_tag("v1", "release 1")
        self.git("push", "-q", "origin", f":refs/tags/v1", cwd=self.work)
        # The run of a deletion checks out the default branch's commit.
        ci = self.checkout("refs/tags/v1", self.commit)
        deletion = dict(EVENT="push", BEFORE=after, SHA=self.commit, REF="refs/tags/v1")
        for name, event in (
            ("after all zeros and deleted", dict(AFTER="0" * 40, DELETED="true")),
            ("after all zeros", dict(AFTER="0" * 40, DELETED="")),
            ("after 64 zeros", dict(AFTER="0" * 64, DELETED="false")),
            ("deleted", dict(AFTER="", DELETED="true")),
        ):
            with self.subTest(name):
                result = self.leakscan_job(ci, **deletion, **event)
                self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
                self.assertIn(b"refs/tags/v1 was deleted by this push: no tag object to scan", result.stdout)
        for name, event in (
            ("no object, not deleted", dict(AFTER="", DELETED="false")),
            ("39 zeros", dict(AFTER="0" * 39, DELETED="")),
            ("41 zeros", dict(AFTER="0" * 41, DELETED="")),
        ):
            with self.subTest(name):
                refused = self.leakscan_job(ci, **deletion, **event)
                self.assertEqual(refused.returncode, 1, refused.stdout.decode() + refused.stderr.decode())
                self.assertIn(b"is not in this clone", refused.stderr)

    def test_the_pushed_object_must_be_named_in_full(self):  # round 5 nit
        # git resolves an abbreviation; the step must not, as push-range.sh's
        # is_oid does not (40 or 64 hex digits).
        keyed = self.push_tag("v2", "release 2\n\n" + self.fx.ec_private_pem.decode())
        ci = self.checkout("refs/tags/v2", self.commit)
        for after in (keyed[:39], keyed[:12], keyed + "0"):
            with self.subTest(after=after):
                refused = self.leakscan_job(ci, **self.tag_event("v2", after))
                self.assertEqual(refused.returncode, 1, refused.stdout.decode() + refused.stderr.decode())
                self.assertIn(b"is not in this clone", refused.stderr)
        refused = self.leakscan_job(ci, **self.tag_event("v2", keyed))
        self.assertIn(f"{keyed[:12]}:(tag message)".encode(), refused.stdout)

    def test_a_tag_on_a_blob_is_refused(self):
        path = self.root / "outside.der"
        path.write_bytes(self.fx.pkcs8_der)
        blob = self.git("hash-object", "-w", str(path), cwd=self.work).stdout.decode().strip()
        for name, message in (("light-blob", None), ("annotated-blob", "a tag")):
            with self.subTest(tag=name):
                after = self.push_tag(name, message, target=blob)
                refused = self.leakscan_job(self.checkout(f"refs/tags/{name}", None), **self.tag_event(name, after))
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(b"ref.not-a-commit", refused.stdout)


class PublishedMainApprovalTests(CheckoutCase):  # m1, round 5 MAJ-1
    """A vendor listing counts only once it is published.

    The round-4 review's repro: a listing L on another branch x and F (L plus
    the vendored file) on main, sent in one push (`git push --no-verify origin
    L:x F:main`) or in two ordinary ones.  The hook refuses F until L is on
    main; main's leakscan.yml job and the Pages build refuse it until a
    deployment holds L.
    """

    def setUp(self):
        super().setUp()
        self.repo = self.make_hooked_repo("work")
        self.git("remote", "add", "origin", str(self.origin), cwd=self.repo)
        self.assertEqual(self.push("main").returncode, 0)
        self.old = self.head(self.repo)
        data = vendor_library()
        self.commit_file(self.repo, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data).encode(), "list the library")
        self.listed = self.head(self.repo)
        self.commit_file(self.repo, VENDOR_LIB, data, "vendor it")
        self.vendored = self.head(self.repo)

    def push(self, *refs: str, verify: bool = True):
        return self.git("push", "-q", *(() if verify else ("--no-verify",)), "origin", *refs, cwd=self.repo, check=False)

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
        self.assertIn(b"text.secret-word", result.stdout + result.stderr)

    def assert_main_refused_in_ci(self, before: str):
        ci = self.checkout("refs/heads/main", self.vendored)
        event = dict(EVENT="push", BEFORE=before, SHA=self.vendored, REF="refs/heads/main", DEPLOYED=self.old)
        for workflow, result in (("leakscan.yml", self.leakscan_job(ci, **event)), ("pages.yml", self.pages_step(ci, **event))):
            with self.subTest(workflow=workflow):
                self.assert_refused(result)

    def test_one_push_of_two_refs(self):
        refs = (f"{self.listed}:refs/heads/x", f"{self.vendored}:refs/heads/main")
        self.assert_refused(self.push(*refs))
        self.assertEqual(self.push(*refs, verify=False).returncode, 0)
        self.assert_main_refused_in_ci(self.old)

    def test_two_ordinary_pushes(self):
        pushed = self.push(f"{self.listed}:refs/heads/x")
        self.assertEqual(pushed.returncode, 0, pushed.stdout.decode() + pushed.stderr.decode())
        self.assert_refused(self.push(f"{self.vendored}:refs/heads/main"))
        self.assertEqual(self.push(f"{self.vendored}:refs/heads/main", verify=False).returncode, 0)
        self.assert_main_refused_in_ci(self.old)

    def test_a_new_branch_on_top_of_a_listing_on_another_branch(self):
        # The hook's new-branch scan stops at commits the remote has; the
        # listing it stops at (on x) is not a base that approves.
        self.assertEqual(self.push(f"{self.listed}:refs/heads/x").returncode, 0)
        self.assert_refused(self.push(f"{self.vendored}:refs/heads/y"))

    def test_once_a_deployment_holds_the_listing_the_file_passes(self):
        # The hook passes F once L is on the remote's main; CI passes it once
        # Pages has deployed L (round 5 MAJ-1), not merely once L is on main.
        self.assertEqual(self.push(f"{self.listed}:refs/heads/main").returncode, 0)
        pushed = self.push(f"{self.vendored}:refs/heads/main")
        self.assertEqual(pushed.returncode, 0, pushed.stdout.decode() + pushed.stderr.decode())
        ci = self.checkout("refs/heads/main", self.vendored)
        event = dict(EVENT="push", BEFORE=self.listed, SHA=self.vendored, REF="refs/heads/main")
        runs = (
            ("leakscan.yml, range", lambda **e: self.leakscan_job(ci, **e)),
            ("leakscan.yml, range and tree", lambda **e: self.leakscan_job(ci, tree=True, **e)),
            ("pages.yml", lambda **e: self.pages_step(ci, **e)),
        )
        for deployed, passes in ((self.listed, True), (self.old, False), ("", False)):
            for workflow, run in runs:
                with self.subTest(workflow=workflow, deployed=deployed):
                    result = run(DEPLOYED=deployed, **event)
                    if passes:
                        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
                    else:
                        self.assert_refused(result)

    def test_a_manual_pages_run_approves_from_the_last_deployment_only(self):
        # F reached main with --no-verify and no push-triggered run has judged
        # it: a manual run must not approve from its own commit.
        self.assertEqual(self.push(f"{self.vendored}:refs/heads/main", verify=False).returncode, 0)
        ci = self.checkout("refs/heads/main", self.vendored)
        manual = dict(EVENT="workflow_dispatch", BEFORE="", SHA=self.vendored, REF="refs/heads/main")
        for deployed in ("", self.old, self.vendored[:12]):
            with self.subTest(deployed=deployed):
                self.assert_refused(self.pages_step(ci, DEPLOYED=deployed, **manual))
        result = self.pages_step(ci, DEPLOYED=self.listed, **manual)
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())


class DeployedApprovalTests(CheckoutCase):  # round 5 MAJ-1
    """The round-5 review's repro, replayed through the workflow steps.

    P0 is deployed.  P1 (pushed with --no-verify) adds a listing together
    with site/vendor/lib.js, whose comment holds a key-store secret, and every
    check refuses it.  P2 is an empty commit on top.  Round 4 approved P2's
    Pages run from main before the push (P1), and the tree scans read the
    tree's own manifest, so P2 deployed with 0 findings.  Now every scan of
    the Pages build, and main's leakscan.yml job, approve only from the commit
    Pages last deployed.
    """

    def setUp(self):
        super().setUp()
        self.work = self.make_repo("work")
        self.git("remote", "add", "origin", str(self.origin), cwd=self.work)
        self.p0 = self.head(self.work)
        self.lib = "site/vendor/lib.js"
        self.data = ("/*! lib 1.0.0 */\nfunction f(){}\n// keystore " + SECRET_WORD + ": Sup3rS3cret!\n").encode()

    def push(self, *refs: str):
        pushed = self.git("push", "-q", "--no-verify", "origin", *refs, cwd=self.work, check=False)
        self.assertEqual(pushed.returncode, 0, pushed.stderr.decode())

    def main_event(self, before: str, sha: str) -> dict:
        return dict(EVENT="push", BEFORE=before, SHA=sha, REF="refs/heads/main")

    def assert_pages(self, ci: Path, sha: str, deployed: str, passes: bool, **event):
        for name, result in self.pages_build(ci, sha, deployed, **event).items():
            with self.subTest(pages=name, deployed=deployed):
                output = result.stdout.decode() + result.stderr.decode()
                if passes:
                    self.assertEqual(result.returncode, 0, output)
                else:
                    self.assertEqual(result.returncode, 1, output)
                    self.assertIn(f"{self.lib}\ta key-store secret word", output)

    def test_an_empty_push_after_a_refused_one_is_still_refused(self):
        self.push("main")  # P0, deployed
        (self.work / "tools").mkdir(exist_ok=True)
        (self.work / VENDOR_MANIFEST).write_text(manifest_line(self.lib, self.data))
        (self.work / self.lib).parent.mkdir(parents=True, exist_ok=True)
        (self.work / self.lib).write_bytes(self.data)
        self.git("add", VENDOR_MANIFEST, self.lib, cwd=self.work)
        self.git("commit", "-q", "--no-verify", "-m", "P1: list and vendor lib.js", cwd=self.work)
        p1 = self.head(self.work)
        self.push("main")
        ci = self.checkout("refs/heads/main", p1)
        # P1's own runs fail: the listing is in the range it approves nothing in.
        self.assert_pages(ci, p1, self.p0, False, **self.main_event(self.p0, p1))
        refused = self.leakscan_job(ci, tree=True, DEPLOYED=self.p0, **self.main_event(self.p0, p1))
        self.assertEqual(refused.returncode, 1, refused.stdout.decode() + refused.stderr.decode())
        # P2: empty.  Pages last deployed P0 (P1's run failed, or never ran).
        self.git("commit", "-q", "--no-verify", "--allow-empty", "-m", "P2: empty", cwd=self.work)
        p2 = self.head(self.work)
        self.push("main")
        ci = self.checkout("refs/heads/main", p2)
        event = self.main_event(p1, p2)
        for deployed in (self.p0, ""):  # the last deployment, or a failed lookup
            self.assert_pages(ci, p2, deployed, False, **event)
            with self.subTest(workflow="leakscan.yml", deployed=deployed):
                refused = self.leakscan_job(ci, tree=True, DEPLOYED=deployed, **event)
                self.assertEqual(refused.returncode, 1, refused.stdout.decode() + refused.stderr.decode())
                self.assertIn(f"{self.lib}\ta key-store secret word", refused.stdout.decode())
        # A manual run of P2 refuses it too.
        self.assert_pages(ci, p2, self.p0, False, **dict(event, EVENT="workflow_dispatch", BEFORE=""))

    def test_a_listing_counts_once_a_deployment_holds_it(self):
        self.push("main")  # P0
        (self.work / "tools").mkdir(exist_ok=True)
        (self.work / VENDOR_MANIFEST).write_text(manifest_line(self.lib, self.data))
        self.git("add", VENDOR_MANIFEST, cwd=self.work)
        self.git("commit", "-q", "--no-verify", "-m", "list lib.js", cwd=self.work)
        listed = self.head(self.work)
        self.push("main")
        ci = self.checkout("refs/heads/main", listed)
        self.assert_pages(ci, listed, self.p0, True, **self.main_event(self.p0, listed))  # deployed: DEPLOYED=listed
        (self.work / self.lib).parent.mkdir(parents=True, exist_ok=True)
        (self.work / self.lib).write_bytes(self.data)
        self.git("add", self.lib, cwd=self.work)
        self.git("commit", "-q", "--no-verify", "-m", "vendor lib.js", cwd=self.work)
        vendored = self.head(self.work)
        self.push("main")
        ci = self.checkout("refs/heads/main", vendored)
        event = self.main_event(listed, vendored)
        self.assert_pages(ci, vendored, listed, True, **event)
        passed = self.leakscan_job(ci, tree=True, DEPLOYED=listed, **event)
        self.assertEqual(passed.returncode, 0, passed.stdout.decode() + passed.stderr.decode())
        # The same push while the listing's deployment has not happened yet:
        # main before the push (listed) holds the listing and approves nothing.
        self.assert_pages(ci, vendored, self.p0, False, **event)
        for tree in (False, True):
            with self.subTest(workflow="leakscan.yml", tree=tree):
                refused = self.leakscan_job(ci, tree=tree, DEPLOYED=self.p0, **event)
                self.assertEqual(refused.returncode, 1, refused.stdout.decode() + refused.stderr.decode())
        # A feature branch approves from what Pages deployed alone too (round
        # 6 MINOR 1), not from origin/main, which holds the listing.
        self.push(f"{vendored}:refs/heads/feature")
        ci = self.checkout("refs/heads/feature", vendored)
        feature = dict(EVENT="push", BEFORE="0" * 40, SHA=vendored, REF="refs/heads/feature")
        for deployed, code in ((listed, 0), (self.p0, 1), ("", 1)):
            with self.subTest(workflow="leakscan.yml, feature", deployed=deployed):
                result = self.leakscan_job(ci, tree=True, DEPLOYED=deployed, **feature)
                self.assertEqual(result.returncode, code, result.stdout.decode() + result.stderr.decode())


class PagesDeployedTests(unittest.TestCase):  # m1, round 6 MINOR 2 and 3: tools/ci/pages-deployed.py
    """Against a local stand-in for the REST API; no network.

    The stand-in filters as GitHub documents (runs by branch and status,
    deployments by environment and sha) unless told to return everything,
    which is how the script's own checks are exercised.
    """

    REPO = "demo/trust-samples"
    RUNS = f"/repos/{REPO}/actions/workflows/pages.yml/runs"
    DEPLOYMENTS = f"/repos/{REPO}/deployments"

    @staticmethod
    def sha(name: str) -> str:
        return hashlib.sha1(name.encode()).hexdigest()

    @staticmethod
    def make_run(sha: str, run_id: int, **fields) -> dict:
        created = (dt.datetime(2026, 1, 1) + dt.timedelta(minutes=run_id)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "id": run_id, "head_sha": sha, "event": "push", "head_branch": "main", "status": "completed",
            "conclusion": "success", "created_at": created, "path": ".github/workflows/pages.yml", **fields,
        }

    @staticmethod
    def deployment(deployment_id: int, sha: str, **fields) -> dict:
        return {"id": deployment_id, "sha": sha, "ref": "main", "environment": "github-pages", **fields}

    def serve(self, runs=(), deployments=(), statuses=None, *, faithful=True, fail=None):
        """fail: {path: HTTP status, or a raw body to send with 200}."""
        seen = []
        statuses = statuses or {}
        repo = self.REPO

        class Api(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - the http.server hook
                url = urllib.parse.urlsplit(self.path)
                query = {key: values[0] for key, values in urllib.parse.parse_qs(url.query).items()}
                seen.append((url.path, query, self.headers.get("Authorization"), self.headers.get("X-GitHub-Api-Version")))
                failure = (fail or {}).get(url.path)
                if isinstance(failure, int):
                    self.send_error(failure)
                    return
                page, size = int(query.get("page", 1)), int(query.get("per_page", 30))
                statuses_path = re.fullmatch(rf"/repos/{repo}/deployments/(\d+)/statuses", url.path)
                if failure is not None:
                    data = failure
                elif url.path == PagesDeployedTests.RUNS:
                    listed = [
                        run for run in runs
                        if not faithful or (run.get("head_branch") == query["branch"] and run.get("conclusion") == query["status"])
                    ]
                    data = json.dumps({"total_count": len(listed), "workflow_runs": listed[(page - 1) * size : page * size]}).encode()
                elif url.path == PagesDeployedTests.DEPLOYMENTS:
                    listed = [
                        deployment for deployment in deployments
                        if not faithful or (deployment.get("environment") == query["environment"] and deployment.get("sha") == query["sha"])
                    ]
                    data = json.dumps(listed[(page - 1) * size : page * size]).encode()
                elif statuses_path:
                    states = statuses.get(int(statuses_path.group(1)), [])
                    data = json.dumps([{"state": state} for state in states][(page - 1) * size : page * size]).encode()
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}", seen

    def environment(self, url: str) -> dict:
        env = {key: value for key, value in os.environ.items() if not key.lower().endswith("_proxy")}
        env.update(GITHUB_API_URL=url, GITHUB_REPOSITORY=self.REPO, GH_TOKEN="test-only", PYTHONDONTWRITEBYTECODE="1")
        return env

    def deployed(self, url, script: Path = PAGES_DEPLOYED):
        return subprocess.run(
            [sys.executable, str(script)], env=self.environment(url), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
        )

    def assert_prints(self, result, sha: str | None):
        self.assertEqual((result.returncode, result.stdout.decode()), (0, f"{sha}\n" if sha else ""), result.stderr.decode())

    def assert_fails(self, result):
        self.assertNotEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b"")

    def test_the_newest_successful_pages_run_with_a_deployment(self):
        tag_main, good, old = self.sha("a manual run on a tag named main"), self.sha("good"), self.sha("old")
        runs = [
            self.make_run(self.sha("failed"), 10, conclusion="failure"),
            self.make_run(tag_main, 9, event="workflow_dispatch"),  # deploys nothing: no deployment of its sha
            self.make_run(good, 8),
            self.make_run(old, 7, event="workflow_dispatch"),
        ]
        deployments = [self.deployment(71, good), self.deployment(61, old)]
        statuses = {71: ["success", "in_progress", "queued"], 61: ["inactive", "success"]}
        url, seen = self.serve(runs, deployments, statuses)
        self.assert_prints(self.deployed(url), good)
        self.assertEqual({(auth, version) for _, _, auth, version in seen}, {("Bearer test-only", "2022-11-28")})
        self.assertEqual(
            [(path, query) for path, query, _, _ in seen],
            [
                (self.RUNS, {"branch": "main", "status": "success", "exclude_pull_requests": "true", "per_page": "100", "page": "1"}),
                (self.DEPLOYMENTS, {"environment": "github-pages", "sha": tag_main, "per_page": "100", "page": "1"}),
                (self.DEPLOYMENTS, {"environment": "github-pages", "sha": good, "per_page": "100", "page": "1"}),
                (f"{self.DEPLOYMENTS}/71/statuses", {"per_page": "100", "page": "1"}),
            ],
        )

    def test_only_a_completed_successful_push_or_manual_run_on_main_counts(self):
        # The stand-in returns every run, whatever the query asked: the
        # script's own checks must refuse each of these, even with a
        # successful deployment of its commit.
        bad = {
            "a pull request": dict(event="pull_request"),
            "a schedule": dict(event="schedule"),
            "another branch": dict(head_branch="feature"),
            "a tag ref": dict(head_branch="refs/tags/main"),
            "a ref that only ends in main": dict(head_branch="refs/heads/not-main"),
            "main, other case": dict(head_branch="Main"),
            "main and a space": dict(head_branch="main "),
            "no branch": dict(head_branch=None),
            "failed": dict(conclusion="failure"),
            "still running": dict(status="in_progress", conclusion=None),
            "queued, yet called a success": dict(status="queued"),
            "an abbreviated sha": dict(head_sha="0123456789ab"),
            "not a sha": dict(head_sha="main"),
            "an upper-case sha": dict(head_sha="ABCDEF" + "0" * 34),
            "no id": dict(id=None),
        }
        runs, deployments, statuses = [], [], {}
        for number, (name, fields) in enumerate(bad.items()):
            runs.append(self.make_run(self.sha(name), 100 - number, **fields))  # fields may replace head_sha
            deployments.append(self.deployment(1000 + number, runs[-1]["head_sha"]))
            statuses[1000 + number] = ["success"]
        good = self.sha("good")
        runs.append(self.make_run(good, 1, head_branch="refs/heads/main", event="workflow_dispatch"))
        deployments.append(self.deployment(1, good, ref="refs/heads/main"))
        statuses[1] = ["success"]
        url, seen = self.serve(runs, deployments, statuses, faithful=False)
        self.assert_prints(self.deployed(url), good)
        asked = {query.get("sha") for path, query, _, _ in seen if path == self.DEPLOYMENTS}
        self.assertEqual(asked, {good})

    def test_the_deployment_must_be_a_successful_github_pages_one_of_that_commit_from_main(self):
        newest, older = self.sha("newest"), self.sha("older")
        runs = [self.make_run(newest, 2), self.make_run(older, 1)]
        deployments = [
            self.deployment(21, newest, ref="feature"),
            self.deployment(22, newest, ref="refs/tags/main"),
            self.deployment(23, newest, environment="github-pages-preview"),
            self.deployment(24, older),  # listed for newest's query: another commit
            self.deployment(25, newest),  # failed
            self.deployment(26, newest, id="26"),
            self.deployment(27, self.sha("another commit")),
            self.deployment(11, older, ref="refs/heads/main"),
        ]
        statuses = {21: ["success"], 22: ["success"], 23: ["success"], 24: ["error"], 25: ["failure", "in_progress"], 26: ["success"], 27: ["success"], 11: ["inactive", "success"]}
        url, seen = self.serve(runs, deployments, statuses, faithful=False)
        self.assert_prints(self.deployed(url), older)
        # newest: only 25 is a github-pages deployment of it from main (and
        # it failed); older: 24, then 11, newest first.
        read = [path for path, _, _, _ in seen if path.endswith("/statuses")]
        self.assertEqual(read, [f"{self.DEPLOYMENTS}/{n}/statuses" for n in (25, 24, 11)])

    def test_later_pages_are_read_only_when_needed_and_three_at_most(self):
        good = self.sha("page 2")
        rejected = [self.make_run(self.sha(f"pr {n}"), 1000 - n, event="pull_request") for n in range(100)]
        runs = rejected + [self.make_run(good, 7)]
        url, seen = self.serve(runs, [self.deployment(7, good)], {7: ["success"]}, faithful=False)
        self.assert_prints(self.deployed(url), good)
        self.assertEqual([query["page"] for path, query, _, _ in seen if path == self.RUNS], ["1", "2"])
        # A full first page with a candidate: no second page.
        runs = [self.make_run(self.sha(f"run {n}"), 1000 - n) for n in range(150)]
        first = runs[0]["head_sha"]
        url, seen = self.serve(runs, [self.deployment(1, first)], {1: ["success"]})
        self.assert_prints(self.deployed(url), first)
        self.assertEqual([query["page"] for path, query, _, _ in seen if path == self.RUNS], ["1"])
        # Nothing but rejected runs: three pages, then nothing approved.
        runs = [self.make_run(self.sha(f"pr {n}"), 1000 - n, event="pull_request") for n in range(1000)]
        url, seen = self.serve(runs, faithful=False)
        self.assert_prints(self.deployed(url), None)
        self.assertEqual([query["page"] for path, query, _, _ in seen if path == self.RUNS], ["1", "2", "3"])

    def test_the_api_calls_are_bounded(self):
        # 1,000 successful runs, each of its own commit with ten failed
        # deployments: five commits are tried, three deployments each.
        runs = [self.make_run(self.sha(f"run {n}"), 5000 - n) for n in range(1000)]
        deployments = [self.deployment(10 * n + k, run["head_sha"]) for n, run in enumerate(runs) for k in range(10)]
        statuses = {deployment["id"]: ["failure"] for deployment in deployments}
        url, seen = self.serve(runs, deployments, statuses)
        result = self.deployed(url)
        self.assert_prints(result, None)
        self.assertEqual(len(seen), 1 + 5 * (1 + 3))
        self.assertEqual(sorted({query.get("sha") for path, query, _, _ in seen if path == self.DEPLOYMENTS}), sorted(run["head_sha"] for run in runs[:5]))
        self.assertEqual([path for path, _, _, _ in seen if path.endswith("/statuses")][:3], [f"{self.DEPLOYMENTS}/{k}/statuses" for k in (9, 8, 7)])
        self.assertIn(b"no successful github-pages deployment", result.stderr)

    def test_no_request_beyond_the_budget(self):
        # The structure stays within MAX_CALLS (the test above reaches 21);
        # the budget itself is enforced on every request.
        url, seen = self.serve([])
        spec = importlib.util.spec_from_file_location("pages_deployed_under_test", PAGES_DEPLOYED)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.MAX_CALLS, 3 + 5 * (1 + 3))
        query = {"branch": "main", "status": "success", "per_page": 1, "page": 1}
        with mock.patch.dict(os.environ, self.environment(url), clear=True):
            api = module.Api()
            for _ in range(module.MAX_CALLS):
                api.get(f"actions/workflows/{module.WORKFLOW}/runs", query)
            with self.assertRaises(module.ApiError):
                api.get(f"actions/workflows/{module.WORKFLOW}/runs", query)
        self.assertEqual(len(seen), module.MAX_CALLS)

    def test_newest_by_creation_whatever_the_listing_order(self):
        newer, older = self.sha("newer"), self.sha("older")
        runs = [self.make_run(older, 1), self.make_run(newer, 2)]
        url, _ = self.serve(runs, [self.deployment(1, older), self.deployment(2, newer)], {1: ["success"], 2: ["success"]})
        self.assert_prints(self.deployed(url), newer)

    def test_nothing_deployed_prints_nothing(self):
        url, _ = self.serve([])
        self.assert_prints(self.deployed(url), None)
        url, _ = self.serve([self.make_run(self.sha("x"), 1)], [self.deployment(1, self.sha("x"))], {1: ["error"]})
        self.assert_prints(self.deployed(url), None)

    def test_an_api_error_or_an_unexpected_answer_fails_closed(self):
        sha = self.sha("x")
        runs, deployments, statuses = [self.make_run(sha, 1)], [self.deployment(1, sha)], {1: ["success"]}
        for name, fail in (
            ("runs: 500", {self.RUNS: 500}),
            ("runs: 403", {self.RUNS: 403}),
            ("runs: a list", {self.RUNS: b"[]"}),
            ("runs: no workflow_runs", {self.RUNS: b'{"total_count": 0}'}),
            ("runs: not JSON", {self.RUNS: b"<html>"}),
            ("runs: a run that is not an object", {self.RUNS: b'{"workflow_runs": ["x"]}'}),
            ("deployments: 500", {self.DEPLOYMENTS: 500}),
            ("deployments: an object", {self.DEPLOYMENTS: b"{}"}),
            ("statuses: 404", {f"{self.DEPLOYMENTS}/1/statuses": 404}),
            ("statuses: an object", {f"{self.DEPLOYMENTS}/1/statuses": b'{"state": "success"}'}),
        ):
            with self.subTest(name):
                url, _ = self.serve(runs, deployments, statuses, fail=fail)
                self.assert_fails(self.deployed(url))

    def with_bootstrap(self, value: str) -> Path:
        source = PAGES_DEPLOYED.read_text()
        self.assertEqual(source.count('\nBOOTSTRAP = ""\n'), 1)
        directory = Path(tempfile.mkdtemp(prefix="pages-deployed-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        script = directory / "pages-deployed.py"
        script.write_text(source.replace('\nBOOTSTRAP = ""\n', f'\nBOOTSTRAP = "{value}"\n'))
        return script

    def test_bootstrap_applies_only_when_nothing_is_found(self):  # round 6 MINOR 3
        found, chosen = self.sha("deployed"), self.sha("reviewed")
        script = self.with_bootstrap(chosen)
        url, _ = self.serve([])
        result = self.deployed(url, script)
        self.assert_prints(result, chosen)
        self.assertIn(b"approving from BOOTSTRAP", result.stderr)
        url, _ = self.serve([self.make_run(found, 1)], [self.deployment(1, found)], {1: ["success"]})
        result = self.deployed(url, script)
        self.assert_prints(result, found)
        self.assertIn(b"BOOTSTRAP is set but Pages has a deployment; clear it", result.stderr)
        # An API error is not "nothing found".
        url, _ = self.serve([], fail={self.RUNS: 500})
        self.assert_fails(self.deployed(url, script))
        # Only a full commit name.
        url, _ = self.serve([])
        for value in (chosen[:12], chosen.upper(), chosen + "0", "main"):
            with self.subTest(bootstrap=value):
                self.assert_fails(self.deployed(url, self.with_bootstrap(value)))

    def test_the_shipped_bootstrap_is_empty(self):
        self.assertRegex(PAGES_DEPLOYED.read_text(), r'\nBOOTSTRAP = ""\n')

    def test_each_workflow_runs_the_lookup_from_main_and_hands_it_on(self):
        good = self.sha("good")
        url, _ = self.serve([self.make_run(good, 1)], [self.deployment(1, good)], {1: ["success"]})
        broken, _ = self.serve([], fail={self.RUNS: 500})
        work = Path(tempfile.mkdtemp(prefix="pages-deployed-step-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        (work / "tools" / "ci").mkdir(parents=True)
        shutil.copy2(PAGES_DEPLOYED, work / "tools" / "ci" / "pages-deployed.py")
        shim = work / "bin" / "python3"
        shim.parent.mkdir()
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        shim.chmod(0o755)
        for workflow in (LEAKSCAN_YML, PAGES_YML, SWEEP_YML):
            step = [step for step in workflow_steps(workflow.read_text()) if "pages-deployed.py" in step and "run:" in step]
            self.assertEqual(len(step), 1, workflow.name)
            self.assertEqual(step_env_names(step[0]), {"GH_TOKEN"})
            for api, expected in ((url, 0), (broken, 1)):
                with self.subTest(workflow=workflow.name, api=api):
                    output = work / "github-output"
                    output.write_text("")
                    env = self.environment(api)
                    env.update(GITHUB_OUTPUT=str(output), PATH=f"{shim.parent}{os.pathsep}{env['PATH']}")
                    result = subprocess.run(["sh", "-c", run_scripts(step[0])[0]], cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
                    if expected == 0:
                        self.assertEqual(result.returncode, 0, result.stderr.decode())
                        self.assertEqual(output.read_text(), f"deployed={good}\n")
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(output.read_text(), "")


class ListedFileTests(ScanCase):  # m2
    def test_a_listed_file_still_refuses_keys_and_secrets_written_as_code(self):
        scalar = b64url(self.fx.scalar)
        for name, line, rule in (
            ("a JSON member d", '{"' + MEMBER_D + '":"' + scalar + '"}', "text.jwk-private-member"),
            ("a JS member d", "var a={" + MEMBER_D + ':"' + scalar + '"};', "text.jwk-member-key-sized"),
            ("64 hex digits in a string", "var " + MEMBER_D + '="' + self.fx.scalar.hex() + '";', "text.jwk-member-key-sized"),
            ("a JS member priv", "var a={" + "pr" + "iv" + ':"' + scalar + '"};', "text.jwk-member-key-sized"),
            ("a key-store secret option", "const cfg={keystore" + SECRET_WORD.capitalize() + ':"' + self.fx.store_secret + '"};', "text.secret-word"),
            ("a Certify secret property", "CERTIFY_KEYSTORE_" + SECRET_WORD.upper() + '="' + self.fx.store_secret + '"', "text.certify-secret"),
        ):
            with self.subTest(name=name):
                data = vendor_library() + (line + "\n").encode()
                self.write(VENDOR_LIB, data)
                self.write(VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data))
                self.assert_rule(VENDOR_LIB, rule)

    def test_what_the_libraries_carry_stays_narrowed(self):
        # A JSON member d with a number, the 64-hex digest in a template
        # literal, option names and a constant holding the word itself.
        self.write(VENDOR_LIB, vendor_library())
        self.write(VENDOR_MANIFEST, manifest_line(VENDOR_LIB, vendor_library()))
        self.assert_clean()


class GzipRoundFourTests(ScanCase):  # m3, m4
    def test_reserved_flag_bits_and_a_wrong_header_crc_do_not_hide_a_member(self):  # m3
        pem = self.fx.ec_private_pem * 2
        members = {
            "FLG 0x20": gzip_raw(pem, flags=0x20),
            "FLG 0xE0": gzip_raw(pem, flags=0xE0),
            "a wrong header CRC": gzip_raw(pem, hcrc=0x5A5A),
            "a right header CRC": gzip_raw(pem, hcrc=True),
            "FEXTRA and FCOMMENT": gzip_raw(pem, extra=b"AB\x02\x00xy", comment=b"TEST ONLY"),
            "every field, FTEXT and reserved bits": gzip_raw(pem, flags=0xE1, extra=b"AB\x00\x00", comment=b"c", hcrc=0x0101),
        }
        for variant, member in members.items():
            self.assertNotIn(b"PRIV", member)
            # Python's gzip module reads every one of them.
            self.assertEqual(gzip.decompress(member), pem, variant)
            placements = {
                "blobs/k.gz.bin": member,
                "site/k.json": json.dumps({"b": b64(member)}),
                "blobs/k-prefixed.bin": b"\x07" * 7 + member,
                "blobs/k-second-member.bin": gzip_raw(FILLER, flags=0x20) + member,
            }
            for rel, data in placements.items():
                with self.subTest(variant=variant, placement=rel):
                    shutil.rmtree(self.root, ignore_errors=True)
                    self.write(rel, data)
                    self.assert_rule(rel, "text.private-key")

    def test_a_broken_trailer_away_from_offset_0_still_gets_the_binary_rules(self):  # m4
        payload = FILLER + self.fx.pkcs8_der + FILLER
        member = gzip_raw(payload)
        self.assertNotIn(self.fx.pkcs8_der[:24], member)
        for name, rel, data in (
            ("a wrong CRC-32", "blobs/k.bin", b"\x07" + gzip_raw(payload, crc=0)),
            ("a wrong ISIZE", "blobs/k.bin", b"\x07" + gzip_raw(payload, isize=1)),
            ("no trailer", "blobs/k.bin", b"\x07" + member[:-8]),
            ("in a PNG chunk", "site/k.png", make_png(extra=png_chunk(b"gzIp", b"\x07" + gzip_raw(payload, crc=0)))),
        ):
            with self.subTest(name=name):
                shutil.rmtree(self.root, ignore_errors=True)
                self.write(rel, data)
                self.assert_rule(rel, "bin.pkcs8-private-key")

    def test_the_next_member_of_a_multi_member_file_is_read_like_the_first(self):  # m4
        broken = gzip_raw(self.fx.ec_private_pem * 2, crc=0)
        for name, data in (
            ("second member", gzip_raw(FILLER) + broken),
            ("third member", gzip_raw(FILLER) + gzip_raw(FILLER) + broken),
        ):
            with self.subTest(name=name):
                self.write("blobs/multi.bin", data)
                self.assert_rule("blobs/multi.bin", "text.private-key")


class RoundFourEncodingTests(ScanCase):
    def test_a_byte_list_is_split_at_values_beyond_a_byte(self):  # m5
        der = list(self.fx.pkcs8_der)

        def join(values, sep=", "):
            return sep.join(map(str, values))

        for name, text in (
            ("a trailing 999", "var k = [" + join(der) + ", 999];\n"),
            ("a 256 sentinel after a prefix", "var k = [" + join(range(40)) + ", 256, " + join(der) + "];\n"),
            ("a 256 sentinel inside the key", "var k = [" + join(der[:60]) + ", 256, " + join(der[60:]) + "];\n"),
            ("Java (byte) casts", "byte[] k = {" + ", ".join(f"(byte)0x{b:02x}" for b in der) + "};\n"),
            ("semicolons", "k = [" + join(der, "; ") + "]\n"),
        ):
            with self.subTest(name=name):
                self.write("notes/k.js", text)
                self.assert_rule("notes/k.js", "bin.pkcs8-private-key")

    def test_escaped_bytes_in_a_string_are_read_as_bytes(self):  # m6
        der = self.fx.pkcs8_der
        x_escapes = "".join(f"\\x{b:02x}" for b in der)
        u_escapes = "".join(f"\\u00{b:02x}" for b in der)
        for name, rel, text in (
            ("\\x escapes", "site/verify/k.js", 'const k = "' + x_escapes + '";\n'),
            # A code point beyond U+00FF becomes '?' in the bytes and does not
            # void them: written as an escape, and as the character itself.
            ("\\x escapes and an escaped U+2028", "site/verify/k.js", 'const sep = "\\u2028";\nconst k = "' + x_escapes + '";\n'),
            ("\\x escapes and a U+2028", "site/verify/k.js", 'const sep = "\u2028";\nconst k = "' + x_escapes + '";\n'),
            ("\\u00 escapes", "site/verify/k.js", "const k = '" + u_escapes + "';\n"),
            ("a Python bytes literal", "notes/k.py", "k = b'" + x_escapes + "'\n"),
            # Percent-encoding has no \x escape to count: a UTF-8 file's unescaped view is bytes anyway.
            ("percent-encoding", "notes/k.js", "const u = 'data:," + "".join(f"%{b:02X}" for b in der) + "';\n"),
            # Not UTF-8 (one Latin-1 byte): the escapes alone make the bytes.
            ("a file that is not UTF-8", "notes/k.js", ("// caf\xe9\nconst k = '" + x_escapes + "';\n").encode("latin-1")),
        ):
            with self.subTest(name=name):
                shutil.rmtree(self.root, ignore_errors=True)
                self.write(rel, text)
                self.assert_rule(rel, "bin.pkcs8-private-key")


# Copies of the issuer's claim169-1 profile schemas (D-N34: S-02 publishes
# them byte-identical), from jainhitesh9998/inji-certify b52147b5,
# docs/design/schemas/claim169-1/.
CLAIM169_SCHEMAS = {
    "claim169-1.schema.json": "6b5b1ea7d7debf35b150bf81162473afd4bc340ad4260e242e6752a1e0f5a8f9",
    "claim169-1.cddl": "8013e4bd87a11eda5041badb99d332514efbac728ce742affb5fa05970c21f3d",
}


class PublishedSchemaTests(ScanCase):
    def test_the_claim169_schemas_scan_clean(self):
        for name, sha in CLAIM169_SCHEMAS.items():
            data = (REPO_ROOT / "tests" / "data" / "claim169-1" / name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), sha, name)
            self.write("site/vct/demo-national-id/v1" + name[len("claim169-1") :], data)
        self.assert_clean()

    def test_a_schema_that_names_a_private_member_next_to_kty_is_refused(self):
        # The README constraint: a published schema never names d (or another
        # JWK private member); next to kty it reads as a private JWK.
        jwk = {"type": "object", "properties": {KTY: {"type": "string"}, MEMBER_D: {"not": {}}}}
        self.write("site/vct/demo/v1.schema.json", json.dumps({"properties": {"cnf": {"properties": {"jwk": jwk}}}}))
        findings = self.assert_rule("site/vct/demo/v1.schema.json", "json.jwk-private-member")
        self.assertIn("text.jwk-private-member", self.rules_for(findings, "site/vct/demo/v1.schema.json"))


# --------------------------------------------------------------------------
# Invariant: what S-02..S-06 publish scans clean.  Content that real
# credentials, photos and QR codes fill with random-looking bytes comes from
# fixed seeds, so a failure here reproduces.
# --------------------------------------------------------------------------


def seeded(seed: int, size: int) -> bytes:
    return random.Random(seed).randbytes(size)


def photo_jpeg(seed: int, size: int = 6000) -> bytes:
    """A baseline JPEG whose entropy-coded segment is random, the way a real
    photo's scan data looks to a byte scanner (0xFF stuffed as in T.81)."""
    scan = seeded(seed, size).replace(b"\xff", b"\xff\x00")
    sos = JPEG_1X1.index(b"\xff\xda")
    header_end = sos + 2 + struct.unpack(">H", JPEG_1X1[sos + 2 : sos + 4])[0]
    return JPEG_1X1[:header_end] + scan + b"\xff\xd9"


def qr_png(seed: int, side: int = 117) -> bytes:
    """A grey-scale PNG with random black and white modules, its zlib stream
    split over several IDAT chunks as encoders do."""
    rnd = random.Random(seed)
    rows = b"".join(b"\x00" + bytes(rnd.choice((0, 255)) for _ in range(side)) for _ in range(side))
    packed = zlib.compress(rows, 9)
    chunks = b"".join(png_chunk(b"IDAT", packed[i : i + 512]) for i in range(0, len(packed), 512))
    header = png_chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 0, 0, 0, 0))
    return b"\x89PNG\r\n\x1a\n" + header + chunks + png_chunk(b"IEND", b"")


class LegitimateContentTests(ScanCase):
    ISSUER = "https://pki.loremipsum.co.in"

    def jws(self, header: dict, payload: dict, seed: int) -> str:
        return ".".join([b64url(json.dumps(header).encode()), b64url(json.dumps(payload).encode()), b64url(seeded(seed, 64))])

    def mdoc(self, seed: int):
        rnd = random.Random(seed)
        elements = [
            ("family_name", "TEST ONLY Mustermann"),
            ("given_name", "Erika"),
            ("birth_date", cbor2.CBORTag(1004, "1990-01-01")),
            ("portrait", photo_jpeg(seed + 1)),
            ("document_number", "TEST-0001"),
            ("driving_privileges", [{"vehicle_category_code": "B", "issue_date": cbor2.CBORTag(1004, "2026-01-01")}]),
            ("age_over_18", True),
        ]
        items = [
            cbor2.CBORTag(24, cbor2.dumps({"digestID": i, "random": rnd.randbytes(16), "elementIdentifier": k, "elementValue": v}))
            for i, (k, v) in enumerate(elements)
        ]
        device_key = {1: 2, -1: 1, -2: self.fx.x, -3: self.fx.y}
        mso = {
            "version": "1.0",
            "digestAlgorithm": "SHA-256",
            "valueDigests": {"org.iso.18013.5.1": {i: hashlib.sha256(cbor2.dumps(item)).digest() for i, item in enumerate(items)}},
            "deviceKeyInfo": {"deviceKey": device_key},
            "docType": "org.iso.18013.5.1.mDL",
            "validityInfo": {"signed": cbor2.CBORTag(0, "2026-01-01T00:00:00Z"), "validFrom": cbor2.CBORTag(0, "2026-01-01T00:00:00Z"), "validUntil": cbor2.CBORTag(0, "2027-01-01T00:00:00Z")},
            "status": {"status_list": {"idx": 7, "uri": "https://credentials.loremipsum.co.in/status/1"}},
        }
        protected = cbor2.dumps({1: -7})
        issuer_auth = [protected, {33: [self.fx.cert_der, self.fx.ca_cert.public_bytes(serialization.Encoding.DER)]}, cbor2.dumps(cbor2.CBORTag(24, cbor2.dumps(mso))), rnd.randbytes(64)]
        issuer_signed = {"nameSpaces": {"org.iso.18013.5.1": items}, "issuerAuth": issuer_auth}
        response = {
            "version": "1.0",
            "documents": [
                {
                    "docType": "org.iso.18013.5.1.mDL",
                    "issuerSigned": issuer_signed,
                    "deviceSigned": {"nameSpaces": cbor2.CBORTag(24, cbor2.dumps({})), "deviceAuth": {"deviceSignature": [protected, {}, None, rnd.randbytes(64)]}},
                }
            ],
            "status": 0,
        }
        return issuer_signed, response, device_key

    def claim169(self, seed: int) -> bytes:
        rnd = random.Random(seed)
        claims = {
            1: self.ISSUER + "/nid",
            4: 1798761600,
            5: 1767225600,
            6: 1767225600,
            169: {1: "TEST-NID-0001", 2: "1.0", 3: "eng", 4: "TEST ONLY Erika Mustermann", 8: "19900101", 9: 2, 13: "IND", 16: photo_jpeg(seed, 900), 17: 1},
        }
        protected = cbor2.dumps({1: -7, 34: [-16, hashlib.sha256(self.fx.cert_der).digest()]})
        sign1 = cbor2.CBORTag(18, [protected, {4: b"nid-qr-1"}, cbor2.dumps(claims), rnd.randbytes(64)])
        return cbor2.dumps(cbor2.CBORTag(61, sign1))

    def status_bits(self, seed: int) -> bytes:
        bits = bytearray(16384)
        rnd = random.Random(seed)
        for _ in range(40):
            bits[rnd.randrange(len(bits))] |= 1 << rnd.randrange(8)
        return zlib.compress(bytes(bits), 9)

    def test_published_samples_pass(self):
        fx = self.fx
        ca_der = fx.ca_cert.public_bytes(serialization.Encoding.DER)
        rsa_cert = make_cert(fx.rsa_key, ca=True)
        crl = make_crl(fx.ca_key, fx.ca_cert, entries=200)
        public = fx.public_ec_jwk
        rsa_numbers = fx.rsa_key.public_key().public_numbers()

        # S-02: trust material, trust list, JWKS (also under .well-known).
        self.write("site/CNAME", EXPECTED_CNAME + "\n")
        self.write("site/.nojekyll", "")
        self.write("site/trust/iaca/iaca.der", ca_der)
        self.write("site/trust/iaca/iaca.pem", fx.ca_cert_pem)
        self.write("site/trust/iaca/iaca.crl", crl.public_bytes(serialization.Encoding.DER))
        self.write("site/trust/dsc/dsc.der", fx.cert_der)
        self.write("site/trust/dsc/chain.pem", fx.cert_pem + fx.ca_cert_pem + rsa_cert.public_bytes(serialization.Encoding.PEM))
        self.write("site/trust/sd-jwt-ca/ca.crl", crl.public_bytes(serialization.Encoding.PEM))
        jwks = {
            "keys": [
                dict(public, kid="nid-sdjwt-1", use="sig", alg="ES256", x5c=[b64(fx.cert_der), b64(ca_der)]),
                {KTY: "RSA", "kid": "legacy-rsa", "n": b64url_int(rsa_numbers.n), "e": b64url_int(rsa_numbers.e), "alg": "RS256"},
            ]
        }
        self.write("site/nid/.well-known/jwks.json", json.dumps(jwks, indent=2))
        trust_list = {
            "version": 1,
            "entries": [
                {
                    "purpose": purpose,
                    "id": purpose + "-1",
                    "subject": "CN=TEST ONLY leakscan fixture",
                    "sha256": hashlib.sha256(fx.cert_der).hexdigest(),
                    "notBefore": "2026-01-01T00:00:00Z",
                    "notAfter": "2026-01-31T00:00:00Z",
                    "url": self.ISSUER + "/trust/dsc/dsc.der",
                    "crl": {"url": self.ISSUER + "/trust/iaca/iaca.crl", "sha256": hashlib.sha256(crl.public_bytes(serialization.Encoding.DER)).hexdigest(), "nextUpdate": "2026-04-01T00:00:00Z"},
                }
                for purpose in ("mdl-iaca", "nid-sdjwt", "claim169-qr-signer")
            ],
        }
        self.write("site/trust-list.json", json.dumps(trust_list, indent=2))

        # mdoc credentials, a DeviceResponse, their diagnostic and JSON forms.
        issuer_signed, response, device_key = self.mdoc(11)
        self.write("site/credentials/mdl-1.mdoc", cbor2.dumps(issuer_signed))
        self.write("site/credentials/mdl-1-response.cbor.mdoc", cbor2.dumps(response))
        diag = (
            "{\"deviceKey\": {1: 2, -1: 1, -2: h'" + fx.x.hex() + "', -3: h'" + fx.y.hex() + "'},\n"
            " \"valueDigests\": {\"org.iso.18013.5.1\": {0: h'" + seeded(5, 32).hex() + "', 1: h'" + seeded(6, 32).hex() + "'}},\n"
            " \"x5chain\": h'" + fx.cert_der.hex() + "', \"random\": h'" + seeded(7, 16).hex() + "'}\n"
        )
        self.write("site/credentials/mdl-1.diag", diag)
        projection = {"deviceKey": {"1": 2, "-1": 1, "-2": b64(fx.x), "-3": b64(fx.y)}, "portrait": b64(photo_jpeg(12, 2000)), "birth_date": "1990-01-01"}
        self.write("site/credentials/mdl-1.json", json.dumps(projection))

        # SD-JWT VC with cnf, a disclosure named d, and a KB-JWT.
        disclosures = [b64url(json.dumps([b64url(seeded(20 + i, 16)), name, value]).encode()) for i, (name, value) in enumerate((("fullName", "TEST ONLY Erika Mustermann"), ("dateOfBirth", "1990-01-01"), (MEMBER_D, "2026-01-01")))]
        payload = {
            "iss": self.ISSUER + "/nid",
            "iat": 1767225600,
            "exp": 1798761600,
            "vct": self.ISSUER + "/vct/demo-national-id/v1.json",
            "vct#integrity": "sha256-" + b64(seeded(30, 32)),
            "_sd": [b64url(hashlib.sha256(d.encode()).digest()) for d in disclosures],
            "_sd_alg": "sha-256",
            "cnf": {"jwk": public},
            "status": {"status_list": {"idx": 3, "uri": "https://credentials.loremipsum.co.in/status/2"}},
        }
        issuer_jwt = self.jws({"alg": "ES256", "typ": "dc+sd-jwt", "x5c": [b64(fx.cert_der), b64(ca_der)]}, payload, 31)
        sdjwt = issuer_jwt + "~" + "~".join(disclosures) + "~"
        kb = self.jws({"alg": "ES256", "typ": "kb+jwt"}, {"iat": 1767225600, "aud": self.ISSUER + "/verify/", "nonce": b64url(seeded(32, 16)), "sd_hash": b64url(hashlib.sha256(sdjwt.encode()).digest())}, 33)
        self.write("site/credentials/nid-1.sdjwt", sdjwt)
        self.write("site/credentials/nid-1-presentation.sdjwt", sdjwt + kb)
        self.write("site/credentials/nid-1.json", json.dumps({"header": {"alg": "ES256"}, "payload": payload, "disclosures": [json.loads(base64.urlsafe_b64decode(d + "==")) for d in disclosures]}, indent=2))

        # Faces: JPEG, ISO/IEC 19794-5 record and its decoded header.
        self.write("site/credentials/face-1.jpg", photo_jpeg(40))
        self.write("site/credentials/face-1.fac", make_fac(photo_jpeg(41)))
        self.write("site/credentials/face-1.fac.json", json.dumps({"formatIdentifier": "FAC", "version": "010", "faceImageType": 1, "imageDataType": 0}))

        # Claim 169: the CWT, its QR payload (zlib, Base45) and the QR image.
        cwt = self.claim169(50)
        self.write("site/credentials/nid-1-qr.cwt", cwt)
        self.write("site/credentials/nid-1-qr.json", json.dumps({"qr": base45(zlib.compress(cwt, 9)), "mapping": {"id": "TEST-NID-0001", "fullName": "TEST ONLY Erika Mustermann"}}))
        self.write("site/credentials/nid-1-qr.png", qr_png(51))
        self.write("samples/nid-1-qr.zlib.bin", zlib.compress(cwt, 9))
        self.write("samples/nid-1-qr.b45.txt", base45(zlib.compress(cwt, 9)) + "\n")

        # Status lists (Token Status List, JWT and CWT).
        bits = self.status_bits(60)
        status_payload = {"sub": "https://credentials.loremipsum.co.in/status/2", "iat": 1767225600, "exp": 1767312000, "ttl": 43200, "status_list": {"bits": 1, "lst": b64url(bits)}}
        self.write("site/status/snapshots/2026-12-01/nid.jwt", self.jws({"alg": "ES256", "typ": "statuslist+jwt", "x5c": [b64(fx.cert_der)]}, status_payload, 61))
        status_claims = {2: "https://credentials.loremipsum.co.in/status/1", 6: 1767225600, 4: 1767312000, 65534: 43200, 65533: {"bits": 1, "lst": self.status_bits(62)}}
        self.write("site/status/snapshots/2026-12-01/mdl.cwt", cbor2.dumps(cbor2.CBORTag(18, [cbor2.dumps({1: -7, 16: "application/statuslist+cwt"}), {33: fx.cert_der}, cbor2.dumps(status_claims), seeded(63, 64)])))

        # W3C VC with a Data Integrity proof, and its DID document.
        did_doc = {
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": "did:web:pki.loremipsum.co.in",
            "verificationMethod": [{"id": "did:web:pki.loremipsum.co.in#key-1", "type": "Multikey", "controller": "did:web:pki.loremipsum.co.in", "publicKeyMultibase": "z" + base58(b"\x80\x24" + fx.key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint))}],
        }
        self.write("site/.well-known/did.json", json.dumps(did_doc))
        vc = {
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": "did:web:pki.loremipsum.co.in",
            "credentialSubject": {"id": "did:example:holder", "name": "TEST ONLY"},
            "proof": {"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "verificationMethod": "did:web:pki.loremipsum.co.in#key-1", "proofPurpose": "assertionMethod", "proofValue": "z" + base58(seeded(70, 64))},
        }
        self.write("site/credentials/vc-1.json", json.dumps(vc))

        # Schemas and Type Metadata (the CDDL carries its source's sha256 and commit).
        self.write("site/vct/demo-national-id/v1.json", json.dumps({"vct": self.ISSUER + "/vct/demo-national-id/v1.json", "display": [{"lang": "en", "name": "Demo National ID"}]}))
        self.write("site/vct/demo-national-id/v1.schema.json", json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": {"fullName": {"type": "string"}, "dateOfBirth": {"type": "string", "format": "date"}}}))
        self.write(
            "site/vct/demo-national-id/v1.cddl",
            "; source: docs/design/schemas/claim169-1/v1.cddl at " + seeded(80, 20).hex() + "\n; sha256 " + seeded(81, 32).hex() + "\nnational-id = { * tstr => any }\n",
        )

        # S-03/S-04: results, the verifier page with an SVG icon and JWK checks.
        self.write("site/results/latest.json", json.dumps([{"artifact": "mdl-1", "library": "@owf/mdoc@0.4.0", "check": "signature", "result": "PASS", "detail": ""}]))
        self.write(
            "site/verify/index.html",
            "<!DOCTYPE html><title>verify</title>\n"
            '<svg viewBox="0 0 24 24"><path ' + MEMBER_D + '="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2z"/></svg>\n'
            "<script src=\"app.js\"></script>\n",
        )
        self.write(
            "site/verify/app.js",
            "export function checkJwk(jwk) {\n"
            "  if (jwk." + KTY + ' !== "EC") throw new Error("not EC");\n'
            '  if ("' + MEMBER_D + '" in jwk) throw new Error("a JWKS must not carry private members");\n'
            "  const " + MEMBER_D + " = new Date();\n"
            "  return { " + KTY + ": jwk." + KTY + ", crv: jwk.crv, checked: " + MEMBER_D + ".toISOString() };\n"
            "}\n",
        )
        self.write("site/index.html", "<!DOCTYPE html><title>TEST ONLY</title>\n")
        self.assert_clean()


class RealGitleaksHookTest(GitCase):
    """The pre-push hook with the real gitleaks, when LEAKSCAN_TEST_GITLEAKS
    names the pinned release binary (CI installs it; locally it is optional)."""

    def setUp(self):
        super().setUp()
        binary = os.environ.get("LEAKSCAN_TEST_GITLEAKS")
        if not binary:
            self.skipTest("LEAKSCAN_TEST_GITLEAKS is not set")
        self.env["GITLEAKS"] = binary

    def test_gitleaks_refuses_what_leakscan_has_no_rule_for(self):
        repo = HookTests.make_hooked_repo(self)
        remote = self.root / "remote.git"
        self.git("init", "-q", "--bare", str(remote), cwd=self.root)
        self.git("remote", "add", "origin", str(remote), cwd=repo)
        self.git("push", "-q", "origin", "main", cwd=repo)
        # A provider token (GitHub's classic personal-token shape), assembled
        # here so this file holds no token: leakscan has no rule for it.
        alphabet, rnd = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", random.Random(7)
        token = "gh" + "p_" + "".join(rnd.choice(alphabet) for _ in range(36))
        self.commit_file(repo, "notes/ci.txt", f"token: {token}\n".encode(), "a token")
        result, _ = run_tool("--range", "HEAD", cwd=repo)
        self.assertEqual(result.returncode, 0, "leakscan alone does not refuse it")
        refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"leaks found", refused.stdout + refused.stderr)


# --------------------------------------------------------------------------
# Workflows, requirements and repository files (M1, M6, m3, m8, nits).
# --------------------------------------------------------------------------


class WorkflowTests(unittest.TestCase):
    pages = (REPO_ROOT / ".github" / "workflows" / "pages.yml").read_text()
    scan = (REPO_ROOT / ".github" / "workflows" / "leakscan.yml").read_text()

    @staticmethod
    def job(text: str, name: str) -> str:
        match = re.search(rf"^  {name}:\n(.*?)(?=^  \S|\Z)", text, re.S | re.M)
        assert match, name
        return match.group(1)

    def test_pages_deploy_depends_on_a_scanning_build(self):
        build = self.job(self.pages, "build")
        deploy = self.job(self.pages, "deploy")
        self.assertIn("needs: build", deploy)
        self.assertRegex(deploy, r"permissions:\n\s+pages: write\n\s+id-token: write")
        self.assertNotIn("pages: write", build)
        self.assertNotIn("id-token", build)
        self.assertRegex(build, r"permissions:\n\s+contents: read\n")
        steps = [
            "test -d site && ! test -L site",
            "--require-hashes --only-binary=:all:",
            "gitleaks\" git",
            "leakscan.py --range",
            'python tools/leakscan.py "$@"\n',
            'leakscan.py --tree site "$@"',
            "upload-pages-artifact",
        ]
        positions = [build.find(step) for step in steps]
        self.assertNotIn(-1, positions, dict(zip(steps, positions)))
        self.assertEqual(positions, sorted(positions), "the upload must come after every scan")
        self.assertIn("fetch-depth: 0", build)
        self.assertNotIn("upload-pages-artifact", deploy)

    def test_one_job_per_workflow_reads_the_deployments(self):  # round 4 m1, round 5 MAJ-1, round 6 MINOR 1-2
        # Every workflow: a `deployed` job, on every event (round 6 MINOR 1),
        # alone with actions: read and deployments: read (MINOR 2), running
        # nothing but pages-deployed.py as checked out from main.  Every
        # other job keeps contents: read only.
        workflows = {"pages.yml": self.pages, "leakscan.yml": self.scan, "sweep.yml": SWEEP_YML.read_text()}
        for name, text in workflows.items():
            with self.subTest(workflow=name):
                self.assertRegex(text, r"\npermissions:\n  contents: read\n\n")  # workflow-wide: nothing more
                self.assertEqual(text.count("deployments: read"), 1)
                self.assertEqual(text.count("actions: read"), 1)
                self.assertNotRegex(text.split("\n  deploy:\n", 1)[0], r":\s*write\b")  # only pages.yml's deploy writes
                deployed = self.job(text, "deployed")
                self.assertRegex(deployed, r"permissions:\n\s+contents: read\n\s+actions: read\n\s+deployments: read\n")
                self.assertNotIn("if:", deployed)
                self.assertIn("ref: main\n", deployed)
                self.assertIn("persist-credentials: false", deployed)
                self.assertEqual([script.strip().splitlines()[1] for script in run_scripts(deployed)], ["deployed=$(python3 tools/ci/pages-deployed.py)"])
                self.assertIn("GH_TOKEN: ${{ github.token }}", deployed)
                self.assertIn("deployed: ${{ steps.deployed.outputs.deployed }}", deployed)
                jobs = re.findall(r"^  ([\w-]+):\n", text.split("\njobs:\n", 1)[1], re.M)
                for job in (job for job in jobs if job != "deployed"):
                    body = self.job(text, job)
                    self.assertNotIn("deployments", body, job)
                    self.assertNotIn("actions: read", body, job)
                    if job != "deploy":
                        self.assertIn("needs: deployed", body, job)
                        self.assertIn("DEPLOYED: ${{ needs.deployed.outputs.deployed }}", body, job)
        self.assertRegex(self.job(self.pages, "build"), r"permissions:\n\s+contents: read\n\s+steps:")
        # leakscan.yml and sweep.yml run their scan when the lookup failed
        # (nothing approved); pages.yml builds nothing then.
        self.assertIn("if: ${{ !cancelled() }}", self.job(self.scan, "leakscan"))
        self.assertIn("if: ${{ !cancelled() }}", self.job(workflows["sweep.yml"], "sweep"))
        self.assertNotIn("if:", self.job(self.pages, "build"))

    def test_leakscan_workflow_scans_the_pushed_range(self):
        self.assertIn("fetch-depth: 0", self.scan)
        self.assertIn('--log-opts="$RANGE"', self.scan)
        self.assertIn('leakscan.py --range "$RANGE"', self.scan)
        self.assertIn("--require-hashes --only-binary=:all:", self.scan)
        for text in (self.scan, self.pages, SWEEP_YML.read_text()):
            self.assertNotRegex(text, r"run:.*\$\{\{", "expressions go through env, not into scripts")
            for script in (script for step in workflow_steps(text) for script in run_scripts(step)):
                self.assertNotIn("${{", script)

    def test_unit_tests_run_the_real_gitleaks(self):
        tests = self.scan.split("- name: Unit tests", 1)[1].split("- name:", 1)[0]
        self.assertIn("LEAKSCAN_TEST_GITLEAKS: ${{ runner.temp }}/gitleaks", tests)
        self.assertLess(self.scan.find("install-gitleaks.sh"), self.scan.find("- name: Unit tests"))

    def test_every_action_is_pinned_by_commit_sha(self):
        for name, text in (("pages", self.pages), ("leakscan", self.scan), ("sweep", SWEEP_YML.read_text())):
            uses = re.findall(r"uses:\s*(\S+)", text)
            self.assertTrue(uses, name)
            for use in uses:
                with self.subTest(workflow=name, action=use):
                    self.assertRegex(use, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")

    def test_requirements_are_exact_and_hashed(self):
        text = (REPO_ROOT / "tools" / "requirements.txt").read_text()
        requirements = re.findall(r"^([A-Za-z0-9_.-]+)==([^\s;]+)", text, re.M)
        self.assertEqual({name for name, _ in requirements}, {"cbor2", "cffi", "cryptography", "pycparser"})
        for block in re.split(r"\n(?=[A-Za-z])", text.split("\n\n", 1)[1]):
            with self.subTest(block=block.splitlines()[0]):
                self.assertRegex(block, r"--hash=sha256:[0-9a-f]{64}")

    def test_gitleaks_is_pinned_with_its_sha256(self):
        script = (REPO_ROOT / "tools" / "ci" / "install-gitleaks.sh").read_text()
        self.assertRegex(script, r'GITLEAKS_VERSION="\d+\.\d+\.\d+"')
        self.assertRegex(script, r'GITLEAKS_SHA256="[0-9a-f]{64}"')
        self.assertIn("sha256sum -c", script)

    def test_gitignore_lists_the_forbidden_names(self):
        ignored = set((REPO_ROOT / ".gitignore").read_text().split())
        for suffix in leakscan.FORBIDDEN_NAME_SUFFIXES:
            self.assertIn("*" + suffix, ignored)
        for name in leakscan.FORBIDDEN_NAMES:
            self.assertIn(name, ignored)

    def test_hooks_are_executable(self):
        for path in (HOOKS / "pre-commit", HOOKS / "pre-merge-commit", HOOKS / "pre-push", CHECK_HOOKS):
            with self.subTest(hook=path.name):
                self.assertTrue(os.access(path, os.X_OK))

    def test_readme_says_to_delete_the_backup_ref_before_publishing(self):  # round 4 nit
        readme = (REPO_ROOT / "README.md").read_text()
        settings = readme.split("### Repository settings", 1)[1].split("\n## ", 1)[0]
        self.assertIn("git update-ref -d refs/backup/pre-squash", settings)
        self.assertIn("Before the repository is created", settings)

    def test_readme_makes_the_hooks_required(self):
        readme = (REPO_ROOT / "README.md").read_text()
        setup = readme.split("## Local setup", 1)[1].split("\n## ", 1)[0]
        self.assertIn("git config core.hooksPath .githooks", setup)
        self.assertIn("tools/check-hooks.sh", setup)
        self.assertIn("push protection", readme)

    def test_landing_page_meta_csp(self):
        page = (REPO_ROOT / "site" / "index.html").read_text()
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]*)"', page).group(1)
        self.assertNotIn("frame-ancestors", csp)
        self.assertNotIn("data:", csp)


class RepositoryTests(unittest.TestCase):
    def test_site_tree_is_clean(self):
        result, findings = run_tool("--tree", str(REPO_ROOT / "site"), cwd=REPO_ROOT)
        self.assertEqual(result.returncode, 0, findings)

    def test_repository_history_is_clean(self):
        if not (REPO_ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        # Every listing this checkout has counts: the history is published.
        result, findings = run_tool("--range", "HEAD", "--approved-from", "HEAD", cwd=REPO_ROOT)
        self.assertEqual(result.returncode, 0, findings or result.stderr.decode())

    def test_tool_and_tests_are_clean(self):
        # What the repository holds: tracked files, and untracked ones that
        # .gitignore does not exclude.  A local tests/__pycache__ is not part
        # of it (compiled, this module spells what its source assembles from
        # fragments); a whole-tree scan skips it too (D-S01-17).
        directories = ("tools", "tests", ".githooks", ".github")
        if (REPO_ROOT / ".git").exists():
            listed = subprocess.run(
                ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *directories],
                cwd=REPO_ROOT, env=GIT_ENV, stdout=subprocess.PIPE, check=True,
            ).stdout.decode().split("\0")
        else:
            listed = [
                str(path.relative_to(REPO_ROOT))
                for directory in directories
                for path in (REPO_ROOT / directory).rglob("*")
                if not path.is_dir() and "__pycache__" not in path.parts
            ]
        copy = Path(tempfile.mkdtemp(prefix="leakscan-self-"))
        self.addCleanup(shutil.rmtree, copy, ignore_errors=True)
        for rel in filter(None, listed):
            source, target = REPO_ROOT / rel, copy / rel
            if source.exists() or source.is_symlink():  # a deleted file may still be in the index
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target, follow_symlinks=False)
        self.assertTrue((copy / "tools" / "leakscan.py").is_file())
        for directory in directories:
            with self.subTest(directory=directory):
                result, findings = run_tool("--tree", str(copy / directory), cwd=copy)
                self.assertEqual(result.returncode, 0, findings)


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------------------
# Review round 5 (of 4e88ace3).  Each test fails on 4e88ace3's scanner,
# hooks, scripts or workflows; README "Decisions" D-S01-7 to D-S01-9.
# DeployedApprovalTests (MAJ-1) and the tag-deletion tests in
# WorkflowTagReplayTests (MINOR 1) sit next to the classes they extend.
# --------------------------------------------------------------------------

FIXED_SCALAR = int("5eed" * 16, 16)
MAX_LIST_COMMENT_EXPECTED = 1024  # README "Encodings": comments of up to 1024 characters
DER_TAG_BYTES = (0x30, 0x02, 0x04, 0x06, 0xA0, 0xA1, 0x03)


def fixed_ec_der():
    """PKCS#8 and SEC1 DER of a P-256 test key with a fixed scalar, so which
    bytes an escape lands on is the same on every run."""
    key = ec.derive_private_key(FIXED_SCALAR, ec.SECP256R1())
    return tuple(
        key.private_bytes(serialization.Encoding.DER, form, serialization.NoEncryption())
        for form in (serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL)
    )


def mixed_escapes(der: bytes, count: int) -> bytes:
    """der as raw bytes with count of them written as \\xXX: its DER tag
    bytes first, in order, then the bytes after them (the round-5 review's
    genesc.py "mixed-N" files)."""
    chosen = set(sorted(range(len(der)), key=lambda i: (der[i] not in DER_TAG_BYTES, i))[:count])
    return b"".join(b"\\x%02x" % b if i in chosen else bytes([b]) for i, b in enumerate(der))


class RoundFiveEscapeTests(ScanCase):  # MINOR 3
    def setUp(self):
        super().setUp()
        self.pkcs8, self.sec1 = fixed_ec_der()
        # No quote or backslash in either: the escape counts below are exact.
        self.assertNotIn(b'"', self.pkcs8 + self.sec1)
        self.assertNotIn(b"\\", self.pkcs8 + self.sec1)

    @staticmethod
    def one_raw_byte(text: str, char: str) -> bytes:
        """text as UTF-8, but the first char as its one Latin-1 byte (not
        UTF-8 on its own)."""
        index = text.index(char)
        data = text[:index].encode() + char.encode("latin-1") + text[index + 1 :].encode()
        assert len(re.findall(rb"\\(x|u00)[0-9a-f]{2}", data)) >= 4, "four escapes make such a file be decoded as UTF-8"
        return data

    def check(self, rel: str, data, rule: str):
        shutil.rmtree(self.root, ignore_errors=True)
        self.write(rel, data)
        self.assert_rule(rel, rule)

    def test_four_to_fifteen_escapes_among_raw_bytes_are_read_as_bytes(self):
        for count in range(4, 16):
            for form, der, rule in (("PKCS#8", self.pkcs8, "bin.pkcs8-private-key"), ("SEC1", self.sec1, "bin.ec-private-key")):
                with self.subTest(form=form, escapes=count):
                    blob = b'var k = "' + mixed_escapes(der, count) + b'";\n'
                    self.assertEqual(blob.count(b"\\x"), count)
                    self.assertRaises(UnicodeDecodeError, blob.decode, "utf-8")
                    self.check("notes/k.bin", blob, rule)

    def test_mixed_escapes_in_utf16_are_read_as_bytes(self):
        # A UTF-16 view has no UTF-8 reading: the escape count alone decides.
        for count in (4, 15):
            with self.subTest(escapes=count):
                chosen = set(sorted(range(len(self.pkcs8)), key=lambda i: (self.pkcs8[i] not in DER_TAG_BYTES, i))[:count])
                text = 'var k = "' + "".join(f"\\x{b:02x}" if i in chosen else chr(b) for i, b in enumerate(self.pkcs8)) + '";\n'
                self.check("notes/k.js", text.encode("utf-16"), "bin.pkcs8-private-key")

    def test_three_escapes_in_a_file_that_is_not_utf8_are_a_limit(self):
        # README "Limits": below four, such a file is read as written, so the
        # PKCS#8 wrapper stays broken (its raw SEC1 core is still found).
        self.write("notes/k.bin", b'var k = "' + mixed_escapes(self.pkcs8, 3) + b'";\n')
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(self.rules_for(findings, "notes/k.bin"), {"bin.ec-private-key"}, result.stderr.decode())

    def test_a_repr_is_unescaped_in_the_utf8_view_itself(self):
        # One step, not a second unescape of the view's bytes: a repr nested
        # in other encodings keeps the depth budget of any other view.
        self.write("notes/k.py", "K = %r\n" % self.pkcs8.decode("latin-1"))
        findings = self.assert_rule("notes/k.py", "bin.pkcs8-private-key")
        details = [f["detail"] for f in findings if f["rule"] == "bin.pkcs8-private-key"]
        self.assertEqual(details, ["PKCS#8 PrivateKeyInfo structure at byte 5 (via UTF-8 unescaped bytes)"])

    def test_reprs_that_write_latin1_as_itself_are_read_as_bytes(self):
        pkcs8, sec1 = self.pkcs8.decode("latin-1"), self.sec1.decode("latin-1")
        for name, rel, data, rule in (
            ("Python str repr of PKCS#8", "notes/k.py", ("K = %r\n" % pkcs8).encode(), "bin.pkcs8-private-key"),
            ("Python str repr of SEC1", "notes/k.py", ("K = %r\n" % sec1).encode(), "bin.ec-private-key"),
            ("and a stray byte that is not UTF-8", "notes/k.py", ("K = %r\n" % sec1).encode() + b"# \xff\n", "bin.ec-private-key"),
            # The long-form length byte 0x81 written raw among UTF-8
            # characters: the file is not UTF-8, and that byte must stay
            # itself, not become '?'.
            ("a raw byte inside the key", "notes/k.json", self.one_raw_byte(json.dumps({"blob": pkcs8}, ensure_ascii=False), "\x81"), "bin.pkcs8-private-key"),
            ("JSON.stringify of PKCS#8", "notes/k.json", json.dumps({"blob": pkcs8}, ensure_ascii=False).encode(), "bin.pkcs8-private-key"),
            ("the same under site/", "site/verify/k.json", json.dumps({"blob": pkcs8}, ensure_ascii=False).encode(), "bin.pkcs8-private-key"),
        ):
            with self.subTest(name=name):
                self.check(rel, data, rule)

    def test_octal_escapes_are_unescaped(self):
        for name, text, rule in (
            ("C, three digits", 'const char k[] = "' + "".join(f"\\{b:03o}" for b in self.sec1) + '";\n', "bin.ec-private-key"),
            ("C, shortest form", 'const char k[] = "' + "".join(f"\\{b:o}" for b in self.sec1) + '";\n', "bin.ec-private-key"),
            ("JS \\0 for NUL", 'var k = "' + "".join("\\0" if b == 0 else f"\\x{b:02x}" for b in self.pkcs8) + '";\n', "bin.pkcs8-private-key"),
            # Mixed in a file that is not UTF-8: three-digit octal escapes count.
            ("octal among raw bytes", None, "bin.pkcs8-private-key"),
        ):
            with self.subTest(name=name):
                if text is None:
                    chosen = set(sorted(i for i, b in enumerate(self.pkcs8) if b in DER_TAG_BYTES)[:6])
                    text = b'char k[] = "' + b"".join(b"\\%03o" % b if i in chosen else bytes([b]) for i, b in enumerate(self.pkcs8)) + b'";\n'
                self.check("notes/k.c", text, rule)


class RoundFiveByteListTests(ScanCase):  # MINOR 4
    def lists(self, der: bytes):
        values = [f"0x{b:02x}" for b in der]
        return (
            ("// after each value", "const uint8_t k[] = {\n" + "".join(f"  {v}, // byte {i}\n" for i, v in enumerate(values)) + "};\n"),
            ("/* */ before each value", "const k = [" + ", ".join(f"/* {i} */ {v}" for i, v in enumerate(values)) + "];\n"),
            ("# after each value", "k = [\n" + "".join(f"    {b},  # {i}\n" for i, b in enumerate(der)) + "]\n"),
            ("a comment before the comma", "const k = [" + " /* x */, ".join(values) + "];\n"),
            # A number in a comment is no value: counted, 1000 + i would split
            # the list at every value.
            ("numbers beyond a byte in comments", "const k = [" + ", ".join(f"{v} /* {1000 + i}, {i} */" for i, v in enumerate(values)) + "];\n"),
            ("a block comment over lines", "const k = [\n" + ",\n".join(f"  {v} /* {i}\n   * more */" for i, v in enumerate(values)) + "\n];\n"),
        )

    def test_comments_between_byte_values_are_skipped(self):
        for name, text in self.lists(self.fx.pkcs8_der):
            with self.subTest(name=name):
                shutil.rmtree(self.root, ignore_errors=True)
                self.write("notes/k.js", text)
                self.assert_rule("notes/k.js", "bin.pkcs8-private-key")

    def test_a_comment_beyond_the_bound_breaks_the_list(self):  # README "Limits"
        values = [f"0x{b:02x}" for b in self.fx.pkcs8_der]
        # Between "/*" and "*/": a space, the x's and a space.
        for length, found in ((MAX_LIST_COMMENT_EXPECTED - 2, True), (MAX_LIST_COMMENT_EXPECTED - 1, False)):
            with self.subTest(length=length):
                shutil.rmtree(self.root, ignore_errors=True)
                self.write("notes/k.js", "const k = [" + f", /* {'x' * length} */ ".join(values) + "];\n")
                result, findings = self.run_scan("--tree", str(self.root))
                self.assertEqual("bin.pkcs8-private-key" in self.rules_for(findings, "notes/k.js"), found, result.stderr.decode())


class ApprovedOnlyTests(GitCase):  # MAJ-1: leakscan.py --approved-only, and --approved-from in a tree scan
    def setUp(self):
        super().setUp()
        self.repo = self.make_repo()
        self.p0 = self.head(self.repo)
        data = vendor_library()
        self.commit_file(self.repo, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data).encode(), "list the library")
        self.listed = self.head(self.repo)
        self.commit_file(self.repo, VENDOR_LIB, data, "vendor it")
        self.vendored = self.head(self.repo)

    def scan(self, *args: str, cwd: Path | None = None):
        result, _ = run_tool(*args, cwd=cwd or self.repo, env=self.env)
        return result

    def assert_passes(self, *args: str, cwd: Path | None = None):
        result = self.scan(*args, cwd=cwd)
        self.assertEqual(result.returncode, 0, (args, result.stdout.decode() + result.stderr.decode()))

    def assert_refused(self, *args: str, cwd: Path | None = None):
        result = self.scan(*args, cwd=cwd)
        self.assertEqual(result.returncode, 1, (args, result.stdout.decode() + result.stderr.decode()))
        self.assertIn(b"text.secret-word", result.stdout)

    def test_approved_only_drops_the_range_base(self):
        span = f"{self.listed}..{self.vendored}"
        self.assert_passes("--range", span)  # the base holds the listing
        self.assert_refused("--range", span, "--approved-only")
        self.assert_refused("--range", span, "--approved-only", "--approved-from", self.p0)
        self.assert_passes("--range", span, "--approved-only", "--approved-from", self.listed)
        self.assert_refused("--range", self.vendored, "--approved-only", "--approved-from", self.p0)
        self.assert_passes("--range", self.vendored, "--approved-only", "--approved-from", self.listed)

    def test_a_tree_scan_takes_its_listings_from_the_approved_revisions(self):
        self.assert_passes()  # the tree's own manifest
        self.assert_passes("--tree", "site")
        for args in ((), ("--tree", "site")):
            with self.subTest(args=args):
                self.assert_refused(*args, "--approved-only")
                self.assert_refused(*args, "--approved-from", self.p0)
                self.assert_refused(*args, "--approved-only", "--approved-from", self.p0)
                self.assert_passes(*args, "--approved-from", self.listed)
                self.assert_passes(*args, "--approved-only", "--approved-from", self.p0, "--approved-from", self.listed)
        # From a subdirectory too: the work tree is found from the scanned path.
        self.assert_refused("--tree", ".", "--approved-only", cwd=self.repo / "site")
        self.assert_passes("--tree", ".", "--approved-from", self.listed, cwd=self.repo / "site")

    def test_the_tree_manifest_is_still_checked(self):
        # Replaced as the source of approvals, the manifest is still parsed
        # and a bad one is still a finding.
        (self.repo / VENDOR_MANIFEST).write_text("not a manifest line\n")
        result = self.scan("--approved-from", self.listed)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"vendor.manifest", result.stdout)

    def test_the_options_are_refused_where_they_mean_nothing(self):
        outside = self.root / "outside"
        outside.mkdir()
        for args, cwd in (
            (("--staged", "--approved-only"), self.repo),
            (("--staged", "--approved-from", self.listed), self.repo),
            (("--exclude-remote", "origin"), self.repo),
            (("--tree", str(outside), "--approved-from", "HEAD"), self.root),
            (("--approved-from", "--all"), self.repo),
            (("--approved-from", "no-such-revision"), self.repo),
        ):
            with self.subTest(args=args):
                self.assertEqual(self.scan(*args, cwd=cwd).returncode, 2)


class SweepTests(CheckoutCase):  # MINOR 2: sweep.yml (leakscan.yml until round 6), tools/ci/sweep.sh
    def setUp(self):
        super().setUp()
        self.work = self.make_repo("work")
        self.git("remote", "add", "origin", str(self.origin), cwd=self.work)
        self.git("push", "-q", "origin", "main", cwd=self.work)

    def sweep(self, deployed: str = ""):
        """The sweep step, in the clone a scheduled run checks out (with an
        origin/HEAD too, as git clone leaves one: not a branch of its own)."""
        ci = self.checkout("refs/heads/main", None)
        self.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main", cwd=ci)
        return self.run_step(SWEEP_YML, "tools/ci/sweep.sh", ci, DEPLOYED=deployed)

    def test_tags_pushed_four_at_a_time_are_scanned(self):
        # GitHub sends no push event for these: only the sweep sees them.
        self.git("tag", "-a", "-m", "release 1", "t1", cwd=self.work)
        self.git("tag", "-a", "-m", "release 2\n\n" + self.fx.ec_private_pem.decode(), "t2", cwd=self.work)
        path = self.root / "outside.der"
        path.write_bytes(self.fx.pkcs8_der)
        blob = self.git("hash-object", "-w", str(path), cwd=self.work).stdout.decode().strip()
        self.git("tag", "t3", blob, cwd=self.work)
        self.git("checkout", "-q", "--detach", cwd=self.work)
        self.commit_file(self.work, "notes/k.pem", self.fx.ec_private_pem, "off every branch")
        off_branch = self.head(self.work)
        self.git("tag", "t4", off_branch, cwd=self.work)
        self.git("checkout", "-q", "main", cwd=self.work)
        self.git("push", "-q", "origin", "t1", "t2", "t3", "t4", cwd=self.work)
        t2 = self.head(self.work, "refs/tags/t2")
        result = self.sweep()
        output = result.stdout.decode()
        self.assertEqual(result.returncode, 1, output + result.stderr.decode())
        for ref in ("refs/remotes/origin/main", "refs/tags/t1", "refs/tags/t2", "refs/tags/t3", "refs/tags/t4"):
            self.assertIn(f"sweep: {ref}", output)
        self.assertIn(f"{t2[:12]}:(tag message)", output)
        self.assertIn("ref.not-a-commit", output)
        self.assertIn(f"{off_branch[:12]}:notes/k.pem", output)

    def test_every_branch_history_is_scanned(self):
        self.git("checkout", "-q", "-b", "feature", cwd=self.work)
        self.commit_file(self.work, "notes/k.pem", self.fx.ec_private_pem, "add a key")
        keyed = self.head(self.work)
        self.delete_file(self.work, "notes/k.pem", "and delete it")
        self.git("tag", "v1", keyed, cwd=self.work)  # a tag on a branch's commit
        self.git("push", "-q", "origin", "feature", "v1", cwd=self.work)
        result = self.sweep()
        self.assertEqual(result.returncode, 1, result.stdout.decode() + result.stderr.decode())
        # Reported once: the tag's scan skips what the branches hold.
        self.assertEqual(result.stdout.count(f"text.private-key\t{keyed[:12]}:notes/k.pem".encode()), 1, result.stdout.decode())

    def test_a_clean_repository_passes(self):
        self.git("checkout", "-q", "-b", "feature", cwd=self.work)
        self.commit_file(self.work, "site/index.html", b"<!DOCTYPE html><title>t</title>\n", "page")
        self.git("tag", "-a", "-m", "release 1", "v1", cwd=self.work)
        self.git("tag", "v1-light", cwd=self.work)
        self.git("push", "-q", "origin", "feature", "v1", "v1-light", cwd=self.work)
        result = self.sweep()
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
        for ref in ("refs/remotes/origin/main", "refs/remotes/origin/feature", "refs/tags/v1", "refs/tags/v1-light"):
            self.assertIn(f"sweep: {ref}".encode(), result.stdout)
        self.assertNotIn(b"refs/remotes/origin/HEAD", result.stdout)

    def test_listings_count_from_the_deployment_alone(self):
        p0 = self.head(self.work)
        data = vendor_library()
        self.commit_file(self.work, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data).encode(), "list the library")
        listed = self.head(self.work)
        self.commit_file(self.work, VENDOR_LIB, data, "vendor it")
        self.git("tag", "v1", cwd=self.work)
        self.git("push", "-q", "origin", "main", "v1", cwd=self.work)
        self.assertEqual(self.sweep(deployed=listed).returncode, 0)
        for deployed in ("", p0, listed[:12]):
            with self.subTest(deployed=deployed):
                refused = self.sweep(deployed=deployed)
                self.assertEqual(refused.returncode, 1, refused.stdout.decode() + refused.stderr.decode())
                self.assertIn(b"text.secret-word", refused.stdout)

    def test_a_clone_without_branches_fails(self):
        ci = self.make_repo("bare-clone")
        (ci / "tools" / "ci").mkdir(parents=True)
        shutil.copy2(TOOL, ci / "tools" / "leakscan.py")
        for script in ("push-range.sh", "sweep.sh"):
            shutil.copy2(REPO_ROOT / "tools" / "ci" / script, ci / "tools" / "ci" / script)
        result = self.run_script("sh tools/ci/sweep.sh\n", ci)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"no branch in this clone", result.stderr)
        self.assertIn(b"git ls-remote origin failed", result.stderr)  # round 6 MINOR 4: no origin to ask

    def test_an_unreadable_remote_fails(self):  # round 6 MINOR 4
        ci = self.checkout("refs/heads/main", None)
        self.git("remote", "set-url", "origin", str(self.root / "gone.git"), cwd=ci)
        result = self.run_step(SWEEP_YML, "tools/ci/sweep.sh", ci, DEPLOYED="")
        self.assertEqual(result.returncode, 1, result.stdout.decode() + result.stderr.decode())
        self.assertIn(b"git ls-remote origin failed", result.stderr)
        self.assertIn(b"sweep: refs/remotes/origin/main, every commit in its history", result.stdout)  # the rest still runs

    def test_a_ref_outside_heads_tags_and_pull_requests_fails(self):  # round 6 MINOR 4
        # `git push --mirror` would publish the backup ref; notes, review
        # systems' refs and anything else under refs/pull are not swept.
        for ref in ("refs/backup/pre-squash", "refs/notes/commits", "refs/changes/01/1/1", "refs/pull/7/other", "refs/remotes/origin/x", "refs/tagsx/v1"):
            with self.subTest(ref=ref):
                self.git("push", "-q", "origin", f"HEAD:{ref}", cwd=self.work)
                result = self.sweep()
                self.assertEqual(result.returncode, 1, result.stdout.decode() + result.stderr.decode())
                self.assertIn(f"sweep: origin has {ref}, outside".encode(), result.stderr)
                self.git("push", "-q", "origin", f":{ref}", cwd=self.work)
        clean = self.sweep()
        self.assertEqual(clean.returncode, 0, clean.stdout.decode() + clean.stderr.decode())
        self.assertNotIn(b"outside", clean.stderr)

    def test_pull_request_heads_are_scanned(self):  # round 6 MINOR 4
        # A pull request from a fork: its commits are on no branch here.
        self.git("checkout", "-q", "--detach", cwd=self.work)
        self.commit_file(self.work, "notes/k.pem", self.fx.ec_private_pem, "a fork's commit")
        keyed = self.head(self.work)
        self.delete_file(self.work, "notes/k.pem", "and its fix")
        self.git("push", "-q", "origin", "HEAD:refs/pull/7/head", "main:refs/pull/7/merge", cwd=self.work)
        self.git("checkout", "-q", "main", cwd=self.work)
        result = self.sweep()
        self.assertEqual(result.returncode, 1, result.stdout.decode() + result.stderr.decode())
        self.assertIn(b"sweep: refs/pull/7/head, every commit no branch has", result.stdout)
        self.assertIn(f"text.private-key\t{keyed[:12]}:notes/k.pem".encode(), result.stdout)
        self.assertNotIn(b"sweep: refs/pull/7/merge", result.stdout)
        # Fixed by a forced push of the head: clean.
        self.git("push", "-q", "--force", "origin", "main:refs/pull/7/head", cwd=self.work)
        clean = self.sweep()
        self.assertEqual(clean.returncode, 0, clean.stdout.decode() + clean.stderr.decode())
        self.assertIn(b"sweep: refs/pull/7/head, every commit no branch has", clean.stdout)


class RoundFiveWorkflowTests(unittest.TestCase):  # MAJ-1, MINOR 1, MINOR 2
    pages = PAGES_YML.read_text()
    scan = LEAKSCAN_YML.read_text()
    job = staticmethod(WorkflowTests.job)

    def test_the_sweep_runs_daily_and_by_hand_with_contents_read(self):  # round 6 nit: a workflow of its own
        sweep_yml = SWEEP_YML.read_text()
        self.assertRegex(sweep_yml, r'\non:\n  schedule:\n    - cron: "[0-9]+ [0-9]+ \* \* \*"\n  workflow_dispatch:\n\n')
        # leakscan.yml has no schedule, so GitHub's 60-day inactivity rule
        # cannot disable the push and pull request scan with it.
        self.assertRegex(self.scan, r"\non:\n  push:\n  pull_request:\n\n")
        self.assertNotRegex(self.scan, r"(?m)^\s+(schedule|workflow_dispatch):")
        self.assertNotIn("sweep.sh", self.scan)
        sweep = self.job(sweep_yml, "sweep")
        self.assertIn("fetch-depth: 0", sweep)
        self.assertIn("persist-credentials: false", sweep)
        self.assertIn("run: sh tools/ci/sweep.sh", sweep)
        self.assertIn("install-gitleaks.sh", sweep)
        self.assertIn("--require-hashes --only-binary=:all:", sweep)
        # gitleaks after the sweep, which fetches the pull request heads, and
        # also when the sweep failed.
        gitleaks = [step for step in workflow_steps(sweep_yml) if '--log-opts="--all"' in step]
        self.assertEqual(len(gitleaks), 1)
        self.assertIn("if: ${{ !cancelled() }}", gitleaks[0])
        self.assertLess(sweep_yml.find("run: sh tools/ci/sweep.sh"), sweep_yml.find('--log-opts="--all"'))
        self.assertNotIn("permissions:", sweep)

    def test_every_checkout_drops_its_credentials(self):
        for name, text in (("pages.yml", self.pages), ("leakscan.yml", self.scan), ("sweep.yml", SWEEP_YML.read_text())):
            with self.subTest(workflow=name):
                checkouts = text.count("uses: actions/checkout@")
                self.assertGreater(checkouts, 0)
                self.assertEqual(text.count("persist-credentials: false"), checkouts)

    def test_every_pages_scan_approves_from_the_deployment_alone(self):
        for name in CheckoutCase.PAGES_SCANS:
            step = [step for step in workflow_steps(self.pages) if f"- name: Leak scan, {name}" in step]
            self.assertEqual(len(step), 1, name)
            with self.subTest(step=name):
                self.assertIn("DEPLOYED: ${{ needs.deployed.outputs.deployed }}", step[0])
                script = run_scripts(step[0])[0]
                self.assertIn("set -- --approved-only", script)
                self.assertIn("$(sh tools/ci/push-range.sh --approved-from)", script)
        for script in (script for step in workflow_steps(self.pages) for script in run_scripts(step)):
            for line in script.splitlines():
                if "leakscan.py" in line:
                    self.assertTrue(line.rstrip().endswith('"$@"'), line)

    def test_every_leakscan_tree_scan_takes_the_range_approvals(self):
        for marker in ("- name: Leak scan, whole tree\n", "- name: Leak scan again, after the tests"):
            with self.subTest(step=marker.strip()):
                script = workflow_script(LEAKSCAN_YML, marker)
                self.assertIn("set -- --approved-only", script)
                self.assertIn("for rev in $APPROVED; do", script)
                self.assertIn('python tools/leakscan.py "$@"', script)

    def test_a_tag_deletion_is_read_from_the_environment(self):
        step = [step for step in workflow_steps(self.scan) if 'leakscan.py --range "$RANGE"' in step][0]
        self.assertIn("DELETED: ${{ github.event.deleted }}", step)
        script = run_scripts(step)[0]
        self.assertIn('if [ "${DELETED:-}" = true ]; then', script)
        self.assertNotIn("${{", script)

    def test_the_readme_states_the_limit_and_the_sweep(self):
        readme = (REPO_ROOT / "README.md").read_text()
        settings = readme.split("### Repository settings", 1)[1].split("\n## ", 1)[0]
        self.assertIn("more than three are pushed", settings.replace("\n  ", " ").replace("\n", " "))
        self.assertIn("`sweep.yml`", settings)  # round 6: a workflow of its own
        self.assertIn("git push --mirror", settings)
        self.assertIn("D-S01-7", readme)
        self.assertIn("D-S01-8", readme)
        self.assertIn("D-S01-9", readme)


# --------------------------------------------------------------------------
# Review round 6 (of 6a19b3e8).  Each test fails on 6a19b3e8's hooks,
# scripts or workflows; README "Decisions" D-S01-10 to D-S01-13.
# PagesDeployedTests (MINOR 2, MINOR 3), CiApprovalTests,
# DeployedApprovalTests (MINOR 1), SweepTests (MINOR 4) and the workflow
# tests sit next to the classes they extend.
# --------------------------------------------------------------------------

KEYED_LIB = "site/vendor/lib.js"


def keyed_lib() -> bytes:
    """The review's br.sh library: a key-store secret in a comment."""
    return ("/*! lib 1.0 */\n// keystore " + SECRET_WORD + ": Sup3rS3cret!\nexport const x = 1;\n").encode()


class NonMainApprovalTests(CheckoutCase):  # MINOR 1, the review's repro (br.sh) and its relatives
    """A push that every check refused approves nothing, on any ref.

    P1 (pushed with --no-verify) lists site/vendor/lib.js and adds it with a
    key-store secret in a comment; every check refuses it.  P2 is an
    unrelated commit on top.  6a19b3e8 approved a branch's run from BEFORE
    (P1), a pull request's from its base, and a tag's or a new branch's from
    origin/main, so P2, or anything on top of a refused main, went green.
    Now every ref and every pull request approves from what Pages last
    deployed alone.
    """

    def setUp(self):
        super().setUp()
        self.work = self.make_repo("work")
        self.git("remote", "add", "origin", str(self.origin), cwd=self.work)
        self.p0 = self.head(self.work)
        self.push("main")  # P0, deployed

    def push(self, *refs: str):
        pushed = self.git("push", "-q", "--no-verify", "origin", *refs, cwd=self.work, check=False)
        self.assertEqual(pushed.returncode, 0, pushed.stderr.decode())

    def refused_push(self) -> str:
        data = keyed_lib()
        (self.work / "tools").mkdir(exist_ok=True)
        (self.work / VENDOR_MANIFEST).write_text(manifest_line(KEYED_LIB, data))
        (self.work / KEYED_LIB).parent.mkdir(parents=True, exist_ok=True)
        (self.work / KEYED_LIB).write_bytes(data)
        self.git("add", VENDOR_MANIFEST, KEYED_LIB, cwd=self.work)
        self.git("commit", "-q", "--no-verify", "-m", "P1: list and vendor lib.js", cwd=self.work)
        return self.head(self.work)

    def unrelated(self) -> str:
        self.commit_file(self.work, "site/other.html", b"<!DOCTYPE html><title>o</title>\n", "P2: unrelated")
        return self.head(self.work)

    def assert_refused(self, result):
        self.assertEqual(result.returncode, 1, result.stdout.decode() + result.stderr.decode())
        self.assertIn(f"{KEYED_LIB}\ta key-store secret word", result.stdout.decode())

    def test_the_review_repro_on_a_branch(self):
        self.git("checkout", "-q", "-b", "feat", cwd=self.work)
        p1 = self.refused_push()
        self.push("feat")
        ci = self.checkout("refs/heads/feat", p1)
        for deployed in (self.p0, ""):
            with self.subTest(push="P1", deployed=deployed):
                self.assert_refused(self.leakscan_job(ci, tree=True, EVENT="push", BEFORE="0" * 40, SHA=p1, REF="refs/heads/feat", DEPLOYED=deployed))
        p2 = self.unrelated()
        self.push("feat")
        ci = self.checkout("refs/heads/feat", p2)
        event = dict(EVENT="push", BEFORE=p1, SHA=p2, REF="refs/heads/feat")
        for deployed in (self.p0, ""):
            with self.subTest(push="P2", deployed=deployed):
                # The range is P2 alone and clean; the tree still holds lib.js.
                self.assertEqual(self.leakscan_job(ci, DEPLOYED=deployed, **event).returncode, 0)
                self.assert_refused(self.leakscan_job(ci, tree=True, DEPLOYED=deployed, **event))
        # A pull request opened on top of feat (its base is P1).
        for deployed in (self.p0, ""):
            with self.subTest(pull_request="base P1", deployed=deployed):
                self.assert_refused(self.leakscan_job(ci, tree=True, EVENT="pull_request", PR_BASE=p1, PR_HEAD=p2, SHA=p2, DEPLOYED=deployed))

    def test_a_refused_push_on_main_approves_nothing_elsewhere(self):
        p1 = self.refused_push()
        self.push("main")  # main's own check and Pages refuse it; it is on main all the same
        self.git("tag", "v1", cwd=self.work)
        self.push("refs/tags/v1")
        self.git("checkout", "-q", "-b", "feat", cwd=self.work)
        p2 = self.unrelated()
        self.push("feat")
        cases = (
            ("tag", "refs/tags/v1", p1, dict(EVENT="push", BEFORE="0" * 40, SHA=p1, REF="refs/tags/v1", AFTER=p1)),
            ("new branch", "refs/heads/feat", p2, dict(EVENT="push", BEFORE="0" * 40, SHA=p2, REF="refs/heads/feat")),
            ("pull request to main", "refs/heads/feat", p2, dict(EVENT="pull_request", PR_BASE=p1, PR_HEAD=p2, SHA=p2)),
        )
        for name, ref, commit, event in cases:
            ci = self.checkout(ref, commit)
            for deployed in (self.p0, ""):
                with self.subTest(name, deployed=deployed):
                    self.assert_refused(self.leakscan_job(ci, tree=True, DEPLOYED=deployed, **event))
            # The approvals do reach the scans: from a deployment that held
            # the listing, the same runs pass.
            with self.subTest(name, deployed="P1"):
                passed = self.leakscan_job(ci, tree=True, DEPLOYED=p1, **event)
                self.assertEqual(passed.returncode, 0, passed.stdout.decode() + passed.stderr.decode())


class RoundSixHookTests(HookCase):  # MINOR 1: the hooks approve from the publication remote's main alone
    def push(self, repo: Path, *refs: str, verify: bool = True):
        return self.git("push", "-q", *(() if verify else ("--no-verify",)), "origin", *refs, cwd=repo, check=False)

    def test_a_listing_on_a_branch_approves_nothing_on_that_branch(self):
        # 6a19b3e8's pre-push approved from the range base, the branch's
        # previous tip on the remote: list on a branch, push, vendor, push.
        repo, _ = self.repo_with_remote()
        self.assertEqual(self.push(repo, "main").returncode, 0)
        self.git("checkout", "-q", "-b", "feat", cwd=repo)
        data = vendor_library()
        self.commit_file(repo, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data).encode(), "list the library")
        listed = self.head(repo)
        self.assertEqual(self.push(repo, "feat").returncode, 0)
        self.commit_file(repo, VENDOR_LIB, data, "vendor it")
        refused = self.push(repo, "feat")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"text.secret-word", refused.stdout + refused.stderr)
        # Once the listing is on the remote's main, the hook passes the file
        # (CI still waits for a deployment: README D-S01-10).
        self.assertEqual(self.push(repo, f"{listed}:refs/heads/main").returncode, 0)
        pushed = self.push(repo, "feat")
        self.assertEqual(pushed.returncode, 0, pushed.stdout.decode() + pushed.stderr.decode())

    def test_a_merge_approves_from_origins_main_alone(self):
        # 6a19b3e8's pre-merge-commit approved from every remote's main.
        # HEAD holds the listing (so the merged index passes --staged) but
        # only a scratch remote's main has it, not origin's.
        repo, _ = self.repo_with_remote()
        scratch = self.root / "scratch.git"
        self.git("init", "-q", "--bare", str(scratch), cwd=self.root)
        self.git("remote", "add", "scratch", str(scratch), cwd=repo)
        self.assertEqual(self.push(repo, "main").returncode, 0)
        data = vendor_library()
        self.git("checkout", "-q", "-b", "side", cwd=repo)
        self.commit_file(repo, VENDOR_LIB, data, "vendor it")
        self.git("checkout", "-q", "main", cwd=repo)
        self.commit_file(repo, VENDOR_MANIFEST, manifest_line(VENDOR_LIB, data).encode(), "list the library")
        self.git("push", "-q", "--no-verify", "scratch", "main", cwd=repo)
        self.git("fetch", "-q", "scratch", cwd=repo)
        self.assertEqual(self.head(repo, "scratch/main"), self.head(repo))
        before = self.head(repo)
        refused = self.git("merge", "--no-ff", "-m", "merge side", "side", cwd=repo, check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"text.secret-word", refused.stdout + refused.stderr)
        self.assertIn(b"in commits HEAD..", refused.stderr)  # the range scan refused it, not --staged
        self.assertEqual(self.head(repo), before)
        self.git("merge", "--abort", cwd=repo, check=False)
        self.assertEqual(self.push(repo, "main").returncode, 0)  # now on origin's main
        merged = self.git("merge", "--no-ff", "-m", "merge side", "side", cwd=repo, check=False)
        self.assertEqual(merged.returncode, 0, merged.stdout.decode() + merged.stderr.decode())

    def test_the_hooks_say_why_they_differ_from_ci(self):
        for hook in ("pre-push", "pre-merge-commit"):
            with self.subTest(hook=hook):
                text = (HOOKS / hook).read_text()
                self.assertIn("--approved-only", text)
                self.assertIn("D-S01-10", text)
                self.assertNotIn("$(git remote)", text)


class RoundSixReadmeTests(unittest.TestCase):  # MINOR 3, nits
    readme = (REPO_ROOT / "README.md").read_text()

    def section(self, heading: str) -> str:
        return self.readme.split(heading, 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]

    def test_the_lockout_recovery_is_documented(self):
        lockout = self.section("### Pages lockout")
        for needle in ("BOOTSTRAP", "tools/ci/pages-deployed.py", "fail-closed", "workflow_dispatch", "write access"):
            self.assertIn(needle, lockout.replace("\n", " "))

    def test_the_sixty_day_rule_is_documented(self):
        flat = self.readme.replace("\n", " ")
        for needle in ("60 days", "disabled_inactivity", "gh workflow enable sweep.yml", "gh workflow run sweep.yml"):
            self.assertIn(needle, flat)

    def test_the_byte_list_misses_are_listed(self):
        limits = self.section("### Limits").replace("\n", " ")
        for needle in ("(byte) /* c */ 0x30", "0o60", "0b110000", "+48", "48u", "48.0", "1024", "shorter than 32"):
            self.assertIn(needle, limits)

    def test_the_round_six_decisions_are_recorded(self):
        for decision in ("D-S01-10", "D-S01-11", "D-S01-12", "D-S01-13"):
            self.assertIn(f"**{decision} —", self.readme)


# --------------------------------------------------------------------------
# Review round 7 (of 23913583).  MAJOR 1: base64 wrapped in lines shorter
# than 16 characters; MAJOR 2: base64 of a key-store secret shorter than 40
# characters; NIT: the vendor manifest's account of CI.  Every test of the
# two majors fails on 23913583's scanner, except the false-positive guards
# (named *_stay_clean or *_pass), which hold on both; README "Decisions"
# D-S01-14 and D-S01-15.
# --------------------------------------------------------------------------

WRAP_WIDTHS = (1, 4, 8, 12)
STORE_WORD = "store" + "pass"
KEY_WORD = "key" + "pass"


def wrap(text: str, width: int, separator: str) -> str:
    return separator.join(text[index : index + width] for index in range(0, len(text), width))


def ed25519_pkcs8() -> bytes:
    return ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def private_ders(fx):
    """(name, DER, the rule that refuses it): PKCS#8 of Ed25519, P-256 and
    RSA, and the SEC1 and PKCS#1 forms."""
    rsa_pkcs8 = fx.rsa_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return (
        ("ed25519-pkcs8", ed25519_pkcs8(), "bin.pkcs8-private-key"),
        ("p256-pkcs8", fx.pkcs8_der, "bin.pkcs8-private-key"),
        ("p256-sec1", fx.sec1_der, "bin.ec-private-key"),
        ("rsa-pkcs8", rsa_pkcs8, "bin.pkcs8-private-key"),
        ("rsa-pkcs1", fx.pkcs1_der, "bin.rsa-private-key"),
    )


# How a wrapped value is written: (path, file bytes) for a name and the
# value wrapped by `wrap`.
WRAPPED_FORMS = {
    "JSON, escaped LF": lambda name, value, width: (
        f"site/credentials/{name}-w{width}-lf.json", json.dumps({"blob": wrap(value, width, "\n")}).encode()),
    "JSON, escaped CRLF": lambda name, value, width: (
        f"site/credentials/{name}-w{width}-crlf.json", json.dumps({"blob": wrap(value, width, "\r\n")}).encode()),
    "JSON, spaces": lambda name, value, width: (
        f"site/credentials/{name}-w{width}-spaces.json", json.dumps({"blob": wrap(value, width, " ")}).encode()),
    "JS template literal, literal LF": lambda name, value, width: (
        f"site/credentials/{name}-w{width}-lf.js", ("export const blob = `" + wrap(value, width, "\n") + "`;\n").encode()),
    "JS string, line continuations and tabs": lambda name, value, width: (
        f"site/credentials/{name}-w{width}-cont.js", ('const blob = "' + wrap(value, width, "\\\n\t") + '";\n').encode()),
    "text, literal CRLF and indentation": lambda name, value, width: (
        f"notes/{name}-w{width}-crlf.txt", ("blob:\r\n    " + wrap(value, width, "\r\n    ") + "\r\n").encode()),
    # Escaped twice (JS source quoted in a JS string, a log of escaped
    # text): one unescaping leaves the escapes, so the gap reads them.  A
    # file that is not UTF-8 is unescaped only once (text_views).
    "JS string, CRLF escaped twice": lambda name, value, width: (
        f"site/credentials/{name}-w{width}-esc2.js", ('const blob = "' + wrap(value, width, "\\\\r\\\\n") + '";\n').encode()),
    "latin-1 text, tab escaped twice": lambda name, value, width: (
        f"notes/{name}-w{width}-tab2.txt", ("\u00a9 blob: " + wrap(value, width, "\\\\t") + "\n").encode("latin-1")),
}


def review_payloads(fx):
    """The review's two repro files: an Ed25519 PKCS#8 key wrapped at 8 in
    site/credentials/sample.json, and base64 of a 7-character key-store
    secret assignment (24 characters) in a JSON member."""
    wrapped = json.dumps({"blob": wrap(b64(ed25519_pkcs8()), 8, "\n")}).encode()
    short = json.dumps({"blob": b64((STORE_WORD + "=" + "Xk3q9Zr").encode())}).encode()
    return {
        "wrapped key": ("site/credentials/sample.json", wrapped, "bin.pkcs8-private-key"),
        "short secret": ("site/credentials/store-config.json", short, "text.secret-word"),
    }


class WrappedBase64Tests(ScanCase):  # MAJOR 1
    def scan_rules(self):
        result, findings = self.run_scan("--tree", str(self.root))
        rules = {}
        for finding in findings:
            rules.setdefault(finding["path"], set()).add(finding["rule"])
        return result, rules

    def test_keys_wrapped_at_1_4_8_and_12_are_refused(self):
        expected = {}
        for name, der, rule in private_ders(self.fx):
            for width in WRAP_WIDTHS:
                for form, write in WRAPPED_FORMS.items():
                    rel, data = write(name, b64(der), width)
                    self.write(rel, data)
                    expected[rel] = (rule, form)
        result, rules = self.scan_rules()
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for rel, (rule, form) in sorted(expected.items()):
            with self.subTest(path=rel, form=form):
                self.assertIn(rule, rules.get(rel, set()))

    def test_the_review_repro_holds_a_whole_key_and_is_refused(self):
        rel, data, rule = review_payloads(self.fx)["wrapped key"]
        value = json.loads(data)["blob"]
        self.assertTrue(all(len(line) <= 8 for line in value.split("\n")))
        serialization.load_der_private_key(base64.b64decode(value), None)  # a complete key
        self.write(rel, data)
        self.assert_rule(rel, rule)

    def test_a_glued_prefix_does_not_hide_a_wrapped_key(self):
        expected = {}
        for name, der, rule in private_ders(self.fx):
            for prefix in ("x", "xy", "xyz"):
                rel = f"site/credentials/{name}-{prefix}.json"
                self.write(rel, json.dumps({"blob": prefix + wrap(b64(der), 8, "\n")}))
                expected[rel] = rule
        result, rules = self.scan_rules()
        for rel, rule in sorted(expected.items()):
            with self.subTest(path=rel):
                self.assertIn(rule, rules.get(rel, set()))

    def test_a_short_piece_before_the_long_lines_is_joined(self):
        # 23913583 joined lines of 16 or more only: a first line of four
        # characters (the DER header) left the rest undecodable.
        value = b64(self.fx.pkcs8_der)
        self.write("notes/wrapped.txt", value[:4] + "\n" + wrap(value[4:], 64, "\n") + "\n")
        self.assert_rule("notes/wrapped.txt", "bin.pkcs8-private-key")

    def test_raw_deflate_under_a_certificate_armour_is_inflated(self):
        # The armour is masked, so the body is decoded from its first
        # character; 23913583 started the run at "CERTIFICATE-----" and the
        # stream, twelve bytes in, was never inflated.
        compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
        stream = compressor.compress(FILLER + self.fx.pkcs8_der + FILLER) + compressor.flush()
        self.assertNotIn(self.fx.pkcs8_der, stream)
        body = wrap(b64(stream), 64, "\n")
        self.write("notes/blob.txt", "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n")
        self.assert_rule("notes/blob.txt", "bin.pkcs8-private-key")

    def test_wrapped_certificates_crls_and_prose_stay_clean(self):
        fx = self.fx
        crl = make_crl(fx.ca_key, fx.ca_cert, entries=500)
        rsa_cert = make_cert(fx.rsa_key, ca=True)
        self.write("site/trust/chain.pem", fx.cert_pem + fx.ca_cert_pem + rsa_cert.public_bytes(serialization.Encoding.PEM))
        self.write("site/trust/ca.crl", crl.public_bytes(serialization.Encoding.PEM))
        self.write("site/trust/ca-der.crl", crl.public_bytes(serialization.Encoding.DER))
        for width in (*WRAP_WIDTHS, 64, 76):
            for label, der in (("cert", fx.cert_der), ("rsa-cert", rsa_cert.public_bytes(serialization.Encoding.DER)), ("crl", crl.public_bytes(serialization.Encoding.DER))):
                self.write(f"site/trust/{label}-w{width}.json", json.dumps({"x5c": [wrap(b64(der), width, "\n")], "spaced": wrap(b64(der), width, " ")}))
                self.write(f"site/trust/{label}-w{width}.js", "export const der = `" + wrap(b64(der), width, "\n") + "`;\n")
        for name in ("README.md", "LICENSE"):
            self.write(f"notes/{name}", (REPO_ROOT / name).read_bytes())
        self.assert_clean()


class ShortBase64Tests(ScanCase):  # MAJOR 2
    REVIEW_SECRET = STORE_WORD + "=" + "Xk3q9Zr"
    SECRETS = (
        (REVIEW_SECRET, "text.secret-word"),
        ("pass" + "word: hunter22", "text.secret-word"),
        (KEY_WORD + "=abcdefg", "text.secret-word"),
        ("CERTIFY_KS_" + "PASS" + "WORD=x", "text.certify-secret"),
        ("pass" + "wd", "text.secret-word"),  # six bytes, eight characters: the floor
        (STORE_WORD + "=pässwört", "text.secret-word"),  # UTF-8
        (STORE_WORD + "=abc\x00defgh", "text.secret-word"),  # one byte in eight is not text
        (STORE_WORD + "=Zr8kQ2mWx7Lp4vN9bT", "text.secret-word"),  # 28 bytes, 38 characters
        (STORE_WORD + "=Zr8kQ2mWx7Lp4vN9bTc", "text.secret-word"),  # 29 bytes, 39 characters: the ceiling
        (KEY_WORD + "=~~~~~>?", "text.secret-word"),  # its base64 has '+' and '/', so base64url has '-' and '_'
    )
    ENCODINGS = {
        "base64": lambda raw: base64.b64encode(raw).decode(),
        "base64, unpadded": lambda raw: base64.b64encode(raw).decode().rstrip("="),
        "base64url": lambda raw: base64.urlsafe_b64encode(raw).decode(),
        "base64url, unpadded": lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("="),
    }
    CONTEXTS = {
        "JSON member": lambda value: ("site/credentials/{}.json", json.dumps({"blob": value})),
        "JS single quotes": lambda value: ("site/credentials/{}.js", "export const blob = '" + value + "';\n"),
        "JS template literal": lambda value: ("site/credentials/{}-t.js", "export const blob = `" + value + "`;\n"),
        "HTML attribute": lambda value: ("site/credentials/{}.html", '<!DOCTYPE html><title>t</title><meta name="blob" content="' + value + '">\n'),
        "YAML, unquoted": lambda value: ("notes/{}.yml", "blob: " + value + "\n"),
        "prose": lambda value: ("notes/{}.txt", "the value is " + value + " for now\n"),
        "wrapped at 8, escaped LF": lambda value: ("site/credentials/{}-w.json", json.dumps({"blob": wrap(value, 8, "\n")})),
        "joined literals": lambda value: ("site/credentials/{}-j.js", 'const blob = "' + value[:8] + '" + "' + value[8:] + '";\n'),
        "glued prefix": lambda value: ("site/credentials/{}-g.json", json.dumps({"blob": "x" + value})),
        # '=' padding is no constraint: a wrong one must not pick the alignment.
        "padding =": lambda value: ("site/credentials/{}-p1.json", json.dumps({"blob": value.rstrip("=") + "="})),
        "padding ==": lambda value: ("site/credentials/{}-p2.json", json.dumps({"blob": value.rstrip("=") + "=="})),
        "glued prefix, padding ==": lambda value: ("site/credentials/{}-gp2.json", json.dumps({"blob": "xy" + value.rstrip("=") + "=="})),
        "joined literals, padding inside": lambda value: (
            "site/credentials/{}-jp.js", 'const blob = "' + value[:8] + '=" + "' + value[8:] + '";\n'),
        "base64 of the base64": lambda value: ("site/credentials/{}-n.json", json.dumps({"blob": b64(value.encode())})),
    }

    def test_short_encoded_secrets_are_refused(self):
        expected = {}
        for number, (secret, rule) in enumerate(self.SECRETS):
            contexts = self.CONTEXTS if secret == self.REVIEW_SECRET else {k: self.CONTEXTS[k] for k in ("JSON member", "prose")}
            for encoding, encode in self.ENCODINGS.items():
                value = encode(secret.encode())
                self.assertTrue(8 <= len(value.rstrip("=")) < 40, value)  # below the long-run threshold
                for context, write in contexts.items():
                    template, data = write(value)
                    rel = template.format(f"s{number}-{encoding.replace(', ', '-')}-{context.replace(' ', '-').replace(',', '')}")
                    self.write(rel, data)
                    expected[rel] = (rule, secret, encoding, context)
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for rel, (rule, secret, encoding, context) in sorted(expected.items()):
            with self.subTest(secret=secret, encoding=encoding, context=context):
                self.assertIn(rule, self.rules_for(findings, rel))

    def test_short_binary_values_and_harmless_text_pass(self):
        rnd = random.Random(7)
        values = []
        for size in range(6, 30):
            for _ in range(60):
                raw = rnd.randbytes(size)
                values += [base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode().rstrip("=")]
        public = self.fx.public_ec_jwk
        self.write("site/credentials/values.json", json.dumps({"values": values, "jwk": public, "nonce": b64url(seeded(3, 16)), "salt": b64(seeded(4, 16))}))
        harmless = ("hello world", '{"alg":"ES256"}', "TEST ONLY lorem ipsum", "assertionMethod", "dc+sd-jwt")
        self.write("site/credentials/text.json", json.dumps([b64(text.encode()) for text in harmless] + [b64url(text.encode()) for text in harmless]))
        self.write("site/verify/words.js", "export const names = ['getElementById', 'AlgorithmIdentifier', 'KEY_LENGTH', 'SIGNATURE', 'exponent1'];\n")
        # Eight characters decode at their own alignment only: the last
        # seven, ImQiOlg, would be a quoted d, a colon and X: a JWK private
        # member to text.jwk-private-member.
        self.write("site/credentials/kid.json", json.dumps({"kid": "AImQiOlg"}))
        self.assert_clean()


class ShortAndJoinedBoundsTests(ScanCase):  # MAJOR 1 and MAJOR 2: the work stays bounded
    def labels(self, text: str):
        fs = leakscan.FileScan("x")
        return [(child, where) for child, where in leakscan.base64_children(fs, text, "")]

    def test_short_text_decodes_are_capped_per_file(self):
        data = json.dumps([b64(f"item-{index:04d} ok".encode()) for index in range(60)]).encode()
        with mock.patch.object(leakscan, "MAX_SHORT_TEXTS", 50):
            self.assertIn("scan.limit", {finding.rule for finding in leakscan.scan_file("notes/x.json", data)})
        with mock.patch.object(leakscan, "MAX_SHORT_TEXTS", 500):
            self.assertNotIn("scan.limit", {finding.rule for finding in leakscan.scan_file("notes/x.json", data)})

    def test_prose_is_not_decoded_and_base64_is(self):
        prose = "the scan recognises the encodings above and nothing else it does not detect among others"
        self.assertFalse([where for _, where in self.labels(prose) if "wrapped" in where])
        # Exactly one character in eight that is not a lower-case letter is
        # enough (48 with 6), just under it is not (41 with 5).
        lower = "abcdefgh" * 6
        enough = wrap(lower[:42] + "ABCDEF", 6, " ")
        self.assertTrue([where for _, where in self.labels(enough) if "wrapped" in where])
        fewer = wrap(lower[:36] + "ABCDE", 6, " ")
        self.assertFalse([where for _, where in self.labels(fewer) if "wrapped" in where])

    def test_a_short_value_is_text_up_to_one_byte_in_eight(self):
        text = b"abcdefg\x00ijklmno\x01"  # 16 bytes, 2 not text
        self.assertIn(text, [child for child, where in self.labels(b64(text)) if "short" in where])
        text = b"abcdefg\x00ijklm\x01o"  # 15 bytes, 2 not text
        self.assertNotIn(text, [child for child, where in self.labels(b64(text)) if "short" in where])
        text = "abcdefgä".encode()  # 8 characters, 1 not ASCII (9 bytes, 2 not ASCII)
        self.assertIn(text, [child for child, where in self.labels(b64(text)) if "short" in where])

    def test_a_pem_body_is_decoded_once_from_its_first_character(self):
        decodes = self.labels(self.fx.cert_pem.decode())
        self.assertFalse([where for _, where in decodes if "wrapped" in where])
        self.assertIn(self.fx.cert_der, [child for child, _ in decodes])

    def test_the_joined_pattern_is_linear(self):
        token = b64(seeded(9, 60_000))
        started = time.perf_counter()
        self.assertEqual(leakscan.B64_JOINED.findall(token + " " + token), [token + " " + token])
        self.assertEqual(leakscan.B64_JOINED.findall(token), [])
        self.assertLess(time.perf_counter() - started, 2.0)


class RoundSevenReplayTests(CheckoutCase):  # MAJOR 1 and MAJOR 2: the review's replay and short-secret probes
    def assert_refused(self, result, rule: str, where: str):
        output = (result.stdout + result.stderr).decode()
        self.assertNotEqual(result.returncode, 0, f"{where}: {output}")
        self.assertIn(rule, output, where)

    def test_every_hook_and_ci_scan_refuses_both_payloads(self):
        for index, (name, (rel, data, rule)) in enumerate(review_payloads(self.fx).items()):
            with self.subTest(payload=name):
                self.origin = self.root / f"origin-{index}.git"
                self.git("init", "-q", "--bare", "-b", "main", str(self.origin), cwd=self.root)
                repo = self.make_hooked_repo(f"hooked-{index}")
                self.git("remote", "add", "origin", str(self.origin), cwd=repo)
                self.git("push", "-q", "origin", "main", cwd=repo)
                clean = self.head(repo)
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_bytes(data)
                self.git("add", rel, cwd=repo)
                self.assert_refused(self.git("commit", "-q", "-m", "Add sample payload", cwd=repo, check=False), rule, "pre-commit")
                self.git("commit", "-q", "--no-verify", "-m", "Add sample payload", cwd=repo)
                leaked = self.head(repo)
                self.assert_refused(self.git("push", "-q", "origin", "main", cwd=repo, check=False), rule, "pre-push")
                self.assertEqual(self.head(self.origin, "main"), clean)
                self.git("push", "-q", "--no-verify", "origin", "main", cwd=repo)
                ci = self.checkout("refs/heads/main", leaked)
                event = dict(EVENT="push", BEFORE=clean, SHA=leaked, REF="refs/heads/main", DEPLOYED="")
                self.assert_refused(self.leakscan_job(ci, tree=True, **event), rule, "leakscan.yml")
                for step, result in self.pages_build(ci, leaked, "").items():
                    self.assert_refused(result, rule, f"pages.yml: {step}")
                swept = self.checkout("refs/heads/main", None)
                self.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main", cwd=swept)
                self.assert_refused(self.run_step(SWEEP_YML, "tools/ci/sweep.sh", swept, DEPLOYED=""), rule, "sweep.yml")
                # pre-merge-commit: the payload on the other side of a merge.
                self.git("checkout", "-q", "-b", "side", clean, cwd=repo)
                self.commit_file(repo, rel.replace(".json", "-side.json"), data, "side payload")
                self.git("checkout", "-q", "-b", "target", clean, cwd=repo)
                self.commit_file(repo, "site/other.html", b"<!DOCTYPE html><title>o</title>\n", "diverge")
                before = self.head(repo)
                self.assert_refused(self.git("merge", "--no-ff", "-m", "merge", "side", cwd=repo, check=False), rule, "pre-merge-commit")
                self.assertEqual(self.head(repo), before)


class RoundSevenRealGitleaksTest(GitCase):  # MAJOR 1 and MAJOR 2 with the pinned gitleaks
    """gitleaks 8.30.1 has no rule for either payload; the pre-push hook
    refuses both through leakscan, with the real gitleaks in the same run."""

    def setUp(self):
        super().setUp()
        self.binary = os.environ.get("LEAKSCAN_TEST_GITLEAKS")
        if not self.binary:
            self.skipTest("LEAKSCAN_TEST_GITLEAKS is not set")
        self.env["GITLEAKS"] = self.binary

    def test_the_hook_refuses_what_gitleaks_alone_passes(self):
        for index, (name, (rel, data, rule)) in enumerate(review_payloads(self.fx).items()):
            with self.subTest(payload=name):
                repo = HookTests.make_hooked_repo(self, f"hooked-{index}")
                remote = self.root / f"remote-{index}.git"
                self.git("init", "-q", "--bare", str(remote), cwd=self.root)
                self.git("remote", "add", "origin", str(remote), cwd=repo)
                self.git("push", "-q", "origin", "main", cwd=repo)
                self.commit_file(repo, rel, data, "payload")
                alone = subprocess.run(
                    [self.binary, "git", "--no-banner", "--redact", f"--log-opts={self.head(repo)}", str(repo)],
                    env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                )
                self.assertEqual(alone.returncode, 0, (alone.stdout + alone.stderr).decode())
                refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(rule.encode(), refused.stdout + refused.stderr)


class RoundSevenReadmeTests(unittest.TestCase):  # MAJOR 1, MAJOR 2, NIT
    readme = (REPO_ROOT / "README.md").read_text()

    def test_the_round_seven_decisions_are_recorded(self):
        for decision in ("D-S01-14", "D-S01-15"):
            self.assertIn(f"**{decision} —", self.readme)

    def test_the_limits_name_what_short_and_joined_runs_still_miss(self):
        limits = RoundSixReadmeTests.section(self, "### Limits").replace("\n  ", " ").replace("\n", " ")
        self.assertNotIn("base64 with spaces inside a run", limits)
        for needle in ("shorter than 8 characters", "decodes to binary", "seven eighths"):
            self.assertIn(needle, limits)

    def test_the_manifest_says_ci_approves_from_the_deployment(self):  # NIT
        comments = " ".join(
            line.lstrip("# ").strip() for line in (REPO_ROOT / VENDOR_MANIFEST).read_text().splitlines() if line.startswith("#")
        )
        self.assertNotIn("in CI for other refs", comments)
        self.assertIn("CI counts it once Pages has deployed a commit whose history holds it", comments)
        self.assertIn("the hooks count it once it is on the remote's main", comments)


# --------------------------------------------------------------------------
# Review round 8 (of a394ac05).  MAJOR A: short base64 of a key-store secret
# written in letters outside ASCII; MAJOR B: private keys written as hex
# dumps and hex blocks labelled as a private key; MAJOR C: hyphenated and
# abbreviated secret words, OpenSSL's literal secret source and PINs
# assigned a value; MINOR D: base64 wrapped into comment or quote lines and
# adjacent string literals; NIT E: the README's prose threshold.  Every test
# of A to D fails on a394ac05's scanner, except the false-positive guards
# (named *_stay_clean or *_pass), which hold on both; README "Decisions"
# D-S01-16.
# --------------------------------------------------------------------------

UNICODE_SECRETS = (  # (name, secret): letters in the Latin-1 range, CJK and Devanagari
    ("latin", STORE_WORD + "=Grüßé77!"),  # the review's value
    ("latin-word", SECRET_WORD + ": Müßigäng"),
    ("cjk", STORE_WORD + "=密码安全77"),
    ("cjk-word", KEY_WORD + "=口令"),
    ("devanagari", STORE_WORD + "=पासव7"),
    ("devanagari-word", KEY_WORD + "=कुंजी"),
)
# The review's blob is the base64 of the first one (written out, it would
# trip this file's own scan).
REVIEW_UNICODE_BLOB = b64(UNICODE_SECRETS[0][1].encode())


def _gutter(chunk: bytes) -> str:
    return "".join(chr(byte) if 0x20 <= byte < 0x7F else "." for byte in chunk)


def _rows(data: bytes, size: int = 16):
    return [(offset, data[offset : offset + size]) for offset in range(0, len(data), size)]


def dump_xxd(data: bytes, group: int = 2, cols: int = 16) -> str:
    """xxd, xxd -g<group> and xxd -c<cols>, byte for byte as xxd prints them."""
    width = 2 * cols + (cols + group - 1) // group - 1
    return "".join(
        f"{offset:08x}: "
        + " ".join(chunk[index : index + group].hex() for index in range(0, len(chunk), group)).ljust(width)
        + "  "
        + _gutter(chunk)
        + "\n"
        for offset, chunk in _rows(data, cols)
    )


def dump_xxd_plain(data: bytes) -> str:
    text = data.hex()
    return "".join(text[index : index + 60] + "\n" for index in range(0, len(text), 60))


def dump_hexdump_canonical(data: bytes) -> str:
    lines = [
        f"{offset:08x}  "
        + " ".join(f"{byte:02x}" for byte in chunk[:8]).ljust(23)
        + "  "
        + " ".join(f"{byte:02x}" for byte in chunk[8:]).ljust(23)
        + "  |"
        + _gutter(chunk)
        + "|"
        for offset, chunk in _rows(data)
    ]
    return "\n".join(lines + [f"{len(data):08x}"]) + "\n"


def dump_words(data: bytes, octal: bool = False) -> str:
    """hexdump's default (hex offsets) and od -x (octal offsets): 16-bit
    little-endian words, an odd last byte padded with a zero byte."""
    padded = data + b"\x00" * (len(data) % 2)
    lines = []
    for offset, chunk in _rows(padded):
        words = [f"{chunk[index + 1]:02x}{chunk[index]:02x}" for index in range(0, len(chunk), 2)]
        if octal:
            lines.append(f"{offset:07o}" + "".join(word.rjust(8) for word in words))
        else:
            lines.append(f"{offset:07x} " + " ".join(words))
    lines.append(f"{len(data):07o}" if octal else f"{len(data):07x}")
    return "\n".join(lines) + "\n"


def dump_od_bytes(data: bytes, offsets: bool, bsd: bool) -> str:
    """od -tx1 and od -An -tx1, as macOS (BSD) and GNU coreutils print them."""
    separator = "  " if bsd else " "
    lines = []
    for offset, chunk in _rows(data):
        body = separator.join(f"{byte:02x}" for byte in chunk)
        if offsets:
            lines.append(f"{offset:07o}" + ("    " if bsd else " ") + body)
        else:
            lines.append((" " * 11 if bsd else " ") + body)
    if offsets:
        lines.append(f"{len(data):07o}")
    return "\n".join(lines) + "\n"


def openssl_block(label: str, data: bytes, indent: str = "") -> str:
    """A label and its bytes as openssl's -text output writes them: 15
    colon-separated bytes a line, every line but the last ending in a colon."""
    pairs = [f"{byte:02x}" for byte in data]
    lines = [":".join(pairs[index : index + 15]) for index in range(0, len(pairs), 15)]
    return f"{indent}{label}:\n" + "".join(
        f"{indent}    {line}{':' if number < len(lines) - 1 else ''}\n" for number, line in enumerate(lines)
    )


HEX_DUMPS = {
    "xxd": dump_xxd,
    "xxd -g1": lambda data: dump_xxd(data, 1),
    "xxd -g4": lambda data: dump_xxd(data, 4),
    "xxd -p": dump_xxd_plain,
    "hexdump -C": dump_hexdump_canonical,
    "hexdump": dump_words,
    "od -x": lambda data: dump_words(data, octal=True),
    "od -An -tx1 (BSD)": lambda data: dump_od_bytes(data, offsets=False, bsd=True),
    "od -An -tx1 (GNU)": lambda data: dump_od_bytes(data, offsets=False, bsd=False),
    "od -tx1 (BSD)": lambda data: dump_od_bytes(data, offsets=True, bsd=True),
    "od -tx1 (GNU)": lambda data: dump_od_bytes(data, offsets=True, bsd=False),
    "openssl-style lines": lambda data: openssl_block("blob", data),
    "xxd, CRLF, in a Markdown fence": lambda data: ("Key dump:\n\n```\n" + dump_xxd(data) + "```\n").replace("\n", "\r\n"),
    "hexdump -C, upper-case, indented": lambda data: "".join("    " + line.upper() + "\n" for line in dump_hexdump_canonical(data).splitlines()),
}


def fs_scan(text: str):
    """The findings of the content probes alone for one text."""
    return {finding.rule for finding in leakscan.scan_file("notes/x.txt", text.encode())}


class UnicodeShortSecretTests(ScanCase):  # MAJOR A
    CONTEXTS = ("JSON member", "JS single quotes", "YAML, unquoted", "prose", "glued prefix", "padding ==")

    def test_the_review_blob_is_refused(self):
        self.assertEqual(len(REVIEW_UNICODE_BLOB), 28)
        self.write("site/credentials/blob.json", json.dumps({"blob": REVIEW_UNICODE_BLOB}))
        self.assert_rule("site/credentials/blob.json", "text.secret-word")

    def test_short_unicode_secrets_are_refused(self):
        expected = {}
        for name, secret in UNICODE_SECRETS:
            for encoding, encode in ShortBase64Tests.ENCODINGS.items():
                value = encode(secret.encode())
                self.assertTrue(8 <= len(value.rstrip("=")) < 40, value)
                for context in self.CONTEXTS:
                    template, data = ShortBase64Tests.CONTEXTS[context](value)
                    rel = template.format(f"{name}-{encoding.replace(', ', '-')}-{context.replace(' ', '-').replace(',', '')}")
                    self.write(rel, data)
                    expected[rel] = (secret, encoding, context)
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for rel, (secret, encoding, context) in sorted(expected.items()):
            with self.subTest(secret=secret, encoding=encoding, context=context):
                self.assertIn("text.secret-word", self.rules_for(findings, rel))

    def test_a_secret_word_next_to_bytes_that_are_not_text_is_refused(self):
        # Latin-1 bytes are no UTF-8, UTF-16 is half NULs, and binary bytes
        # around a short assignment: none of them is text, all name a secret.
        raws = {
            "latin-1": (STORE_WORD + "=Grüßé77!").encode("latin-1"),
            "utf-16le": (KEY_WORD + "=Gr7!").encode("utf-16-le"),
            "utf-16be": (KEY_WORD + "=Gr7!").encode("utf-16-be"),
            "binary around": b"\x8f\x01" + (STORE_WORD + "=k9").encode() + b"\xfe\x02\x91",
        }
        for name, raw in raws.items():
            for encoding, encode in ShortBase64Tests.ENCODINGS.items():
                value = encode(raw)
                self.assertTrue(8 <= len(value.rstrip("=")) < 40, value)
                self.write(f"site/credentials/{name}-{encoding.replace(', ', '-')}.json", json.dumps({"blob": value}))
        result, findings = self.run_scan("--tree", str(self.root))
        for name in raws:
            for encoding in ShortBase64Tests.ENCODINGS:
                rel = f"site/credentials/{name}-{encoding.replace(', ', '-')}.json"
                with self.subTest(raw=name, encoding=encoding):
                    self.assertIn("text.secret-word", self.rules_for(findings, rel))

    def test_a_secret_encoded_inside_text_of_another_script_is_refused(self):
        # The outer decode holds no secret hint (the secret is encoded once
        # more inside it): it is rescanned only as text.  CJK needs the word
        # of four ASCII letters; one umlaut passed a394ac05's test already.
        outers = {
            "cjk": "名前と番号 " + base64.b64encode(("pi" + "n=4829").encode()).decode(),
            "umlaut": "Grüß " + base64.b64encode((KEY_WORD + "=Gr7!").encode()).decode(),
        }
        for name, outer in outers.items():
            for encoding, encode in ShortBase64Tests.ENCODINGS.items():
                value = encode(outer.encode())
                self.assertTrue(8 <= len(value.rstrip("=")) < 40, value)
                self.write(f"site/credentials/nested-{name}-{encoding.replace(', ', '-')}.json", json.dumps({"blob": value}))
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for name in outers:
            for encoding in ShortBase64Tests.ENCODINGS:
                with self.subTest(outer=name, encoding=encoding):
                    self.assertIn("text.secret-word", self.rules_for(findings, f"site/credentials/nested-{name}-{encoding.replace(', ', '-')}.json"))

    def test_text_in_any_script_needs_an_ascii_word(self):
        text = leakscan._kept_short_decode
        for value in ("Grüße aus München", "name: 東京都千代田区", "नमस्ते दुनिया: abcd", "Ærøskøbing"):
            self.assertTrue(text(value.encode()), value)
        # a394ac05's test still holds: one character in eight outside
        # printable ASCII, whatever the word (a one-letter JWK member, say).
        for value in ('{"' + "d" + '":"1é2345"}', "12-34-56-78é"):
            self.assertTrue(text(value.encode()), value)
        # No four ASCII letters: no text rule could fire on it, so it is not
        # rescanned (a minified identifier's decode often reads like this).
        for value in ("東京都千代田区", "नमस्ते", "Привет мир", "密码 77"):
            self.assertFalse(text(value.encode()), value)
        # Control characters, private-use code points, unassigned code
        # points and symbols are not text.
        for value in ("abcd\u0085\u0086\u0087\u0088", "abcd", "abcd͸͹΀΁", "abcd☃☃☃☃"):
            self.assertFalse(text(value.encode()), ascii(value))

    def test_unicode_names_and_words_near_secret_hints_pass(self):
        names = ("Grüße aus München", "東京都千代田区", "नमस्ते दुनिया", "Ελληνικά κείμενα", "Привет мир", "مرحبا بالعالم", "Ærøskøbing", "São Paulo")
        hinted = ("compass rose", "Pinterest", "spinning wheel", "pinned deps", "bypass the cache", "cd $(pwd)", "Tests pass: 37")
        values = [encode(text.encode()) for text in names + hinted for encode in ShortBase64Tests.ENCODINGS.values()]
        self.write("site/credentials/names.json", json.dumps({"values": values, "plain": names}, ensure_ascii=False))
        self.write("notes/names.txt", "\n".join(values) + "\n")
        self.assert_clean()


class HexDumpTests(ScanCase):  # MAJOR B
    def test_dumps_of_private_keys_are_refused(self):
        expected = {}
        for name, der, rule in private_ders(self.fx):
            for layout, dump in HEX_DUMPS.items():
                rel = f"notes/{name}-{re.sub('[^a-z0-9]+', '-', layout.lower()).strip('-')}.txt"
                self.write(rel, dump(der))
                expected[rel] = (rule, layout)
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for rel, (rule, layout) in sorted(expected.items()):
            with self.subTest(path=rel, layout=layout):
                self.assertIn(rule, self.rules_for(findings, rel))

    def test_an_odd_length_key_read_as_16_bit_words_is_refused(self):
        # A P-256 SEC1 key is 121 bytes: hexdump pads its last byte to a word.
        self.assertEqual(len(self.fx.sec1_der) % 2, 1)
        self.write("notes/words.txt", dump_words(self.fx.sec1_der))
        self.write("notes/od-x.txt", dump_words(self.fx.sec1_der, octal=True))
        result, findings = self.run_scan("--tree", str(self.root))
        for rel in ("notes/words.txt", "notes/od-x.txt"):
            self.assertIn("bin.ec-private-key", self.rules_for(findings, rel))

    def labelled_texts(self):
        fx = self.fx
        numbers = fx.rsa_key.private_numbers()
        rsa_bytes = lambda value: b"\x00" + value.to_bytes((value.bit_length() + 7) // 8, "big")
        ed_raw = ed25519.Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        point = b"\x04" + fx.x + fx.y
        p384 = ec.generate_private_key(ec.SECP384R1()).private_numbers().private_value.to_bytes(48, "big")
        return {
            "openssl EC": "Private-Key: (256 bit)\n" + openssl_block("priv", fx.scalar) + openssl_block("pub", point) + "ASN1 OID: prime256v1\nNIST CURVE: P-256\n",
            "openssl P-384": "Private-Key: (384 bit)\n" + openssl_block("priv", p384) + "ASN1 OID: secp384r1\n",
            "openssl Ed25519": "ED25519 Private-Key:\n" + openssl_block("priv", ed_raw) + openssl_block("pub", fx.x),
            "openssl RSA": "Private-Key: (2048 bit, 2 primes)\n"
            + openssl_block("modulus", rsa_bytes(numbers.public_numbers.n))
            + "publicExponent: 65537 (0x10001)\n"
            + openssl_block("privateExponent", rsa_bytes(numbers.d))
            + openssl_block("prime1", rsa_bytes(numbers.p)),
            "RSA prime2 alone": openssl_block("prime2", rsa_bytes(numbers.q)),
            "RSA exponent1 alone": openssl_block("exponent1", rsa_bytes(numbers.dmp1)),
            "RSA coefficient alone, indented": openssl_block("coefficient", rsa_bytes(numbers.iqmp), indent="        "),
            "ML-DSA seed": "ML-DSA-65 Private-Key:\n" + openssl_block("seed", seeded(5, 32)),
            "YAML d": "issuer:\n  d: " + fx.scalar.hex() + "\n",
            "private-key, two lines": "private-key:\n    " + fx.scalar.hex()[:32] + "\n    " + fx.scalar.hex()[32:] + "\n",
            "label in capitals, spaced upper-case bytes": PK_LABEL + ": " + " ".join(f"{byte:02X}" for byte in fx.scalar) + "\n",
            "private_key, CRLF": ("private_key:\n" + openssl_block("x", fx.scalar).split("\n", 1)[1]).replace("\n", "\r\n"),
            "priv, xxd -p": "priv:\n" + dump_xxd_plain(fx.scalar),
            "priv, xxd": "priv:\n" + dump_xxd(fx.scalar),
            "priv, xxd -g1": "priv:\n" + dump_xxd(fx.scalar, 1),
            "priv, hexdump -C": "priv:\n" + dump_hexdump_canonical(fx.scalar),
            "priv, hexdump": "priv:\n" + dump_words(fx.scalar),
            "priv, od -An -tx1 (BSD)": "priv:\n" + dump_od_bytes(fx.scalar, offsets=False, bsd=True),
            "priv, od -tx1 (GNU)": "priv:\n" + dump_od_bytes(fx.scalar, offsets=True, bsd=False),
        }

    def test_hex_labelled_as_a_private_key_is_refused(self):
        for name, text in self.labelled_texts().items():
            with self.subTest(layout=name):
                self.assertIn("text.private-key-hex", fs_scan(text))
        self.write("notes/key.txt", self.labelled_texts()["openssl EC"])
        self.assert_rule("notes/key.txt", "text.private-key-hex")

    def test_public_hex_output_and_unlabelled_dumps_stay_clean(self):
        fx = self.fx
        numbers = fx.rsa_key.private_numbers()
        rsa_cert = make_cert(fx.rsa_key, ca=True)
        rsa_cert_der = rsa_cert.public_bytes(serialization.Encoding.DER)
        crl_der = make_crl(fx.ca_key, fx.ca_cert, entries=200).public_bytes(serialization.Encoding.DER)
        point = b"\x04" + fx.x + fx.y
        modulus = b"\x00" + numbers.public_numbers.n.to_bytes(256, "big")
        signature = rsa_cert.signature
        indent = " " * 16
        self.write(
            "notes/x509-text.txt",
            "Certificate:\n    Data:\n        Version: 3 (0x2)\n"
            + openssl_block("Serial Number", rsa_cert.serial_number.to_bytes(20, "big"), indent="        ")
            + "        Subject Public Key Info:\n            Public Key Algorithm: rsaEncryption\n"
            + "                Public-Key: (2048 bit)\n"
            + openssl_block("Modulus", modulus, indent=indent)
            + indent + "Exponent: 65537 (0x10001)\n"
            + "            X509v3 Subject Key Identifier:\n                " + ":".join(f"{b:02X}" for b in seeded(6, 20)) + "\n"
            + "    Signature Algorithm: sha256WithRSAEncryption\n"
            + openssl_block("Signature Value", signature, indent="    "),
        )
        self.write("notes/ec-pub-text.txt", "Public-Key: (256 bit)\n" + openssl_block("pub", point) + "ASN1 OID: prime256v1\nNIST CURVE: P-256\n")
        p256 = (
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "c49d360886e704936a6678e1139d26b7819f7e90",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        )
        self.write(
            "notes/ecparam-text.txt",
            "EC-Parameters: (256 bit)\nField Type: prime-field\n"
            + openssl_block("Prime", bytes.fromhex("00" + p256[0]))
            + openssl_block("Seed", bytes.fromhex(p256[1]))
            + openssl_block("Order", bytes.fromhex("00" + p256[2]))
            + "Cofactor:  1 (0x1)\n",
        )
        fingerprints = "".join(
            f"{name} Fingerprint=" + ":".join(f"{b:02X}" for b in digest(der).digest()) + "\n"
            for der in (fx.cert_der, rsa_cert_der)
            for name, digest in (("sha256", hashlib.sha256), ("SHA1", hashlib.sha1))
        )
        self.write("notes/fingerprints.txt", fingerprints)
        for layout, dump in HEX_DUMPS.items():
            slug = re.sub("[^a-z0-9]+", "-", layout.lower()).strip("-")
            self.write(f"notes/cert-{slug}.txt", dump(fx.cert_der))
            self.write(f"notes/rsa-cert-{slug}.txt", dump(rsa_cert_der))
            self.write(f"notes/crl-{slug}.txt", dump(crl_der))
            self.write(f"notes/scalar-{slug}.txt", "scalar:\n" + dump(fx.scalar))  # no private label: a digest looks the same
        digests = [hashlib.sha256(str(index).encode()).hexdigest() for index in range(300)]
        self.write("locks/SHA256SUMS", "".join(f"{value}  dist/file-{index}.tar.gz\n" for index, value in enumerate(digests)))
        self.write("locks/Cargo.lock", "".join(f'[[package]]\nname = "c{i}"\nchecksum = "{value}"\n\n' for i, value in enumerate(digests)))
        self.write("locks/poetry.lock", "".join(f'{{file = "q{i}.whl", hash = "sha256:{value}"}},\n' for i, value in enumerate(digests)))
        self.write("locks/go.sum", "".join(f"example.com/m{i} v1.0.0 h1:{b64(bytes.fromhex(value))}\n" for i, value in enumerate(digests)))
        self.write("locks/yarn.lock", "".join(f'p{i}@^1.0.0:\n  integrity sha512-{b64(hashlib.sha512(value.encode()).digest())}\n\n' for i, value in enumerate(digests)))
        shas = [hashlib.sha1(value.encode()).hexdigest() for value in digests]
        self.write("git/rev-list.txt", "".join(sha + "\n" for sha in shas))
        self.write("git/show-ref.txt", "".join(f"{sha} refs/heads/b{i}\n" for i, sha in enumerate(shas)))
        self.write("git/ls-tree.txt", "".join(f"100644 blob {sha}\tsite/f{i}.json\n" for i, sha in enumerate(shas)))
        self.write("git/log.txt", "".join(f"commit {sha}\ntree {shas[i - 1]}\n\n    Change {i}\n\n" for i, sha in enumerate(shas)))
        self.write("notes/decimal.yml", "d: " + str(numbers.d) + "\np: " + str(numbers.p) + "\n")  # decimal, not hex
        for workflow in (REPO_ROOT / ".github" / "workflows").glob("*.yml"):
            self.write(f"workflows/{workflow.name}", workflow.read_bytes())
        self.assert_clean()

    def test_digests_followed_by_names_are_no_dump(self):
        # hex then text with no offset column (SHA256SUMS, sha512sums): a
        # gutter comes with offsets in every dump tool, so these lines are
        # not joined; a single digest is still HEX_RUN's.
        text = "".join(f"{hashlib.sha256(str(index).encode()).hexdigest()}  dist/f{index}.tar.gz\n" for index in range(50))
        self.assertEqual(list(leakscan.hex_dump_children(leakscan.FileScan("x"), text, "")), [])
        dump = dump_xxd(self.fx.pkcs8_der)
        self.assertIn(self.fx.pkcs8_der, [child for child, _ in leakscan.hex_dump_children(leakscan.FileScan("x"), dump, "")])

    def test_dump_offsets_are_told_apart_from_data(self):
        offsets = leakscan._dump_offsets
        def rows(text):
            lines = [leakscan._DUMP_LINE_GROUPS.match(line) for line in text.splitlines()]
            return [leakscan._HEX_GROUP.findall(line.group("groups")) for line in lines if line]
        data = seeded(8, 37)
        for layout in ("xxd", "hexdump -C", "hexdump", "od -x", "od -tx1 (BSD)", "od -tx1 (GNU)"):
            self.assertTrue(offsets(rows(HEX_DUMPS[layout](data))), layout)
        for layout in ("xxd -p", "od -An -tx1 (GNU)", "openssl-style lines"):
            self.assertFalse(offsets(rows(HEX_DUMPS[layout](data))), layout)
        # A first column that does not step by the bytes of each row is data.
        self.assertFalse(offsets([["0000", "aa", "bb"], ["0003", "cc", "dd"], ["0004"]]))
        self.assertTrue(offsets([["0000", "aa", "bb"], ["0002", "cc", "dd"], ["0004"]]))


SECRET_FORMS = {  # (path, text): a secret named by a word or given as a value
    "keystore, hyphen": ("conf/a.properties", "keystore-" + "pass=Hk29dqLw\n"),
    "trust store, hyphens": ("conf/b.yml", "ssl:\n  trust-store-" + "pass: Hk29dqLw\n"),
    "truststore, hyphen": ("conf/b2.properties", "truststore-" + "pass=Hk29dqLw\n"),
    "store, option": ("conf/c.sh", "tool sign --store-" + "pass Hk29dqLw\n"),
    "key, underscore": ("conf/d.env", "KEY_" + "PASS=Hk29dqLw\n"),
    "key, hyphen, pwd": ("conf/e.properties", "signing.key-" + "pwd=Hk29dqLw\n"),
    "store, underscore, pwd": ("conf/f.env", "STORE_" + "PWD=Hk29dqLw\n"),
    "keystore pwd": ("conf/g.properties", "keystore" + "pwd=Hk29dqLw\n"),
    "store pwd": ("conf/h.properties", "store" + "pwd=Hk29dqLw\n"),
    "key pwd": ("conf/i.properties", "key" + "pwd=Hk29dqLw\n"),
    "pass, underscore, phrase": ("conf/j.env", "PASS_" + "PHRASE=Hk29dqLw\n"),
    "OpenSSL passout": ("conf/k.sh", "openssl pkcs12 -export -in c.pem -inkey k.pem -out s.p12 -pass" + "out pa" + "ss:Hk29dqLw\n"),
    "OpenSSL passin": ("conf/l.sh", "openssl pkey -in k.pem -pass" + "in pa" + "ss:Hk29dqLw -out k2.pem\n"),
    "OpenSSL pass": ("conf/m.sh", "openssl enc -aes-256-cbc -pass" + " pa" + "ss:Hk29dqLw -in a -out b\n"),
    "OpenSSL passin, quoted": ("conf/n.sh", "openssl pkey -in k.pem -pass" + "in 'pa" + "ss:Hk29dqLw'\n"),
    "OpenSSL, argument list": ("conf/o.py", 'subprocess.run(["openssl", "pkcs12", "-pass' + 'out",\n    "pa' + 'ss:Hk29dqLw"])\n'),
    "HSM PIN, env": ("conf/p.env", "HSM_PI" + "N=482913\n"),
    "PIN, export, quoted": ("conf/q.sh", "export SOFTHSM2_USER_PI" + "N='9q8w7e6r'\n"),
    "PIN alone": ("conf/r.env", "PI" + "N=4829\n"),
    "PIN value, env": ("conf/s.env", "TOKEN_PI" + "N_VALUE=482913\n"),
    "PKCS#11 URI": ("conf/t.txt", "pkcs11:token=issuer;object=signer?pin-" + "value=482913\n"),
    "PKCS#11 URI, no digit": ("conf/t2.txt", "pkcs11:token=issuer;object=signer?pin-" + "value=changeit&module-name=softhsm2\n"),
    "HSM PIN, env, no digit": ("conf/p2.env", "HSM_PI" + "N=changeit\n"),
    "pin, lower-case env": ("conf/u.env", "pi" + "n=482913\n"),
    "pin, Python": ("conf/v.py", "session.login(user_pi" + 'n = "4829")\n'),
    "pin, member": ("conf/w.js", "config.pi" + "n = '9q8w7e6r';\n"),
}
CLEAN_FORMS = {
    "OpenSSL env source": "openssl pkcs12 -export -in c.pem -out s.p12 -pass" + "out env:P12_SECRET\n",
    "OpenSSL file source": "openssl pkey -in k.pem -pass" + "in file:/run/secrets/k -out k2.pem\n",
    "OpenSSL fd and stdin": "openssl pkey -pass" + "in fd:3 && openssl pkey -pass" + "in stdin\n",
    "OpenSSL shell variable": "openssl pkcs12 -pass" + 'out "pa' + 'ss:$P12_SECRET" && openssl pkey -pass' + "in pa" + "ss:${K}\n",
    "PIN from the environment": "HSM_" + "PIN=$HSM_PIN\nHSM_" + "PIN=${HSM_PIN}\nPI" + "N=%PIN%\nPI" + "N=\n"
    + "pkcs11:token=issuer?pin-" + "value=$HSM_PIN\nThe pin-" + "value attribute holds the PIN; pin-" + "value-source names a file.\n",
    "PIN lengths and comparisons": "PIN_LENGTH=6\nMIN_PI" + "N=4\nif pi" + "n == 1234: pass\nPI" + "N => 4\n",
    "pin in code, no value": "pi" + "n=opts\npi" + "n = None\nself.pi" + "n = pin\npi" + "n=read_pin(env)\nspi" + "n=1234\npinned=1234abcd\n",
    "prose": "The versions are pinned; the spinning wheel; pin the SHA. Tests pass: 37/37. The -pass" + "in option takes a source.\n",
    "identifiers": "public_key_" + "passes()\nmonkey-" + "passage\nbypa" + "ss-word\nturnkey-" + "pass\nrestore-" + "pass\nkeystore-" + "passes\ndatastore_" + "pass\n",
}


class SecretFormTests(ScanCase):  # MAJOR C
    def test_hyphenated_abbreviated_and_value_forms_are_refused(self):
        for name, (rel, text) in SECRET_FORMS.items():
            self.write(rel, text)
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for name, (rel, text) in SECRET_FORMS.items():
            with self.subTest(form=name):
                self.assertIn("text.secret-word", self.rules_for(findings, rel))

    def test_sources_without_a_value_prose_and_identifiers_pass(self):
        for number, (name, text) in enumerate(CLEAN_FORMS.items()):
            self.write(f"conf/clean-{number}.txt", text)
        for workflow in (REPO_ROOT / ".github" / "workflows").glob("*.yml"):  # pinned SHAs and their comments
            self.write(f"workflows/{workflow.name}", workflow.read_bytes())
        self.assert_clean()


PREFIXED_FORMS = {
    "hash": lambda parts: "".join(f"# {part}\n" for part in parts),
    "hash, indented, no space": lambda parts: "".join(f"    #{part}\n" for part in parts),
    "slashes": lambda parts: "".join(f"// {part}\n" for part in parts),
    "quote": lambda parts: "".join(f"> {part}\n" for part in parts),
    "nested quote": lambda parts: "".join(f"> > {part}\n" for part in parts),
    "block comment": lambda parts: "/*\n" + "".join(f" * {part}\n" for part in parts) + " */\n",
    "semicolons": lambda parts: "".join(f";; {part}\n" for part in parts),
    "label on the first line": lambda parts: f"# key: {parts[0]}\n" + "".join(f"# {part}\n" for part in parts[1:]),
    "hash, CRLF": lambda parts: "".join(f"# {part}\r\n" for part in parts),
    "Python implicit concatenation": lambda parts: "K = (\n" + "\n".join(f'    "{part}"' for part in parts) + "\n)\n",
    "Python, single quotes": lambda parts: "K = (\n" + "\n".join(f"    '{part}'" for part in parts) + "\n)\n",
    "C adjacent literals": lambda parts: "static const char k[] =\n" + "\n".join(f'  "{part}"' for part in parts) + ";\n",
    "JS concatenation": lambda parts: "const k =\n" + " +\n".join(f'  "{part}"' for part in parts) + ";\n",  # a394ac05 joined this one
}
PREFIX_WIDTHS = (8, 16, 32)


class PrefixedBase64Tests(ScanCase):  # MINOR D
    def test_keys_wrapped_into_comment_and_quote_lines_are_refused(self):
        expected = {}
        for name, der, rule in private_ders(self.fx):
            value = b64(der)
            for width in PREFIX_WIDTHS:
                parts = [value[index : index + width] for index in range(0, len(value), width)]
                for form, render in PREFIXED_FORMS.items():
                    rel = f"notes/{name}-w{width}-{re.sub('[^a-z0-9]+', '-', form.lower()).strip('-')}.txt"
                    self.write(rel, render(parts))
                    expected[rel] = (rule, form)
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for rel, (rule, form) in sorted(expected.items()):
            with self.subTest(path=rel, form=form):
                self.assertIn(rule, self.rules_for(findings, rel))

    def test_a_short_secret_on_comment_lines_is_refused(self):
        value = b64((STORE_WORD + "=" + "Xk3q9Zr").encode())
        for form, render in PREFIXED_FORMS.items():
            with self.subTest(form=form):
                self.assertIn("text.secret-word", fs_scan(render(wrap(value, 8, "\n").split("\n"))))

    def test_the_prose_threshold_is_more_than_seven_eighths(self):  # NIT E
        def decoded(text):
            fs = leakscan.FileScan("x")
            return [where for _, where in leakscan.base64_children(fs, text, "") if "wrapped" in where]

        lower = "abcdefgh" * 6
        self.assertTrue(decoded("".join(f"# {part}\n" for part in wrap(lower[:42] + "ABCDEF", 8, "\n").split("\n"))))
        self.assertFalse(decoded("".join(f"# {part}\n" for part in wrap(lower[:43] + "ABCDE", 8, "\n").split("\n"))))

    def test_prefixes_are_masked_in_place(self):
        text = "x = 1\n# key: c2Ft\n  //  cGxl\n> > dGV4\n# not one piece\n"
        masked = leakscan._mask_line_prefixes(text)
        self.assertEqual(len(masked), len(text))
        self.assertEqual(masked, "x = 1\n  key: c2Ft\n      cGxl\n    dGV4\n# not one piece\n")
        self.assertEqual(leakscan._mask_line_prefixes("# one line only\n"), "# one line only\n")

    def test_comments_prose_and_lists_pass(self):
        self.write("notes/script.py", "# Build the trust list.\n# Usage:\n#   python build.py\n# Options\n# none\n" + "".join(f"# step{index}\n" for index in range(40)))
        self.write("notes/list.md", "".join(f"* item{index}\n" for index in range(60)) + "".join(f"> quoted{index}\n" for index in range(60)))
        self.write("notes/conf.ini", "".join(f";; section{index}\n" for index in range(60)))
        self.write("notes/doc.js", "/**\n * Returns the value.\n *\n * @param\n * name\n * @returns\n * string\n */\n" + "".join(f"// TODO{index}\n" for index in range(40)))
        self.write("notes/literals.py", "WORDS = (\n" + "".join(f'    "word{index}"\n' for index in range(60)) + ")\n")
        crl_der = make_crl(self.fx.ca_key, self.fx.ca_cert, entries=50).public_bytes(serialization.Encoding.DER)
        for width in PREFIX_WIDTHS:
            for name, der in (("cert", self.fx.cert_der), ("crl", crl_der)):
                parts = wrap(b64(der), width, "\n").split("\n")
                for form, render in PREFIXED_FORMS.items():
                    self.write(f"notes/{name}-w{width}-{re.sub('[^a-z0-9]+', '-', form.lower()).strip('-')}.txt", render(parts))
        self.assert_clean()


class RoundEightBoundsTests(unittest.TestCase):  # B, C, D: the new patterns stay linear
    def assert_fast(self, search, texts, limit=2.0):
        for text in texts:
            started = time.perf_counter()
            for _ in search(text):
                pass
            self.assertLess(time.perf_counter() - started, limit, text[:40])

    def line_blocks(self, first, after_lf):
        return lambda text: leakscan._line_blocks(first, after_lf, text)

    def test_the_dump_and_label_patterns_are_linear(self):
        line = "0000 " + "ab " * 30 + " x" * 20
        dumps = ["ab " * 200_000, "ab:" * 200_000, "ab" * 300_000 + " !", (line + "\n") * 20_000, ("a " * 100_000) + "\n", "\n" * 400_000,
                 "ab" + " " * 200_000 + "x" * 100, ("ab  " + "x" * 79 + "\n") * 20_000]
        self.assert_fast(self.line_blocks(leakscan.HEX_DUMP, leakscan.HEX_DUMP_AFTER_LF), dumps + ["\n" + text for text in dumps])
        labels = ["d: " + "ab:" * 200_000 + "z", "d: ab " * 100_000, "priv:\n" + ("    ab:" * 15 + "\n") * 10_000 + "q", ":" * 400_000, (" " * 40 + ":" + "ab" * 28) * 5_000]
        self.assert_fast(lambda text: [leakscan.labelled_private_hex(text)], labels)
        self.assert_fast(lambda text: list(leakscan.HEX_AFTER_COLON.finditer(text)), labels)
        # "pin=" repeated is one token with a value at every "pin=": an
        # unbounded digit lookahead read the rest of it from each (minutes).
        values = ["-pass" * 100_000, "-passin " + " " * 400_000, "PIN=" * 100_000, "pin=" * 100_000, "pin = '" * 100_000,
                  'pin="' * 100_000, "pin=" + "a" * 400_000, "-passout" + "\n" * 400_000,
                  "pin-" + "value" * 100_000, "pin-" + "value=" * 80_000, "pin-" + "value " + " " * 400_000 + "x"]
        for form, detail in leakscan._SECRET_VALUE_FORMS:
            self.assert_fast(re.compile(form).finditer, values)
        self.assert_fast(re.compile(leakscan._SECRET_WORDS, re.I).finditer, ["keystore-" * 100_000, "store_" * 100_000, "pass_" * 100_000])

    def test_the_prefixed_and_literal_patterns_are_linear(self):
        prefixed = ["# " + "A" * 400_000, "# " + "A " * 200_000, "# " + ("A" * 1000 + " ") * 400, "# AAAA\n" * 50_000 + "x",
                    "#" * 200_000 + " x\n", "> " * 100_000 + "x\n", ("# " + " " * 31 + "A\n") * 20_000]
        self.assert_fast(self.line_blocks(leakscan.B64_PREFIXED, leakscan.B64_PREFIXED_AFTER_LF), prefixed + ["\n" + text for text in prefixed])
        self.assert_fast(leakscan._JOINED_LITERALS.finditer, ['"ab" ' * 100_000 + '"', "'ab'\n" * 100_000, '"' + "a" * 200_000])

    def test_a_large_dump_is_scanned_within_the_budget(self):
        text = dump_xxd(seeded(10, 1 << 20))
        started = time.perf_counter()
        findings = leakscan.scan_file("notes/big.txt", text.encode())
        self.assertLess(time.perf_counter() - started, 30.0)
        self.assertEqual({finding.rule for finding in findings} - {"scan.limit"}, set())


class CaseClassTests(unittest.TestCase):  # the secret-word rules compiled without IGNORECASE
    """The words rule is compiled as one class of first letters with each
    letter spelled as its case variants; it must match exactly what the
    IGNORECASE pattern matches, the Unicode case folds included."""

    ATOMS = (
        "pass", "PASS", "Pa\u017fs", "word", "WD", "wd", "phrase", "store", "STORE", "key", "KEY", "\u212aey", "pwd", "PWD",
        "pin", "PIN", "P\u0130N", "p\u0131n", "value", "VALUE", "-", "_", "=", " = ", "'4829'", "4829", "a", "x", "Z", "9", "$",
        "\u0130", "\u0131", "\u017f", "\u212a", " ", "keystore", "truststore", "trust",
        ":", ": ", '"', "'", "code", "Code", "CODE", '"12 34"', "'4 8'", "%",
    )

    def assert_same(self, fast: re.Pattern, reference: re.Pattern, cases: int = 20_000):
        rnd = random.Random(8)
        for _ in range(cases):
            text = "".join(rnd.choice(self.ATOMS) for _ in range(rnd.randint(1, 8)))
            self.assertEqual([m.span() for m in fast.finditer(text)], [m.span() for m in reference.finditer(text)], ascii(text))

    def test_the_words_rule_matches_what_ignorecase_matches(self):
        fast = next(rule[1] for rule in leakscan.TEXT_RULES if rule[2].startswith("a key-store secret word"))
        self.assertFalse(fast.flags & re.IGNORECASE)
        self.assert_same(fast, re.compile(leakscan._SECRET_WORDS, re.IGNORECASE))

    def test_the_narrowed_words_rule_matches_what_ignorecase_matches(self):
        fast = next(rule[1] for rule in leakscan.NARROW_TEXT_RULES if rule[0] == "text.secret-word")
        self.assertFalse(fast.flags & re.IGNORECASE)
        words = "(?:" + leakscan._SECRET_WORDS + ")"
        reference = re.compile(
            words + r"\w*[\"'`]?\s*(?::(?!:)|=(?![=>]))\s*[\"'`]" "(?!" + words + r"\w*[\"'`])[^\"'`\r\n]{6,}", re.IGNORECASE
        )
        # A name of word atoms, an assignment and a value: random atoms alone
        # reach the quoted value too rarely to test the rest of the rule.
        rnd, matched = random.Random(8), 0
        names = ("pass", "PASS", "Pa\u017fs", "word", "WD", "wd", "phrase", "store", "STORE", "key", "\u212aey", "pwd", "PWD",
                 "keystore", "trust", "-", "_", "a", "\u0131", "$")
        assigns = ('": "', "='", '="', " = '", ': "', "::'", "=>'", "=='", ":", "=", '"', "", ":`", "\"='")
        values = ("Hk29dqLw", "Hk29dq\nLw", "Hk2", "key" + "pass" + "'", "KEY" + "PASS'", "Pa\u017fs" + 'word"', "PASS9xyz", '"', "", "Pa\u017fs" + "word1")
        for _ in range(20_000):
            text = "".join(rnd.choice(names) for _ in range(rnd.randint(1, 3))) + rnd.choice(assigns) + rnd.choice(values)
            spans = [m.span() for m in fast.finditer(text)]
            self.assertEqual(spans, [m.span() for m in reference.finditer(text)], ascii(text))
            matched += bool(spans)
        self.assertGreater(matched, 300)  # 478 with this seed

    def test_the_code_pin_form_matches_what_ignorecase_matches(self):
        fast = re.compile(next(form for form, detail in leakscan._SECRET_VALUE_FORMS if detail.endswith("in code, YAML or JSON")))
        stem = "p" + "in" + "(?<![a-z0-9$]p" + "in)(?:[-_]?(?:value|code))?"
        self.assertEqual(leakscan._PIN_NAME, stem)
        rest = leakscan._PIN_ASSIGN + leakscan._PIN_LITERAL
        self.assertEqual(fast.pattern, leakscan._case_classes(stem) + rest)
        self.assert_same(fast, re.compile("(?i:" + stem + ")" + rest))

    def test_every_letter_class_holds_what_ignorecase_folds_into_it(self):
        for letter in "abcdefghijklmnopqrstuvwxyz":
            spelled = re.compile(leakscan._case_classes(letter))
            for code in (*range(0x80), 0x130, 0x131, 0x17F, 0x212A, 0xDF, 0xC5, 0x1E9E, 0x2C65):
                char = chr(code)
                self.assertEqual(bool(spelled.fullmatch(char)), bool(re.fullmatch(letter, char, re.IGNORECASE)), (letter, hex(code)))


ROUND_EIGHT_TOOLS = {  # the real tools, when installed: (command, layouts they print)
    "xxd": ["xxd"],
    "xxd -p": ["xxd", "-p"],
    "xxd -g1": ["xxd", "-g1"],
    "hexdump -C": ["hexdump", "-C"],
    "hexdump": ["hexdump"],
    "od -x": ["od", "-x"],
    "od -An -tx1": ["od", "-An", "-tx1"],
    "od -tx1": ["od", "-tx1"],
}


class RealDumpToolTests(ScanCase):  # MAJOR B with the real xxd, hexdump, od and openssl
    def tools(self):
        found = {name: command for name, command in ROUND_EIGHT_TOOLS.items() if shutil.which(command[0])}
        if not found:
            self.skipTest("no xxd, hexdump or od on PATH")
        return found

    def run_tool_on(self, command, data: bytes) -> bytes:
        return subprocess.run(command, input=data, stdout=subprocess.PIPE, check=True).stdout

    def test_real_dumps_of_keys_are_refused_and_of_certificates_pass(self):
        tools = self.tools()
        for name, der, rule in private_ders(self.fx):
            for tool, command in tools.items():
                self.write(f"keys/{name}-{tool.replace(' ', '')}.txt", self.run_tool_on(command, der))
                self.write(f"keys/{name}-scalar-{tool.replace(' ', '')}.txt", b"priv:\n" + self.run_tool_on(command, self.fx.scalar))
        for tool, command in tools.items():
            self.write(f"public/cert-{tool.replace(' ', '')}.txt", self.run_tool_on(command, self.fx.cert_der))
            self.write(f"public/crl-{tool.replace(' ', '')}.txt", self.run_tool_on(command, self.fx.crl_der))
            self.write(f"public/scalar-{tool.replace(' ', '')}.txt", self.run_tool_on(command, self.fx.scalar))
        result, findings = self.run_scan("--tree", str(self.root))
        for name, der, rule in private_ders(self.fx):
            for tool in tools:
                with self.subTest(key=name, tool=tool):
                    self.assertIn(rule, self.rules_for(findings, f"keys/{name}-{tool.replace(' ', '')}.txt"))
                    self.assertIn("text.private-key-hex", self.rules_for(findings, f"keys/{name}-scalar-{tool.replace(' ', '')}.txt"))
        self.assertEqual([f["raw"] for f in findings if f["path"].startswith("public/")], [])

    def test_real_openssl_text_output(self):
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("no openssl on PATH")
        work = Path(tempfile.mkdtemp(prefix="leakscan-openssl-"))
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        (work / "ec.pem").write_bytes(self.fx.ec_private_pem)
        (work / "rsa.pem").write_bytes(
            self.fx.rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
        (work / "cert.pem").write_bytes(self.fx.cert_pem)
        run = lambda *args: subprocess.run([openssl, *args], stdout=subprocess.PIPE, check=True).stdout
        for name in ("ec", "rsa"):
            self.write(f"keys/{name}-text.txt", run("pkey", "-in", str(work / f"{name}.pem"), "-text", "-noout"))
            self.write(f"public/{name}-pub-text.txt", run("pkey", "-in", str(work / f"{name}.pem"), "-pubout", "-text", "-noout"))
        self.write("public/cert-text.txt", run("x509", "-in", str(work / "cert.pem"), "-text", "-noout"))
        self.write("public/cert-fingerprint.txt", run("x509", "-in", str(work / "cert.pem"), "-noout", "-fingerprint", "-sha256"))
        result, findings = self.run_scan("--tree", str(self.root))
        for name in ("ec", "rsa"):
            self.assertIn("text.private-key-hex", self.rules_for(findings, f"keys/{name}-text.txt"))
        self.assertEqual([f["raw"] for f in findings if f["path"].startswith("public/")], [])


def round_eight_payloads(fx):
    """One payload per finding of round 8: (path, bytes, the rule that
    refuses it)."""
    return {
        "A, short Unicode secret": ("site/credentials/blob.json", json.dumps({"blob": REVIEW_UNICODE_BLOB}).encode(), "text.secret-word"),
        "B, xxd of a PKCS#8 key": ("notes/key.hex", dump_xxd(fx.pkcs8_der).encode(), "bin.pkcs8-private-key"),
        "B, labelled scalar": ("notes/key.txt", openssl_block("priv", fx.scalar).encode(), "text.private-key-hex"),
        "C, hyphenated word": ("conf/app.properties", ("keystore-" + "pass=Hk29dqLw\n").encode(), "text.secret-word"),
        "C, OpenSSL source": ("conf/p12.sh", ("openssl pkcs12 -export -pass" + "out pa" + "ss:Hk29dqLw\n").encode(), "text.secret-word"),
        "C, PIN": ("conf/hsm.env", ("HSM_PI" + "N=482913\n").encode(), "text.secret-word"),
        "D, commented key": ("notes/key.py", "".join(f"# {part}\n" for part in wrap(b64(ed25519_pkcs8()), 16, "\n").split("\n")).encode(), "bin.pkcs8-private-key"),
    }


class RoundEightRealGitleaksTest(GitCase):  # A to D with the pinned gitleaks
    """gitleaks 8.30.1 has no rule for any round-8 payload; the pre-push
    hook refuses each through leakscan, with the real gitleaks in the same
    run."""

    def setUp(self):
        super().setUp()
        self.binary = os.environ.get("LEAKSCAN_TEST_GITLEAKS")
        if not self.binary:
            self.skipTest("LEAKSCAN_TEST_GITLEAKS is not set")
        self.env["GITLEAKS"] = self.binary

    def test_the_hook_refuses_what_gitleaks_alone_passes(self):
        for index, (name, (rel, data, rule)) in enumerate(round_eight_payloads(self.fx).items()):
            with self.subTest(payload=name):
                repo = HookTests.make_hooked_repo(self, f"hooked-{index}")
                remote = self.root / f"remote-{index}.git"
                self.git("init", "-q", "--bare", str(remote), cwd=self.root)
                self.git("remote", "add", "origin", str(remote), cwd=repo)
                self.git("push", "-q", "origin", "main", cwd=repo)
                self.commit_file(repo, rel, data, "payload")
                alone = subprocess.run(
                    [self.binary, "git", "--no-banner", "--redact", f"--log-opts={self.head(repo)}", str(repo)],
                    env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                )
                self.assertEqual(alone.returncode, 0, (alone.stdout + alone.stderr).decode())
                refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(rule.encode(), refused.stdout + refused.stderr)


class RoundEightReadmeTests(unittest.TestCase):  # NIT E and the decision record
    readme = (REPO_ROOT / "README.md").read_text()

    def test_the_round_eight_decision_is_recorded(self):
        self.assertIn("**D-S01-16 —", self.readme)

    def test_the_prose_threshold_reads_as_the_code_applies_it(self):
        flat = re.sub(r"\s+", " ", self.readme)
        self.assertNotIn("seven eighths or more", flat)
        self.assertGreaterEqual(flat.count("more than seven eighths"), 3)

    def test_the_limits_name_what_the_new_decoders_still_miss(self):
        limits = re.sub(r"\s+", " ", RoundSixReadmeTests.section(self, "### Limits"))
        for needle in ("od -tx4", "gutter", "REM", "no digit"):
            self.assertIn(needle, limits)


# --------------------------------------------------------------------------
# Review round 9 (of 7b969ce6).  Each test of a fix fails on 7b969ce6's
# scanner; the mutant tests kill the two mutants round 8 left alive; README
# "Decisions" D-S01-17.
# --------------------------------------------------------------------------


def hex_letter_key():
    """The review's key: a P-256 scalar of 32 bytes 0x61, which xxd's gutter
    prints as "aaaaaaaaaaaaaaaa", sixteen hex letters."""
    return ec.derive_private_key(int("61" * 32, 16), ec.SECP256R1())


GUTTER_LAYOUTS = {  # layout: (the real command, the emulation of its exact layout)
    "xxd": (["xxd"], dump_xxd),
    "xxd -g1": (["xxd", "-g1"], lambda data: dump_xxd(data, 1)),
    "xxd -c8": (["xxd", "-c8"], lambda data: dump_xxd(data, cols=8)),
    "hexdump -C": (["hexdump", "-C"], dump_hexdump_canonical),
}


def slug(text: str) -> str:
    return re.sub("[^a-z0-9]+", "-", text.lower()).strip("-")


class GutterDumpTests(ScanCase):  # BLOCKING 1: an xxd gutter of hex letters
    def ders(self):
        key = hex_letter_key()
        der = lambda fmt: key.private_bytes(serialization.Encoding.DER, fmt, serialization.NoEncryption())
        return (
            ("pkcs8", der(serialization.PrivateFormat.PKCS8), "bin.pkcs8-private-key"),
            ("sec1", der(serialization.PrivateFormat.TraditionalOpenSSL), "bin.ec-private-key"),
        )

    def dumps(self, data: bytes):
        """(layout, text): the emulation of every layout, and the real tool's
        output too when the tool is installed."""
        for layout, (command, emulate) in GUTTER_LAYOUTS.items():
            yield f"{layout} emulated", emulate(data)
            if shutil.which(command[0]):
                yield f"{layout} real", subprocess.run(command, input=data, stdout=subprocess.PIPE, check=True).stdout.decode()

    def test_the_review_key_is_refused_in_every_layout(self):
        expected = {}
        for name, der, rule in self.ders():
            for layout, text in self.dumps(der):
                rel = f"notes/{name}-{slug(layout)}.txt"
                self.write(rel, text)
                expected[rel] = rule
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for rel, rule in sorted(expected.items()):
            with self.subTest(path=rel):
                self.assertIn(rule, self.rules_for(findings, rel))

    def test_the_gutter_is_cut_off_where_the_offsets_say(self):
        # The dump's bytes come back exactly, whatever its gutter holds: rows
        # of 0x61 and a last row of four of them, whose gutter "aaaa" is hex
        # letters too and has the length of that row's bytes.
        der = self.ders()[0][1]
        data = der + b"a" * (16 - len(der) % 16) + b"aaaa"
        for layout, (command, emulate) in GUTTER_LAYOUTS.items():
            with self.subTest(layout=layout):
                children = [child for child, _ in leakscan.hex_dump_children(leakscan.FileScan("x"), emulate(data), "")]
                self.assertIn(data, children)
        # Upper-case hex, CRLF line ends.
        text = dump_xxd(data).upper().replace("\n", "\r\n")
        self.assertIn(data, [child for child, _ in leakscan.hex_dump_children(leakscan.FileScan("x"), text, "")])

    def test_public_dumps_with_hex_gutters_stay_clean(self):
        for layout, (command, emulate) in GUTTER_LAYOUTS.items():
            self.write(f"public/cert-{slug(layout)}.txt", emulate(b"a" * 40 + self.fx.cert_der + b"f" * 20))
            self.write(f"public/crl-{slug(layout)}.txt", emulate(self.fx.crl_der + b"0123456789abcdef" * 8))
        self.assert_clean()

    def test_one_row_whose_first_group_is_data_keeps_it(self):  # MUTANT: _dump_offsets says yes to any one row
        # One line of four-digit groups with no offset column: its first
        # group is data, and the key starts there.
        der = ed25519_pkcs8()
        digits = der.hex()
        self.assertIn("bin.pkcs8-private-key", fs_scan(" ".join(digits[index : index + 4] for index in range(0, len(digits), 4)) + "\n"))
        self.assertFalse(leakscan._dump_offsets([[digits[:4], digits[4:8], digits[8:12]]]))
        self.assertTrue(leakscan._dump_offsets([["0000", digits[4:8], digits[8:12]]]))

    def test_random_dumps_come_back_exactly(self):  # MUTANT: the last row's blanks check as > or ==
        # Bytes drawn from hex digits and spaces print a gutter that reads
        # as hex groups split by double spaces; every dump decodes to its
        # bytes, whatever the last row's length.
        rng = random.Random(41)
        rows = lambda text: [leakscan._DUMP_LINE_GROUPS.match(line) for line in text.rstrip("\n").split("\n")]
        checked = 0
        for _ in range(3000):
            data = bytes(rng.choice(b"0123456789abcdef  ") for _ in range(rng.randrange(17, 80)))
            for cols, group in ((16, 2), (16, 1), (8, 2)):
                split = leakscan._gutter_rows(rows(dump_xxd(data, group, cols)))
                if split is not None:
                    checked += 1
                    self.assertEqual(bytes.fromhex("".join(g for row in split for g in row)), data, (data, cols, group))
        self.assertGreater(checked, 1000)

    def test_a_gutter_starts_only_after_two_spaces(self):
        # Rows holding more data than their offsets step by are no dump of
        # this kind: the bytes after the step are data, not a gutter.
        rows = lambda text: [leakscan._DUMP_LINE_GROUPS.match(line) for line in text.split("\n")]
        self.assertIsNone(leakscan._gutter_rows(rows("0000 aabb ccdd\n0002 eeff")))
        self.assertEqual(leakscan._gutter_rows(rows("0000 aabb  ccdd\n0002 eeff")), [["aabb"], ["eeff"]])


class LabelledHexBoundaryTests(ScanCase):  # MUTANT: MIN_LABELLED_HEX 28 changed to 27 or 29
    def layouts(self, data: bytes):
        return {
            "openssl": openssl_block("priv", data),
            "plain on the label's line": "private-key: " + data.hex() + "\n",
            "xxd under the label": "priv:\n" + dump_xxd(data),
        }

    def test_28_bytes_are_refused_and_27_are_not(self):
        scalar = seeded(9, 28)
        self.assertRegex(scalar[:27].hex(), "[a-f]")
        for name, text in self.layouts(scalar).items():
            with self.subTest(layout=name, size=28):
                self.assertIn("text.private-key-hex", fs_scan(text))
        for name, text in self.layouts(scalar[:27]).items():
            with self.subTest(layout=name, size=27):
                self.assertNotIn("text.private-key-hex", fs_scan(text))

    def test_more_labels_and_spellings(self):  # follow-ups: 0x, YAML block scalars, privKey, SEED, D
        value = seeded(10, 32).hex()
        self.assertRegex(value, "[a-f]")
        refused = {
            "0x": "d: 0x" + value,
            "0X, upper case": "D: 0X" + value.upper(),
            "YAML |": "key:\n  d: |\n    " + value[:32] + "\n    " + value[32:],
            "YAML >-": "d: >-\n  " + value,
            "YAML |, 0x": "d: |\n  0x" + value,
            "YAML |, an indented xxd dump": "d: |\n" + "".join("  " + line + "\n" for line in dump_xxd(bytes.fromhex(value)).splitlines()),
            "privKey": "priv" + "Key: " + value,
            "priv_key": "priv_" + "key: " + value,
            "SEED": "SE" + "ED: " + value,
        }
        for name, text in refused.items():
            with self.subTest(label=name):
                self.assertIn("text.private-key-hex", fs_scan(text + "\n"))
        for text in ("Seed: " + value, "ID: " + value, "kid: " + value, "x: 0x" + value, "pub: |\n  " + value, "Modulus: " + value):
            with self.subTest(text=text[:12]):
                self.assertNotIn("text.private-key-hex", fs_scan(text + "\n"))


P_NAME = "pi" + "n"
P_UPPER = "PI" + "N"
P_PASS = "-" + "pass"
P_SOURCE = "pa" + "ss:"
# (path, text): a secret given as a value that 7b969ce6 passed.
ROUND_NINE_SECRETS = {
    "OpenSSL, a space after the colon inside quotes": ("conf/a.sh", f"openssl pkey {P_PASS}in '{P_SOURCE} abc123' -in key.pem\n"),
    "OpenSSL, a value with a space": ("conf/b.sh", f'openssl pkcs12 -export {P_PASS}out "{P_SOURCE}my secret"\n'),
    "OpenSSL, a line continuation": ("conf/c.sh", f"openssl pkcs12 -export {P_PASS}out \\\n    {P_SOURCE}Hk29dqLw\n"),
    "HSM PIN, a quoted value with a space": ("conf/d.env", f'HSM_{P_UPPER}="12 34"\n'),
    "PIN in code, a quoted value with a space": ("conf/e.py", f'session.login({P_NAME}="12 34")\n'),
    "compose environment map, unquoted": ("conf/compose.yml", f"services:\n  hsm:\n    environment:\n      SOFTHSM2_SO_{P_UPPER}: 12345678\n"),
    "compose environment map, quoted": ("conf/compose2.yml", f'services:\n  hsm:\n    environment:\n      SOFTHSM2_{P_UPPER}: "1234"\n'),
    "JSON": ("conf/f.json", f'{{"{P_NAME}": "1234", "slot": 0}}\n'),
    "JSON, unquoted number": ("conf/f2.json", f'{{"slot": 0, "{P_NAME}":1234}}\n'),
    "YAML, unquoted": ("conf/g.yml", f"token:\n  {P_NAME}: 1234\n"),
    "YAML, quoted": ("conf/h.yml", f'token:\n  {P_NAME}: "0000"\n'),
    "softhsm2-util": ("conf/i.sh", f"softhsm2-util --init-token --slot 0 --label issuer --{P_NAME} 4321 --so-{P_NAME} 87654321\n"),
    "softhsm2-util, SO PIN alone": ("conf/i2.sh", f"softhsm2-util --init-token --free --label issuer --so-{P_NAME} 87654321\n"),
    "pkcs11-tool": ("conf/j.sh", f"pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --{P_NAME} 4321 --list-objects\n"),
    "option with =": ("conf/k.sh", f"tool --{P_NAME}=4321\n"),
    "option, one hyphen": ("conf/k2.sh", f"tool -l -{P_NAME} 4321\n"),
    "option, argument list": ("conf/l.py", f'subprocess.run(["pkcs11-tool", "--login", "--{P_NAME}", "4321"])\n'),
    "option, a line continuation": ("conf/m.sh", f"pkcs11-tool --login --{P_NAME} \\\n    4321\n"),
    "camel case, =": ("conf/n.js", f"const opts = {{ userP{P_NAME[1:]}=1234 }}\n"),
    "camel case, :": ("conf/o.yml", f"soP{P_NAME[1:]}: 1234\n"),
    "camel case, upper": ("conf/o2.ts", f"userP{P_UPPER[1:]}: '9q8w7e6r',\n"),
    "suffix _code": ("conf/p.env", f"{P_NAME}_code=1234\n"),
    "suffix Code": ("conf/q.yml", f"{P_NAME}Code: 1234\n"),
    "user_pin": ("conf/r.ini", f"user_{P_NAME}=1234\n"),
    "so_pin": ("conf/s.yml", f"so_{P_NAME}: 1234\n"),
    # Round-9 review: a value that only starts like a template, a value
    # quoted after the source, and the --new-pin option.
    "a PIN starting with %": ("conf/t.py", f'session.login({P_NAME}="%1234")\n'),
    "a PIN starting with {": ("conf/u.py", f"session.login({P_NAME}='{{1234')\n"),
    "a PIN starting with {, closed": ("conf/u2.yml", f'{P_NAME}: "{{1234}}"\n'),
    "OpenSSL, the value quoted after the source": ("conf/v.sh", f'openssl pkcs12 -export {P_PASS}out {P_SOURCE}"Tr0ub4dor&3x" -out a.p12\n'),
    "OpenSSL, single-quoted after the source": ("conf/w.sh", f"openssl pkey {P_PASS}in {P_SOURCE}'changeit' -in k.pem\n"),
    "OpenSSL, single-quoted with a space": ("conf/w2.sh", f"openssl pkey {P_PASS}in {P_SOURCE}'abc def' -in k.pem\n"),
    "--new-pin": ("conf/x.sh", f"softhsm2-util --token issuer --new-{P_NAME} 4321\n"),
    # Round-10 review: values that only start like a template.
    "a format field then digits": ("conf/y.yml", f'{P_NAME}: "{{{P_NAME}}}1234"\n'),
    "a Windows variable then digits": ("conf/y2.yml", f"{P_NAME}: '%{P_UPPER}%9999'\n"),
    "percent digits percent": ("conf/y3.yml", f'{P_NAME}: "%1234%"\n'),
    "a printf key then digits": ("conf/y4.yml", f'{P_NAME}: "%({P_NAME})1234"\n'),
    "a single-quoted printf key then digits": ("conf/y5.py", f"login({P_NAME}='%(x)9999')\n"),
    # Round-11 review: a quoted "pass:" whose shell word goes on or that is
    # joined to a literal, and values shaped like templates but literal.
    "OpenSSL, a quoted source and a bare value": ("conf/z.sh", f'openssl pkcs12 -export {P_PASS}out "{P_SOURCE}"changeit -out a.p12\n'),
    "OpenSSL, a single-quoted source and a bare value": ("conf/z2.sh", f"openssl pkcs12 -export {P_PASS}out '{P_SOURCE}'Xk9vQ2mLp7 -out b.p12\n"),
    "OpenSSL, a quoted source and a quoted value": ("conf/z3.sh", f"openssl pkey {P_PASS}in \"{P_SOURCE}\"'changeit' -in k.pem\n"),
    "OpenSSL, a source joined to a literal": ("conf/z4.py", f'["{P_PASS}in", "{P_SOURCE}" + "4829"]\n'),
    "printf-looking digits": ("conf/za.yml", f'{P_NAME}: "%0123"\n{P_NAME}2: x\n'),
    "printf-looking, three digits": ("conf/zb.yml", f'{P_NAME}: "%123"\n'),
    "printf with a four-digit width": ("conf/zc.yml", f'{P_NAME}: "%1234d"\n'),
    "printf key of digits": ("conf/zd.yml", f'{P_NAME}: "%(1234)d"\n'),
    "Ruby interpolation of a literal": ("conf/ze.rb", f"{P_NAME} = \"#{{'1234'}}\"\n"),
    "Ruby interpolation of digits": ("conf/zf.yml", f'{P_NAME}: "#{{4829}}"\n'),
    "a two-digit field": ("conf/zg.yml", f'{P_NAME}: "{{12}}"\n'),
    "a format spec of digits": ("conf/zh.yml", f'{P_NAME}: "{{:1234}}"\n'),
    "a format spec of text": ("conf/zi.yml", f'{P_NAME}: "{{:s3cr3t-Pin}}"\n'),
}
# Round-12 review: more ways to join a quoted "pass:" to a literal, and
# template look-alikes that are literal.
_ROUND_TWELVE_PASS = (
    f'{P_PASS}in "{P_SOURCE}"\' s3cret\'',
    f'["{P_PASS}in", "{P_SOURCE}" + " s3cret"]',
    f'["{P_PASS}in", "{P_SOURCE}".concat("4829")]',
    f"[\"{P_PASS}in\", \"{P_SOURCE}\".concat('4829')]",
    f'{{"{P_PASS}in", "{P_SOURCE}" +\n        "4829"}}',
    f'"{P_PASS}in", "{P_SOURCE}"\n + "4829"',
    f'"{P_PASS}in", "{P_SOURCE}" + `4829`',
    f'"{P_PASS}in", "{P_SOURCE}" + 4829',
    f'{P_PASS}in "{P_SOURCE}"@dm1n',
    f'{P_PASS}in "{P_SOURCE}"-x123',
    f'{P_PASS}in "{P_SOURCE}"!x12',
    f'{P_PASS}in "{P_SOURCE}"/x12',
    f"{P_PASS}in \"{P_SOURCE}\"''changeit",
    f'{P_PASS}in "{P_SOURCE}"\\ changeit',
    f"{P_PASS}in \"{P_SOURCE}\"$'changeit'",
    f"{P_PASS}in {P_SOURCE}''changeit",
    f'{P_PASS}in {P_SOURCE}" s3cret"',
    f'"{P_PASS}in", "{P_SOURCE}" . "4829"',
    f'["{P_PASS}in", r"{P_SOURCE}4829"]',
    f'["{P_PASS}in", f"{P_SOURCE}4829"]',
    # Round 13: adjacent literals across blanks, every join operator, a
    # byte-string prefix, and shell words that go on after a quote.
    f'["{P_PASS}in", "{P_SOURCE}" "4829"]',
    f"args = (\"{P_PASS}in\", \"{P_SOURCE}\" 's3cret')",
    f'#define ARG "{P_PASS}in " "{P_SOURCE}" "4829"',
    f'{P_PASS}in "{P_SOURCE}" "s3cret"',
    f'"{P_PASS}in", "{P_SOURCE}" .. "4829"',
    f'"{P_PASS}in", "{P_SOURCE}" & "4829"',
    f'"{P_PASS}in", "{P_SOURCE}" || \'4829\'',
    f'"{P_PASS}in", "{P_SOURCE}" ~ "4829"',
    f'["{P_PASS}in", b"{P_SOURCE}4829"]',
    f'["{P_PASS}in", rb"{P_SOURCE}4829"]',
    f'{P_PASS}in "{P_SOURCE}"?x12',
    f'{P_PASS}in {P_SOURCE}`s3cret`',
    # Round 14: a { is literal outside an f-string, and doubled inside one;
    # literals joined across a tab.
    f'openssl pkcs12 {P_PASS}in {P_SOURCE}{{s3cret}} -in k.p12',
    f"openssl pkey {P_PASS}in '{P_SOURCE}{{S3cret!}}' -in public.pem",
    f'{P_PASS}in {P_SOURCE}"{{x}}"',
    f'["{P_PASS}in", "{P_SOURCE}" + "{{s3cret}}"]',
    f'["{P_PASS}in", "{P_SOURCE}{{s3cret}}"]',
    f'["{P_PASS}in", f"{P_SOURCE}{{{{S3cret!}}}}"]',
    f'["{P_PASS}in", "{P_SOURCE}"\t"4829"]',
    # Round 15: a { after a b or r prefix, or after a quoted source in the
    # shell, is literal.
    f'["{P_PASS}in", b"{P_SOURCE}{{s3cret}}"]',
    f'["{P_PASS}in", r"{P_SOURCE}{{s3cret}}"]',
    f'{P_PASS}in "{P_SOURCE}"{{s3cret}}',
    # Round 16: {} and {$ are variables only as a whole placeholder or PHP
    # variable.
    f"openssl pkey {P_PASS}in '{P_SOURCE}{{}}S3cret!' -in key.pem",
    f"openssl pkey {P_PASS}in '{P_SOURCE}{{$S3cret!}}' -in key.pem",
    f'["{P_PASS}in", b"{P_SOURCE}{{$S3cret!}}"]',
    f'["{P_PASS}in", r"{P_SOURCE}{{$S3cret!}}"]',
    f"openssl pkey {P_PASS}in '{P_SOURCE}{{!S3cret}}' -in key.pem",
    f'{P_PASS}in {P_SOURCE}{{}}hunter2',
    f'["{P_PASS}in", "{P_SOURCE}" + "{{}}hunter2"]',
    f'{P_PASS}in {P_SOURCE}{{$3cret}}',
    # Round 17: a placeholder is a variable only where the value ends.
    f"openssl pkey {P_PASS}in '{P_SOURCE}{{}} S3cret!' -in key.pem",
    f"{P_PASS}in '{P_SOURCE}{{}}'S3cret!",
    f'{P_PASS}in {P_SOURCE}{{}}"S3cret"',
    f'{P_PASS}in "{P_SOURCE}{{}}"S3cret',
    f"{P_PASS}in '{P_SOURCE}{{$a}}S3cret!'",
    f"{P_PASS}in '{P_SOURCE}{{$a[x]}}S3cret!'",
    f"{P_PASS}in {P_SOURCE}{{$x[S3cret!]}}",
    f'"{P_PASS}in", "{P_SOURCE}{{$' + "a" * 65 + '}"',
    f'"{P_PASS}in", "{P_SOURCE}{{$a->b->c->d->e->f}}"',
    f'"{P_PASS}in", "{P_SOURCE}{{$a[' + "k" * 65 + ']}"',
    # Round 18: only PHP takes more interpolation after a placeholder, and
    # only real interpolation; a word joined after the closing quote; a
    # placeholder after a blank.
    f"openssl pkey {P_PASS}in {P_SOURCE}{{}}\\!S3cret -in k",
    f"{P_PASS}in '{P_SOURCE}{{}}{{S3cret!}}'",
    f"{P_PASS}in {P_SOURCE}{{}}\\S3cret!",
    f"{P_PASS}in {P_SOURCE}{{}}\\ S3cret!",
    f"{P_PASS}in {P_SOURCE}{{}}$'S3cret!'",
    f"{P_PASS}in '{P_SOURCE}{{}}$S3cret!'",
    f"{P_PASS}in '{P_SOURCE}{{}}\\S3cret!'",
    f"{P_PASS}in {P_SOURCE}{{}}{{S3cret!}}",
    f"{P_PASS}in '{P_SOURCE}{{}}'\"S3cret\"",
    f"{P_PASS}in '{P_SOURCE}{{}}'{{S3cret}}",
    f"{P_PASS}in '{P_SOURCE}{{}}'!S3cret",
    f"{P_PASS}in '{P_SOURCE}{{}}'\\ S3cret",
    f"{P_PASS}in '{P_SOURCE}{{}}'$'S3cret!'",
    f"{P_PASS}in '{P_SOURCE}{{}}'+S3cret",
    f'"{P_PASS}in", "{P_SOURCE}{{$pw}}\\S3cret"',
    f'"{P_PASS}in", "{P_SOURCE}{{$a}}{{S3cret}}"',
    f"{P_PASS}in '{P_SOURCE}  {{}} S3cret!'",
    f"{P_PASS}in \"{P_SOURCE}\"'{{}} S3cret!'",
    f'"{P_PASS}in", "{P_SOURCE}{{$a->' + "b" * 65 + '}"',
    # Round 19: escapes and joins after a PHP variable, quoted and unquoted.
    f'"{P_PASS}in", "{P_SOURCE}{{$pw}}\\sS3cret"',
    f'$c = "openssl pkey {P_PASS}in {P_SOURCE}{{$pw}}\\S3cret";',
    f'$c = "openssl pkey {P_PASS}in {P_SOURCE}{{$a}}{{S3cret}}";',
    f'"{P_PASS}in", "{P_SOURCE}{{$a}}$ S3cret"',
    f'exec("openssl pkey {P_PASS}in \\"{P_SOURCE}{{}}\\"S3cret -in k");',
    f'exec("openssl pkey {P_PASS}in \\"{P_SOURCE}{{$a}}\\"{{S3cret}} -in k");',
    # Round 20: still inside the enclosing string, punctuation after the
    # escaped closing quote joins the word; the escaped quotes must match.
    f'cmd = "openssl pkey {P_PASS}in \\"{P_SOURCE}{{}}\\",S3cret -in k".format(pw)',
    f'exec("openssl pkey {P_PASS}in \\"{P_SOURCE}{{}}\\"]S3cret -in k");',
    f'exec("openssl pkey {P_PASS}in \\"{P_SOURCE}{{$pw}}\\".S3cret -in k");',
    f'exec("openssl pkey {P_PASS}in \\"{P_SOURCE}{{}}\\"}}S3cret -in k");',
    f'exec("openssl pkey {P_PASS}in \\"{P_SOURCE}{{}}\\"[S3cret -in k");',
    f'exec("openssl pkey {P_PASS}in \\"{P_SOURCE}{{}}\\\' S3cret -in k\\"")',
    f"{P_PASS}in '{P_SOURCE}{{}}'\" S3cret\"",
    f"{P_PASS}in '{P_SOURCE}{{}}'\"\"S3cret",
)
_ROUND_TWELVE_PIN = ('"{:.1234}"', '"#{opts[:pin] || 123456}"', '"{10}"', '"#{x(1234)}"', '"#{opts.fetch(:pin, 123456)}"')
for _index, _text in enumerate(_ROUND_TWELVE_PASS):
    ROUND_NINE_SECRETS[f"round 12, OpenSSL {_index}"] = (f"conf/r12-pass-{_index}.txt", _text + "\n")
for _index, _text in enumerate(_ROUND_TWELVE_PIN):
    ROUND_NINE_SECRETS[f"round 12, PIN {_index}"] = (f"conf/r12-pin-{_index}.txt", f"{P_NAME} = {_text}\n")

# Text that names a PIN without a literal value, or names something else.
ROUND_NINE_CLEAN = {
    "prose": f"Enter the {P_UPPER} at the prompt; the versions are {P_NAME}ned; a spinning wheel; {P_NAME} the SHA.\n",
    "variable references": f"{P_NAME}=$PIN\n{P_NAME}: ${{HSM_PIN}}\ntool --{P_NAME} \"$PIN\"\ntool --{P_NAME} $PIN\n{P_NAME}: \"%PIN%\"\n{P_NAME}: \"{{{{ .Values.{P_NAME} }}}}\"\n",
    "placeholders and words": f"tool --{P_NAME} <{P_NAME}>\ntool --{P_NAME} {P_UPPER}\n{P_UPPER}: required\n{P_NAME}: str\n",
    "YAML scalars": f"{P_NAME}ned: true\n{P_NAME}: false\n{P_NAME}: null\n{P_NAME}:\n{P_NAME}: ~\nis{P_NAME.title()}ned: true\nhas{P_NAME.title()}: true\n",
    "other names": f"MIN_{P_UPPER}_LENGTH: 6\n{P_NAME}_length: 6\n{P_NAME}Count: 3\n{P_NAME}_retries=3\n{P_NAME}://host1234\n{P_NAME} := 1234\n",
    "hyphenated words": f"a 40-{P_NAME} 2x20 header, a hair-{P_NAME} 1234\n",
    "a quoted value that is prose's closing quote": f'"{P_NAME}=" is read with its value; "{P_NAME}:" too\n',
    "workflow pins": "steps:\n  - uses: actions/checkout@" + "8e5e7e5ab8b370d6c329ec480221332ada57f0ab" + " # v3.5.2\n",
    "lockfiles": f'"node_modules/{P_NAME}kie": {{\n  "version": "2.0.4",\n  "integrity": "sha512-{b64(hashlib.sha512(b"x").digest())}"\n}}\n'
    f'name = "{P_NAME}-project"\nversion = "1.1.3"\nchecksum = "{hashlib.sha256(b"y").hexdigest()}"\n'
    f'{P_NAME}-utils@^0.1.0:\n  version "0.1.0"\n'
    f"github.com/example/{P_NAME} v1.2.3 h1:{b64(hashlib.sha256(b'z').digest())}\n",
    "OpenSSL without a value": f"openssl pkey {P_PASS}in '{P_SOURCE}   ' && openssl pkey {P_PASS}in {P_SOURCE} abc && openssl pkey {P_PASS}in '{P_SOURCE} $K'\n",
    "OpenSSL, a variable quoted after the source": f'openssl pkey {P_PASS}in {P_SOURCE}"$K" && openssl pkey {P_PASS}out {P_SOURCE}"${{K}}" && openssl pkey {P_PASS}in {P_SOURCE}""\n',
    "format strings and code": f'{P_NAME} = "%04d" % n\n{P_NAME} = "%06d" % random.randrange(10**6)\n{P_NAME} = "{{:04d}}".format(n)\n'
    f'{P_NAME} = "{{0:06d}}".format(n)\n{P_NAME}="%({P_NAME})i" % c\n{P_NAME}: "%-6s"\n{P_NAME} = "{{{P_NAME}:04d}}".format({P_NAME}=read())\n'
    f'{P_NAME} = "{{config[{P_NAME}]}}".format(config=config)\n{P_NAME} = "%({P_NAME})04d" % config\n{P_NAME} = "#{{x}}"\n'
    f"{P_NAME}: '{{{{ x }}}}'\n{P_NAME}: \"%{P_NAME}%\"\n{P_NAME}: '%hsm_{P_NAME}%'\n{P_NAME}: \"{{{P_NAME}!r}}\"\n",
    "OpenSSL secret built by concatenation": f'["{P_PASS}in", "{P_SOURCE}"+pw]\nsubprocess.run(["openssl", "pkey", "{P_PASS}in", "{P_SOURCE}"+pw])\n'
    f"['{P_PASS}in', '{P_SOURCE}'.concat(pw)]\n"
    f'openssl pkey {P_PASS}in "{P_SOURCE}"$PW && openssl pkey {P_PASS}in "{P_SOURCE}"${{PW}}\n'
    f'["{P_PASS}in", "{P_SOURCE}" + pw]\n["{P_PASS}in", "{P_SOURCE}".concat(pw)]\n["{P_PASS}in", "{P_SOURCE}"]\n["{P_PASS}in", "{P_SOURCE}", x]\n',
    "round 12, OpenSSL without a literal": f'["{P_PASS}in", "{P_SOURCE}", "-in"]\nopenssl pkey {P_PASS}in "{P_SOURCE}" "-in" public.pem\n'
    f'["{P_PASS}in", "{P_SOURCE}".encode() + pw]\n"{P_PASS}in", "{P_SOURCE}".$pw\n["{P_PASS}in", "{P_SOURCE}" + ""]\n'
    f"{P_PASS}in \"{P_SOURCE}\"'' -in k\n{P_PASS}in {P_SOURCE}\"\" -in k\n{P_PASS}in \"{P_SOURCE}\" && x\n{P_PASS}in \"{P_SOURCE}\" &> log\n"
    # Round 13: f-strings, a shell line continuation, an argument starting $.
    f'["{P_PASS}in", f"{P_SOURCE}{{pw}}"]\n["{P_PASS}in", f\'{P_SOURCE}{{self.pw}}\']\n["{P_PASS}in", rf"{P_SOURCE}{{pw}}"]\n["{P_PASS}in", f"{P_SOURCE}{{pw!s}}"]\n'
    f'openssl pkey {P_PASS}in "{P_SOURCE}"\\\n"$PW" -in public.pem\nopenssl pkey {P_PASS}in "{P_SOURCE}" \\\n  "$PW"\nopenssl pkey {P_PASS}in "{P_SOURCE}" "$PW"\n'
    f'openssl pkey {P_PASS}in "{P_SOURCE}"\\\r\n"$PW" -in public.pem\r\n'
    # Round 15: every f-string prefix, PHP interpolation, a format placeholder.
    f'["{P_PASS}in", fr"{P_SOURCE}{{pw}}"]\n["{P_PASS}in", F"{P_SOURCE}{{pw!s}}"]\n["{P_PASS}in", FR"{P_SOURCE}{{pw}}"]\n["{P_PASS}in", RF"{P_SOURCE}{{pw}}"]\n'
    f'$args = ["openssl", "pkey", "{P_PASS}in", "{P_SOURCE}{{$pw}}", "-in", "key.pem"];\n["{P_PASS}in", "{P_SOURCE}{{}}".format(pw)]\n'
    f'$a = "{P_PASS}in {P_SOURCE}{{$this->pw}} -in k";\n$a = "{P_PASS}in {P_SOURCE}{{$cfg[\'pw\']}} -in k";\nxargs -I{{}} openssl pkey {P_PASS}in {P_SOURCE}{{}} -in k\n'
    # Round 17: a placeholder that ends the value, by a quote, an operator,
    # more interpolation or the end of the text; the PHP shapes' bounds.
    f"['{P_PASS}in', '{P_SOURCE}{{}}'.format(pw)]\nxargs -I{{}} sh -c 'openssl pkey {P_PASS}in {P_SOURCE}{{}}; echo'\n"
    f"{P_PASS}in {P_SOURCE}{{}}&&x\n$(openssl pkey {P_PASS}in {P_SOURCE}{{}})\n{P_PASS}in {P_SOURCE}{{}}|cat\n{P_PASS}in {P_SOURCE}{{}}>out\n"
    f'$a = "{P_PASS}in {P_SOURCE}{{$a->b->c}} -in k";\n$a = "{P_PASS}in {P_SOURCE}{{$pw}}\\n";\n$a = "{P_PASS}in {P_SOURCE}{{$a}}{{$b}}";\n'
    f'$a = ["{P_PASS}in", "{P_SOURCE}{{$' + "a" * 64 + '}"];\n$a = ["' + P_PASS + f'in", "{P_SOURCE}{{$a->b->c->d->e}}"];\n'
    f'$a = ["{P_PASS}in", "{P_SOURCE}{{$a[' + "k" * 64 + ']}"];\n',
    "round 17, a placeholder at the end of the file": f"xargs -I{{}} openssl pkey {P_PASS}in {P_SOURCE}{{}}",
    # Round 18: a PHP variable as a quoted argument followed by an escape or
    # more interpolation (the unescaped view turns \n into a line break),
    # every index shape, the step-name bound, a placeholder ending an
    # enclosing string.
    "round 18, PHP arguments": f'$a = ["{P_PASS}in", "{P_SOURCE}{{$pw}}\\n"];\n$a = ["{P_PASS}in", "{P_SOURCE}{{$pw}}\\r\\n"];\n'
    f'$a = ["{P_PASS}in", "{P_SOURCE}{{$a}}{{$b}}"];\n$a = ["{P_PASS}in", "{P_SOURCE}{{$a["k"]}}"];\n$a = ["{P_PASS}in", "{P_SOURCE}{{$a[$i]}}"];\n'
    f'$a = ["{P_PASS}in", "{P_SOURCE}{{$a[-1]}}"];\n$a = ["{P_PASS}in", "{P_SOURCE}{{$a->' + "b" * 64 + '}"];\n'
    f'sh -c "openssl pkey {P_PASS}in {P_SOURCE}{{}}"\n'
    # Round 19: a source in escaped quotes inside an enclosing string, and
    # a PHP variable followed by another.
    f'exec("openssl pkey {P_PASS}in \\"{P_SOURCE}{{$pw}}\\" -in k");\n'
    f'cmd = "openssl pkey {P_PASS}in \\"{P_SOURCE}{{}}\\" -in k".format(pw)\n'
    f'xargs -I{{}} sh -c "openssl pkey {P_PASS}in \\"{P_SOURCE}{{}}\\" -in k"\n'
    f'$a = ["{P_PASS}in", "{P_SOURCE}{{$pw}}$next"];\n$a = ["{P_PASS}in", "{P_SOURCE}{{$a}}$b"];\n'
    # Round 20: escaped single quotes, and an escaped source that is the
    # last argument or followed by an escape or an operator.
    f"cmd = 'openssl pkey {P_PASS}in \\'{P_SOURCE}{{}}\\' -in k'.format(pw)\n"
    f'exec("openssl pkcs12 -in k.p12 {P_PASS}in \\"{P_SOURCE}{{$pw}}\\"");\ncmd = "x {P_PASS}in \\"{P_SOURCE}{{}}\\"".format(pw)\n'
    f'exec("x {P_PASS}in \\"{P_SOURCE}{{$pw}}\\"\\n");\nexec("x {P_PASS}in \\"{P_SOURCE}{{$pw}}\\"; echo");\n',
    "round 12, format shapes": f'{P_NAME} = "#{{read_{P_NAME}()}}"\n{P_NAME} = "#{{read_{P_NAME}(slot)}}"\n{P_NAME} = "#{{x(:sym)}}"\n{P_NAME} = "#{{x(@{P_NAME})}}"\n{P_NAME} = "#{{opts[:{P_NAME}]}}"\n{P_NAME} = "{{10:04d}}".format(*v)\n'
    f'{P_NAME} = "{{0.attr}}".format(o)\n{P_NAME} = "{{:+05d}}".format(n)\n{P_NAME} = "{{:*^8}}".format(n)\n{P_NAME} = "{{:#x}}".format(n)\n'
    f'{P_NAME} = "{{:,}}".format(n)\n{P_NAME} = "{{:.2f}}".format(n)\n{P_NAME} = "{{:_d}}".format(n)\n{P_NAME} = "{{10[{P_NAME}]}}".format(*v)\n',
    "more format shapes": f'{P_NAME} = "%.4d" % n\n{P_NAME} = "%+05d" % n\n{P_NAME} = "%#06x" % n\n{P_NAME} = "%8.2f" % n\n'
    f'{P_NAME} = "{{0!s}}".format(n)\n{P_NAME} = "{{cfg[a][{P_NAME}]}}".format(cfg=c)\n{P_NAME} = "{{:>6}}".format(n)\n{P_NAME} = "#{{@{P_NAME}}}"\n',
    "whole templates": f'{P_NAME}: "%(pin)s"\n{P_NAME}: "{{{P_NAME}}}"\n{P_NAME}: "%{{{P_NAME}}}"\n{P_NAME}: "{{% raw %}}"\n{P_NAME}: \'%HSM_PIN%\'\n{P_NAME}: "{{config.{P_NAME}}}"\n',
}


class RoundNineSecretFormTests(ScanCase):  # BLOCKING 2 and 3
    def test_secrets_given_as_values_are_refused(self):
        for name, (rel, text) in ROUND_NINE_SECRETS.items():
            self.write(rel, text)
        result, findings = self.run_scan("--tree", str(self.root))
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        for name, (rel, text) in ROUND_NINE_SECRETS.items():
            with self.subTest(form=name):
                self.assertIn("text.secret-word", self.rules_for(findings, rel))

    def test_pins_without_a_literal_value_pass(self):
        for name, text in ROUND_NINE_CLEAN.items():
            self.write(f"conf/clean-{slug(name)}.txt", text)
        for name, text in CLEAN_FORMS.items():  # round 8's
            self.write(f"conf/clean-8-{slug(name)}.txt", text)
        for workflow in (REPO_ROOT / ".github" / "workflows").glob("*.yml"):
            self.write(f"workflows/{workflow.name}", workflow.read_bytes())
        self.write("README.md", (REPO_ROOT / "README.md").read_bytes())
        self.assert_clean()

    def test_adjacent_literals_across_line_continuations_are_joined(self):  # follow-up
        value = b64(ed25519_pkcs8())
        parts = wrap(value, 16, "\n").split("\n")
        text = "K = " + " \\\n    ".join(f'"{part}"' for part in parts) + "\n"
        self.assertIn("bin.pkcs8-private-key", fs_scan(text))


class IgnoredFileTests(GitCase):  # BLOCKING 5: __pycache__ in a working-copy scan
    SECRET = (STORE_WORD + "=Hk29dqLw\n").encode()

    def test_untracked_ignored_files_are_skipped_outside_site(self):
        repo = self.make_repo("work")
        (repo / ".gitignore").write_text("__pycache__/\n*.py[cod]\n.venv/\n*.local\n")
        for rel in ("tests/__pycache__/test_x.cpython-312.pyc", "tools/x.pyc", ".venv/lib/site.py", "notes.local"):
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.SECRET)
        os.symlink("/etc/hosts", repo / ".venv" / "python")  # a virtualenv's links are ignored with it
        (repo / "tests" / "test_x.py").write_text("x = 1\n")
        # Still scanned: an untracked file git does not ignore, a file that
        # matches the rules but is tracked (added by force), and site/,
        # which Pages uploads as a directory whatever git tracks.
        (repo / "draft.txt").write_bytes(self.SECRET)
        (repo / "forced.pyc").write_bytes(b"")
        self.git("add", "-f", "forced.pyc", cwd=repo)
        self.git("commit", "-q", "--no-verify", "-m", "tracked despite the rule", cwd=repo)
        (repo / "forced.pyc").write_bytes(self.SECRET)
        (repo / "site" / "__pycache__").mkdir()
        (repo / "site" / "__pycache__" / "s.pyc").write_bytes(self.SECRET)
        result, findings = run_tool(cwd=repo)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertEqual({f["path"] for f in findings}, {"draft.txt", "forced.pyc", "site/__pycache__/s.pyc"}, findings)
        self.assertEqual(self.rules_for(findings, "site/__pycache__/s.pyc"), {"path.extension", "text.secret-word"})
        result, findings = run_tool("--tree", "tests", cwd=repo)
        self.assertEqual((result.returncode, findings), (0, []))
        # A directory named on the command line is scanned, ignored or not.
        result, findings = run_tool("--tree", "tests/__pycache__", cwd=repo)
        self.assertIn("text.secret-word", self.rules_for(findings, "tests/__pycache__/test_x.cpython-312.pyc"))

    def test_outside_git_every_file_is_scanned(self):
        self.write(".gitignore", "__pycache__/\n")
        self.write("tests/__pycache__/t.pyc", self.SECRET)
        self.assert_rule("tests/__pycache__/t.pyc", "text.secret-word")


class RoundNineBoundsTests(unittest.TestCase):  # 1 to 3: the new patterns stay linear, and big inputs finish
    assert_fast = RoundEightBoundsTests.assert_fast

    def test_the_new_value_forms_are_linear(self):
        p, cap = "pi" + "n", "P" + "in"
        values = [p + ":" * 200_000, p + ": " + " " * 400_000 + "1", f'"{p}": "' * 100_000, f"--{p} " * 100_000, f"-{p}" + " " * 400_000 + "1",
                  f"user{cap}=" * 100_000, f"{cap}:" * 100_000, "a" + cap * 100_000, f'{p}="' + "1 " * 200_000, f"{p}='1" + " " * 400_000,
                  f"--{p} \\\n" * 100_000, f"{p}_code=" * 100_000, f"-pass" + "in '" + ("pa" + "ss: ") * 100_000,
                  "pa" + "ss:" + " " * 400_000, f'"--{p}", ' * 100_000, f"{p}: |" + " " * 400_000,
                  # Round 12: the joins after a quoted source.
                  "-pass" + 'in "' + "pa" + 'ss:"' + " " * 400_000 + "+", ("-pass" + 'in "' + "pa" + 'ss:" + ') * 50_000,
                  ("-pass" + 'in "' + "pa" + 'ss:"' + "'" * 3) * 50_000, "-pass" + 'in "' + "pa" + 'ss:"' + "\n" * 400_000 + "."]
        for form, detail in leakscan._SECRET_VALUE_FORMS:
            self.assert_fast(re.compile(form).finditer, values)
        labels = ["d: |" + " " * 400_000 + "ab", ("d: 0x" + "ab" * 27 + "\n") * 20_000, "d: " + "0x" * 200_000]
        self.assert_fast(lambda text: [leakscan.labelled_private_hex(text)], labels)
        self.assert_fast(leakscan._JOINED_LITERALS.finditer, ['"ab" \\\n' * 100_000 + "x", '"ab"' + "\\\n" * 200_000 + "x"])

    def test_dumps_with_hex_gutters_are_linear(self):
        line_blocks = RoundEightBoundsTests.line_blocks(self, leakscan.HEX_DUMP, leakscan.HEX_DUMP_AFTER_LF)
        rows = lambda text: [leakscan._DUMP_LINE_GROUPS.match(line) for line in text.split("\n")]
        dumps = [dump_xxd(b"a" * 400_000), dump_xxd(b"abcdef0123456789" * 25_000, 1), dump_xxd(b"a" * 400_000, cols=8)[:-1] + "\n" + "0" * 8 + ": 61",
                 # Round-9 review: a last row of many two-space splits (a copy
                 # of the rest per split was quadratic).
                 "00000000  6161  aa\n00000002  6161  aa\n00000004" + "  aa" * 200_000,
                 "00000000: " + "6161 " * 8 + " aaaaaaaaaaaaaaaa\n00000010: " + "6161 " * 8 + " aaaaaaaaaaaaaaaa\n00000020: " + "6161  " * 130_000]
        self.assert_fast(lambda text: [leakscan._gutter_rows(rows(block)) for _, block in line_blocks(text)], dumps)

    def test_a_large_dump_with_a_hex_gutter_is_scanned_within_the_budget(self):
        data = bytes(random.Random(11).choice(b"0123456789abcdef") for _ in range(1 << 19))
        started = time.perf_counter()
        findings = leakscan.scan_file("notes/big.txt", dump_xxd(data).encode())
        self.assertLess(time.perf_counter() - started, 45.0)
        self.assertEqual({finding.rule for finding in findings} - {"scan.limit"}, set())


def round_nine_payloads(fx):
    """One payload per blocking finding of round 9: (path, bytes, the rule
    that refuses it)."""
    key = hex_letter_key().private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return {
        "1, xxd with a gutter of hex letters": ("notes/key.hex", dump_xxd(key).encode(), "bin.pkcs8-private-key"),
        "2, OpenSSL value with a space": ROUND_NINE_SECRETS["OpenSSL, a space after the colon inside quotes"][:1]
        + (ROUND_NINE_SECRETS["OpenSSL, a space after the colon inside quotes"][1].encode(), "text.secret-word"),
        "2, quoted PIN with a space": ("conf/hsm.env", ROUND_NINE_SECRETS["HSM PIN, a quoted value with a space"][1].encode(), "text.secret-word"),
        "3, compose PIN": ("conf/compose.yml", ROUND_NINE_SECRETS["compose environment map, unquoted"][1].encode(), "text.secret-word"),
        "3, JSON PIN": ("conf/hsm.json", ROUND_NINE_SECRETS["JSON"][1].encode(), "text.secret-word"),
        "3, softhsm2-util": ("conf/init.sh", ROUND_NINE_SECRETS["softhsm2-util"][1].encode(), "text.secret-word"),
    }


class RoundNineRealGitleaksTest(GitCase):  # 1 to 3 with the pinned gitleaks
    """gitleaks 8.30.1 has no rule for any round-9 payload; the pre-push
    hook refuses each through leakscan, with the real gitleaks in the same
    run."""

    def setUp(self):
        super().setUp()
        self.binary = os.environ.get("LEAKSCAN_TEST_GITLEAKS")
        if not self.binary:
            self.skipTest("LEAKSCAN_TEST_GITLEAKS is not set")
        self.env["GITLEAKS"] = self.binary

    def test_the_hook_refuses_what_gitleaks_alone_passes(self):
        for index, (name, (rel, data, rule)) in enumerate(round_nine_payloads(self.fx).items()):
            with self.subTest(payload=name):
                repo = HookTests.make_hooked_repo(self, f"hooked-{index}")
                remote = self.root / f"remote-{index}.git"
                self.git("init", "-q", "--bare", str(remote), cwd=self.root)
                self.git("remote", "add", "origin", str(remote), cwd=repo)
                self.git("push", "-q", "origin", "main", cwd=repo)
                self.commit_file(repo, rel, data, "payload")
                alone = subprocess.run(
                    [self.binary, "git", "--no-banner", "--redact", f"--log-opts={self.head(repo)}", str(repo)],
                    env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                )
                self.assertEqual(alone.returncode, 0, (alone.stdout + alone.stderr).decode())
                refused = self.git("push", "-q", "origin", "main", cwd=repo, check=False)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(rule.encode(), refused.stdout + refused.stderr)


class RoundNineReadmeTests(unittest.TestCase):  # BLOCKING 5: the README says what the code does
    readme = (REPO_ROOT / "README.md").read_text()
    flat = re.sub(r"\s+", " ", readme)

    def test_the_round_nine_decision_is_recorded(self):
        self.assertIn("**D-S01-17 —", self.readme)

    def test_ignored_files_are_described_as_the_code_treats_them(self):
        self.assertNotIn("does not exempt a file from the guard", self.flat)
        self.assertIn("untracked file git ignores", self.flat)

    def test_the_pin_forms_are_described_as_the_code_reads_them(self):
        row = next(line for line in self.readme.splitlines() if line.lstrip().startswith("| `text.secret-word`"))
        for needle in ("`:`", "camel case", "`--so-pin`", "spaces", "no digit"):
            self.assertIn(needle, row)

    def test_the_limits_name_the_gaps_left_open(self):
        limits = re.sub(r"\s+", " ", RoundSixReadmeTests.section(self, "### Limits"))
        for needle in ("xxd -e", "od -b", "`*`", "`#` comment lines", "PIN with no digit", "leading space"):
            self.assertIn(needle, limits)

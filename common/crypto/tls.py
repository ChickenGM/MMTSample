"""Lab Root CA / TLS certificate generator and SPKI certificate pinning (F5)."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def spki_pin_from_cert_der(cert_der: bytes) -> str:
    """Compute SHA-256 Base64 SPKI pin ('sha256/<b64>') from DER-encoded certificate."""
    cert = x509.load_der_x509_certificate(cert_der)
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(spki_der).digest()
    return "sha256/" + base64.b64encode(digest).decode("ascii")


def spki_pin_from_pem(cert_pem: bytes) -> str:
    """Compute SPKI pin from PEM certificate bytes."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    return spki_pin_from_cert_der(cert.public_bytes(serialization.Encoding.DER))


def verify_pinned_spki(cert_der: bytes, allowed_pins: list[str]) -> bool:
    """Return True if the certificate's SPKI matches any pin in allowed_pins."""
    if not allowed_pins:
        return True
    actual = spki_pin_from_cert_der(cert_der)
    return actual in set(allowed_pins)


def generate_lab_ca_and_server_cert(
    out_dir: Path,
    hostnames: list[str] | None = None,
    ips: list[str] | None = None,
) -> dict[str, str]:
    """Generate self-signed Lab Root CA and server TLS certificate + SPKI pins."""
    out_dir.mkdir(parents=True, exist_ok=True)
    hostnames = hostnames or ["localhost", "ogk-server.local"]
    ips = ips or ["127.0.0.1", "::1"]
    now = dt.datetime.now(dt.timezone.utc)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, "OpenGuard Kids Lab Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, hostnames[0]),
        ]
    )
    san_entries: list[x509.GeneralName] = [x509.DNSName(h) for h in hostnames]
    san_entries.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips)
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    srv_pem = srv_cert.public_bytes(serialization.Encoding.PEM)
    srv_key_pem = srv_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (out_dir / "ca.crt").write_bytes(ca_pem)
    (out_dir / "server.crt").write_bytes(srv_pem)
    (out_dir / "server.key").write_bytes(srv_key_pem)

    return {
        "ca_cert_path": str(out_dir / "ca.crt"),
        "server_cert_path": str(out_dir / "server.crt"),
        "server_key_path": str(out_dir / "server.key"),
        "ca_pin": spki_pin_from_pem(ca_pem),
        "server_pin": spki_pin_from_pem(srv_pem),
    }


def make_pinned_ssl_context(ca_cert_path: str | None, allowed_pins: list[str] | None = None) -> ssl.SSLContext:
    """Create TLS 1.2+ SSLContext; callers verify peer cert via verify_pinned_spki on handshake."""
    ctx = ssl.create_default_context(cafile=ca_cert_path)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx

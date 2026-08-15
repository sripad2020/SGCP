"""
examples/generate_certs.py
==========================
Generate self-signed X.509 certificates for SGCP demo use.

Run this script ONCE to create:
    certs/ca.crt          ← Certificate Authority
    certs/server.crt      ← Server certificate (signed by CA)
    certs/server.key      ← Server private key
    certs/client.crt      ← Client certificate (signed by CA)
    certs/client.key      ← Client private key

Both the server and client need their own certs PLUS the CA cert.
Share ca.crt, server.crt, client.crt with the other machine.
Keep *.key files PRIVATE — never share them.

Usage:
    python examples/generate_certs.py
"""

import datetime
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend

CERTS_DIR = os.path.join(os.path.dirname(__file__), "..", "certs")


def make_key():
    return ec.generate_private_key(ec.SECP256R1(), default_backend())


def save_cert(cert, path):
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  ✓ {path}")


def save_key(key, path):
    with open(path, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    print(f"  ✓ {path}")


def main():
    os.makedirs(CERTS_DIR, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    validity = datetime.timedelta(days=365)

    # ── CA ──────────────────────────────────────────────────────────────────
    print("\n[1/3] Generating Certificate Authority (CA)…")
    ca_key = make_key()
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "SGCP-Demo-CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SGCP"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + validity)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    save_cert(ca_cert, os.path.join(CERTS_DIR, "ca.crt"))
    save_key(ca_key,   os.path.join(CERTS_DIR, "ca.key"))

    # ── Server certificate ───────────────────────────────────────────────────
    print("\n[2/3] Generating Server certificate…")
    srv_key  = make_key()
    srv_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "sgcp-server-device-001"),
    ])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + validity)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("sgcp-server-device-001")]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    save_cert(srv_cert, os.path.join(CERTS_DIR, "server.crt"))
    save_key(srv_key,   os.path.join(CERTS_DIR, "server.key"))

    # ── Client certificate ───────────────────────────────────────────────────
    print("\n[3/3] Generating Client certificate…")
    cli_key  = make_key()
    cli_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "sgcp-client-device-001"),
    ])
    cli_cert = (
        x509.CertificateBuilder()
        .subject_name(cli_name)
        .issuer_name(ca_name)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + validity)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("sgcp-client-device-001")]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    save_cert(cli_cert, os.path.join(CERTS_DIR, "client.crt"))
    save_key(cli_key,   os.path.join(CERTS_DIR, "client.key"))

    print(f"""
╔══════════════════════════════════════════════════════╗
║  Certificates generated in: {CERTS_DIR:<22}  ║
╠══════════════════════════════════════════════════════╣
║  Share with BOTH machines:                           ║
║    certs/ca.crt     ← trust anchor                  ║
║    certs/server.crt ← server's identity cert        ║
║    certs/client.crt ← client's identity cert        ║
║                                                      ║
║  Keep PRIVATE (never share across machines):         ║
║    certs/server.key                                  ║
║    certs/client.key                                  ║
╚══════════════════════════════════════════════════════╝
""")


if __name__ == "__main__":
    main()

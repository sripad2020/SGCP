"""
sgcp/x509_integration.py
========================
X.509 certificate operations for SGCP authentication.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §4.1  Role of X.509 in SGCP
  §4.3  Certificate Requirements
  §4.4  OpenSSL Integration
  §4.5  SGCP Handshake with X.509 Certificate Flow
  §4.6  What X.509 Establishes vs. What SGCP Establishes

Responsibility boundary (§4.6):
  X.509 answers "who are you?"
  SGCP answers "what cryptographic state governs each byte of our session?"

This module handles ONLY the X.509 side:
  - Certificate loading (PEM / DER)
  - Certificate chain validation
  - Subject CN/SAN extraction  →  Device_ID
  - Certificate-hash computation  →  fed into Root Secret derivation (§8.1)
  - ECDSA / Ed25519 signature creation and verification (for handshake MACs)

After successful authentication, control passes entirely to SGCP state graph.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from cryptography.hazmat.primitives.asymmetric.ec import (
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
    ECDSA,
)
from cryptography.x509 import Certificate, load_pem_x509_certificate, load_der_x509_certificate
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.exceptions import InvalidSignature

from sgcp.exceptions import CertificateError, AuthenticationError


# ---------------------------------------------------------------------------
# Certificate loading (§4.4 OpenSSL equivalent: SSL_CTX_use_certificate_file)
# ---------------------------------------------------------------------------

def load_certificate_pem(pem_data: bytes) -> Certificate:
    """
    Load an X.509 certificate from PEM bytes.

    Equivalent to OpenSSL: SSL_CTX_use_certificate_file(..., SSL_FILETYPE_PEM)
    """
    try:
        return load_pem_x509_certificate(pem_data, default_backend())
    except Exception as exc:
        raise CertificateError(f"Failed to load PEM certificate: {exc}") from exc


def load_certificate_der(der_data: bytes) -> Certificate:
    """Load an X.509 certificate from DER bytes."""
    try:
        return load_der_x509_certificate(der_data, default_backend())
    except Exception as exc:
        raise CertificateError(f"Failed to load DER certificate: {exc}") from exc


def load_certificate_file(path: str | Path) -> Certificate:
    """
    Load an X.509 certificate from a file (auto-detects PEM vs DER).

    Equivalent to OpenSSL: SSL_CTX_use_certificate_file(ctx, path, ...)
    """
    data = Path(path).read_bytes()
    if data.startswith(b"-----"):
        return load_certificate_pem(data)
    return load_certificate_der(data)


def load_private_key_file(path: str | Path, password: Optional[bytes] = None):
    """
    Load a private key from a PEM file.

    Equivalent to OpenSSL: SSL_CTX_use_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM)
    """
    data = Path(path).read_bytes()
    try:
        return serialization.load_pem_private_key(data, password=password,
                                                  backend=default_backend())
    except Exception as exc:
        raise CertificateError(f"Failed to load private key: {exc}") from exc


# ---------------------------------------------------------------------------
# Certificate hash  (§4.3 / §8.1)
# ---------------------------------------------------------------------------

def compute_certificate_hash(cert: Certificate) -> bytes:
    """
    Certificate_Hash = SHA-256(DER-encoded certificate)

    This hash is used as an input to Root Secret derivation (§8.1),
    binding the session to the specific certificate exchanged.
    Prevents certificate substitution attacks.
    """
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).digest()


# ---------------------------------------------------------------------------
# Device_ID extraction  (§4.4 / §5.1)
# ---------------------------------------------------------------------------

def extract_device_id(cert: Certificate) -> str:
    """
    Extract the Device_ID from a certificate.

    Per §4.4:
      X509_NAME_get_text_by_NID(subj, NID_commonName, buf, sizeof(buf))

    Strategy:
      1. Try Subject Alternative Name (SAN) — preferred (§4.3)
      2. Fall back to Common Name (CN)

    Returns the first DNS SAN if present, otherwise the CN.
    """
    # 1. Try SANs
    try:
        san_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        dns_names = san_ext.value.get_values_for_type(x509.DNSName)
        if dns_names:
            return dns_names[0]
        uri_names = san_ext.value.get_values_for_type(x509.UniformResourceIdentifier)
        if uri_names:
            return uri_names[0]
    except x509.ExtensionNotFound:
        pass

    # 2. Fall back to CN
    try:
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if cn:
            return cn[0].value
    except Exception:
        pass

    raise CertificateError("Could not extract Device_ID: no SAN DNS name or CN found")


# ---------------------------------------------------------------------------
# Certificate validation  (§4.4 / §5.3)
# ---------------------------------------------------------------------------

def verify_certificate_chain(
    end_entity_cert: Certificate,
    ca_certs: list[Certificate],
    allow_self_signed: bool = False,
) -> None:
    """
    Verify that *end_entity_cert* is signed by one of the CAs in *ca_certs*.

    Equivalent to OpenSSL:
      SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, verify_callback)
      SSL_CTX_load_verify_locations(ctx, "ca-chain.crt", NULL)

    Per §4.3: Certificates MUST be signed by a CA trusted by the remote
    endpoint, or be mutually pre-configured as trusted.

    Per §5.3: The server validates the client certificate chain up to a
    trusted root.
    """
    from cryptography.x509 import ocsp  # noqa: F401 (import check)
    import datetime

    now = datetime.datetime.now(datetime.timezone.utc)

    # Validity window check
    if end_entity_cert.not_valid_before_utc > now:
        raise CertificateError("Certificate is not yet valid")
    if end_entity_cert.not_valid_after_utc < now:
        raise CertificateError("Certificate has expired")

    if allow_self_signed and not ca_certs:
        # Self-signed: verify it signs itself
        _verify_signature(end_entity_cert, end_entity_cert)
        return

    # Attempt chain validation against provided CAs
    for ca_cert in ca_certs:
        try:
            _verify_signature(end_entity_cert, ca_cert)
            return  # Chain valid
        except (InvalidSignature, Exception):
            continue

    raise CertificateError(
        "Certificate chain validation failed: no trusted CA signed the certificate"
    )


def _verify_signature(cert: Certificate, issuer_cert: Certificate) -> None:
    """Verify that *cert* is signed by *issuer_cert*'s public key."""
    pub_key = issuer_cert.public_key()
    if isinstance(pub_key, EllipticCurvePublicKey):
        pub_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ECDSA(hashes.SHA256()),
        )
    elif isinstance(pub_key, ed25519.Ed25519PublicKey):
        pub_key.verify(cert.signature, cert.tbs_certificate_bytes)
    else:
        # RSA (fallback)
        pub_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )


# ---------------------------------------------------------------------------
# Signature operations  (§5.3 challenge-response)
# ---------------------------------------------------------------------------

def sign_message(private_key, message: bytes) -> bytes:
    """
    Sign *message* with *private_key*.

    Used for:
      ServerHello_Signature = Sign(Server_Private_Key, H("SGCP_SHELLO" || ...))
      Challenge_Response    = Sign(Client_Private_Key, H("SGCP_CHALLENGE" || ...))
    """
    if isinstance(private_key, EllipticCurvePrivateKey):
        return private_key.sign(message, ECDSA(hashes.SHA256()))
    elif isinstance(private_key, ed25519.Ed25519PrivateKey):
        return private_key.sign(message)
    else:
        # RSA fallback
        return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())


def verify_signature(cert: Certificate, message: bytes, signature: bytes) -> None:
    """
    Verify *signature* over *message* using the public key in *cert*.

    Raises AuthenticationError if verification fails.
    """
    pub_key = cert.public_key()
    try:
        if isinstance(pub_key, EllipticCurvePublicKey):
            pub_key.verify(signature, message, ECDSA(hashes.SHA256()))
        elif isinstance(pub_key, ed25519.Ed25519PublicKey):
            pub_key.verify(signature, message)
        else:
            pub_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise AuthenticationError("Signature verification failed") from exc


# ---------------------------------------------------------------------------
# Convenience: load cert + key from file paths
# ---------------------------------------------------------------------------

class CertificateCredential:
    """
    Holds a certificate + private key pair.

    Attributes
    ----------
    cert         : X.509 Certificate
    private_key  : private key object
    device_id    : Device_ID extracted from the certificate
    cert_hash    : SHA-256 of DER certificate (for Root Secret binding)
    """

    def __init__(self, cert: Certificate, private_key) -> None:
        self.cert        = cert
        self.private_key = private_key
        self.device_id   = extract_device_id(cert)
        self.cert_hash   = compute_certificate_hash(cert)

    @classmethod
    def from_files(
        cls,
        cert_path: str | Path,
        key_path:  str | Path,
        password:  Optional[bytes] = None,
    ) -> "CertificateCredential":
        """
        Load from certificate file and private-key file.

        Equivalent to:
          SSL_CTX_use_certificate_file(ctx, cert_path, SSL_FILETYPE_PEM)
          SSL_CTX_use_PrivateKey_file(ctx, key_path,  SSL_FILETYPE_PEM)
        """
        cert = load_certificate_file(cert_path)
        key  = load_private_key_file(key_path, password)
        return cls(cert, key)

    def sign(self, message: bytes) -> bytes:
        """Sign *message* with this credential's private key."""
        return sign_message(self.private_key, message)

    def cert_pem(self) -> bytes:
        """Return the certificate in PEM encoding (for wire transmission)."""
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def cert_der(self) -> bytes:
        """Return the certificate in DER encoding."""
        return self.cert.public_bytes(serialization.Encoding.DER)

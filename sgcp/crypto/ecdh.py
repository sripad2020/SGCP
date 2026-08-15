"""
sgcp/crypto/ecdh.py
===================
ECDH (X25519 / P-256) key generation and shared-secret derivation for SGCP.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.4  Phase 4 - Shared Secret Establishment
  §4.4  OpenSSL Integration (ECDH key generation)

Supported primitives:
  - X25519  [RFC7748]   (recommended, default)
  - P-256   ECDH        (classical fallback)
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ec import (
    ECDH,
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
    SECP256R1,
    generate_private_key as ec_generate_private_key,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    NoEncryption,
    PrivateFormat,
)
from cryptography.hazmat.backends import default_backend


# ---------------------------------------------------------------------------
# X25519
# ---------------------------------------------------------------------------

class X25519KeyPair:
    """An X25519 ephemeral key pair for SGCP DH exchange (§5.4)."""

    def __init__(self) -> None:
        self._private: X25519PrivateKey = X25519PrivateKey.generate()
        self._public: X25519PublicKey  = self._private.public_key()

    @property
    def public_bytes(self) -> bytes:
        """32-byte raw public key for wire transmission."""
        return self._public.public_bytes(Encoding.Raw, PublicFormat.Raw)

    def exchange(self, peer_public_bytes: bytes) -> bytes:
        """
        DH_Secret = X25519(self_private, peer_public)

        Per §5.4: The raw DH output MUST NOT be used directly as a traffic
        key. The caller is responsible for passing the result to derive_root_secret_*.
        """
        peer_key = X25519PublicKey.from_public_bytes(peer_public_bytes)
        return self._private.exchange(peer_key)

    def private_bytes(self) -> bytes:
        """Raw private key bytes (for secure storage — MUST NOT be transmitted)."""
        return self._private.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> "X25519KeyPair":
        obj = cls.__new__(cls)
        obj._private = X25519PrivateKey.from_private_bytes(raw)
        obj._public  = obj._private.public_key()
        return obj


# ---------------------------------------------------------------------------
# P-256
# ---------------------------------------------------------------------------

class P256KeyPair:
    """A P-256 ECDH ephemeral key pair for SGCP DH exchange (§5.4)."""

    def __init__(self) -> None:
        self._private: EllipticCurvePrivateKey = ec_generate_private_key(
            SECP256R1(), default_backend()
        )
        self._public: EllipticCurvePublicKey = self._private.public_key()

    @property
    def public_bytes(self) -> bytes:
        """65-byte uncompressed SEC1 public key."""
        return self._public.public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )

    def exchange(self, peer_public_bytes: bytes) -> bytes:
        """
        DH_Secret = ECDH(self_private, peer_public)
        """
        from cryptography.hazmat.primitives.asymmetric.ec import (
            EllipticCurvePublicKey as ECPub,
        )
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        peer_key = EllipticCurvePublicKey.from_encoded_point(
            SECP256R1(), peer_public_bytes
        )
        shared = self._private.exchange(ECDH(), peer_key)
        return shared


# ---------------------------------------------------------------------------
# Nonce generation
# ---------------------------------------------------------------------------

def generate_nonce(length: int = 32) -> bytes:
    """Generate a cryptographically random nonce."""
    import os
    return os.urandom(length)

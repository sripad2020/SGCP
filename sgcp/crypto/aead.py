"""
sgcp/crypto/aead.py
===================
AES-256-GCM AEAD encrypt/decrypt for SGCP packet protection.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.8  Phase 8 - Packet Creation  (steps 4 and 6)
  §5.9  Phase 9 - Receiver Processing  (step 8)
  §16.4 Deterministic State Security Rule

SECURITY CRITICAL:
  - Only ONE candidate key/state is ever tested per packet (§16.4).
  - If AEAD verification fails, the packet is SILENTLY DISCARDED — no
    oracle information is returned to the caller.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sgcp.constants import KEY_LENGTH, NONCE_LENGTH, TAG_LENGTH
from sgcp.exceptions import DecryptionError


def aead_encrypt(
    packet_key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes,
) -> tuple[bytes, bytes]:
    """
    AEAD-Encrypt(Packet_Key, Nonce, Plaintext, AAD)

    Returns (ciphertext, tag) as separate byte strings.
    The AES-256-GCM implementation returns ciphertext+tag concatenated;
    this function splits them for the caller.

    Parameters
    ----------
    packet_key : 32-byte AES-256 key
    nonce      : 12-byte GCM nonce = Epoch || Sequence || Direction
    plaintext  : application plaintext bytes
    aad        : authenticated additional data (not encrypted)

    Returns
    -------
    (ciphertext, tag) — both as raw bytes
    """
    if len(packet_key) != KEY_LENGTH:
        raise ValueError(f"packet_key must be {KEY_LENGTH} bytes")
    if len(nonce) != NONCE_LENGTH:
        raise ValueError(f"nonce must be {NONCE_LENGTH} bytes")

    aesgcm = AESGCM(packet_key)
    ct_plus_tag = aesgcm.encrypt(nonce, plaintext, aad)
    ciphertext = ct_plus_tag[: len(ct_plus_tag) - TAG_LENGTH]
    tag        = ct_plus_tag[len(ct_plus_tag) - TAG_LENGTH :]
    return ciphertext, tag


def aead_decrypt(
    packet_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes,
) -> bytes:
    """
    AEAD-Decrypt(Packet_Key, Nonce, Ciphertext, Tag, AAD)

    Per §5.9 step 8 and §16.4:
    If verification fails, raises DecryptionError.  The caller MUST
    silently discard the packet — it MUST NOT attempt alternative keys.

    Parameters
    ----------
    packet_key : 32-byte AES-256 key
    nonce      : 12-byte GCM nonce
    ciphertext : encrypted bytes (without tag)
    tag        : 16-byte authentication tag
    aad        : authenticated additional data

    Returns
    -------
    plaintext bytes on success

    Raises
    ------
    DecryptionError — authentication tag mismatch
    """
    if len(packet_key) != KEY_LENGTH:
        raise ValueError(f"packet_key must be {KEY_LENGTH} bytes")
    if len(nonce) != NONCE_LENGTH:
        raise ValueError(f"nonce must be {NONCE_LENGTH} bytes")
    if len(tag) != TAG_LENGTH:
        raise ValueError(f"tag must be {TAG_LENGTH} bytes")

    aesgcm = AESGCM(packet_key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext + tag, aad)
    except Exception as exc:
        # MUST NOT expose oracle — raise generic error
        raise DecryptionError("AEAD authentication tag verification failed") from exc

    return plaintext


def build_aead_nonce(epoch: int, sequence: int, direction: int) -> bytes:
    """
    Nonce = Epoch(4B) || Sequence(4B low) || Direction(1B) || zero-pad
    
    Builds a 12-byte GCM nonce deterministically from session state
    as specified in §5.8 step 4.
    """
    import struct
    # Nonce: 4 bytes epoch + 4 bytes seq (lower 32 bits) + 4 bytes direction-padded
    raw = struct.pack(">IIB", epoch, sequence & 0xFFFFFFFF, direction)
    # Pad/truncate to exactly 12 bytes
    return (raw + b"\x00" * NONCE_LENGTH)[:NONCE_LENGTH]


def build_aead_aad(
    session_id: bytes,
    epoch: int,
    sequence: int,
    direction: int,
    context_binding: bytes,
    key_id: bytes,
) -> bytes:
    """
    AAD = Session_ID || Epoch || Sequence || Direction
          || Context_Binding || Key_ID

    As specified in §5.8 step 3.
    """
    import struct
    return (session_id
            + struct.pack(">I", epoch)
            + struct.pack(">Q", sequence)
            + struct.pack(">B", direction)
            + context_binding
            + key_id)

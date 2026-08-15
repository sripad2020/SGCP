"""
sgcp/crypto/transform.py
========================
State-dependent packet transformation for SGCP.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §9  State-Dependent Packet Transformation
  §5.8 Phase 8 - Packet Creation (steps 5-6)
  §5.9 Phase 9 - Receiver Processing (steps 7)

Purpose
-------
The state-dependent transformation is a deterministic, invertible byte-level
operation applied to the AEAD ciphertext+tag BEFORE the packet is placed on
the wire (§9).

SECURITY NOTE (§9):
  This transformation provides additional differentiation of wire-level byte
  patterns. It is NOT the primary confidentiality or integrity mechanism.
  The AEAD construction MUST provide those guarantees.
  Do NOT use Transform as a substitute for AEAD.

Implementation
--------------
The transform is XOR-based: each byte of (Ciphertext || Tag) is XORed with
the corresponding byte of Transform_State, cycling the state bytes as needed
(key-stream style).  This is deterministic, invertible, and adds an extra
layer of wire-pattern obfuscation without weakening the AEAD security.
"""

from __future__ import annotations


def transform(data: bytes, transform_state: bytes) -> bytes:
    """
    Wire_Payload = Transform(Ciphertext || Tag, Transform_State)

    Applies a cyclic XOR with transform_state over data.

    Parameters
    ----------
    data            : AEAD ciphertext + tag bytes
    transform_state : bytes derived from HKDF-Expand (may be shorter than data)

    Returns
    -------
    Transformed (wire-ready) bytes of the same length as *data*.
    """
    if not transform_state:
        raise ValueError("transform_state must not be empty")
    if not data:
        return data

    ts_len = len(transform_state)
    result = bytearray(len(data))
    for i, b in enumerate(data):
        result[i] = b ^ transform_state[i % ts_len]
    return bytes(result)


def untransform(wire_payload: bytes, transform_state: bytes) -> bytes:
    """
    (Ciphertext || Tag) = Untransform(Wire_Payload, Transform_State)

    XOR is its own inverse, so untransform == transform.

    Parameters
    ----------
    wire_payload    : bytes received from the wire
    transform_state : the same bytes used during Transform

    Returns
    -------
    (ciphertext || tag) bytes
    """
    # XOR is self-inverse
    return transform(wire_payload, transform_state)


def compute_transform_length(data_length: int) -> int:
    """
    Return the appropriate transform_state length to request from the KDF.

    We request min(data_length, 64) bytes.  The XOR is cyclic so 64 bytes
    provides good coverage for typical packet sizes.  For very small payloads
    we request the exact length.
    """
    return min(data_length if data_length > 0 else 64, 64)

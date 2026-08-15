"""
sgcp/packet/data.py
===================
SGCP data packet (Packet_Type 0x04) — wire format and construction.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.8  Phase 8 - Packet Creation
  §5.9  Phase 9 - Receiver Processing
  §6.3  Data Packets

Wire format of a DATA packet:
  [SGCPHeader (48 bytes)] [Wire_Payload (= Transform(Ciphertext || Tag))]

The Wire_Payload is the state-transformed AEAD output.  The receiver
reverses the transformation before AEAD decryption.
"""

from __future__ import annotations

import dataclasses
from typing import Optional

from sgcp.constants import PacketType, PacketFlag, Direction, SGCP_VERSION
from sgcp.crypto.kdf import (
    derive_epoch_key,
    derive_packet_key,
    derive_transform_state,
    compute_key_id,
)
from sgcp.crypto.aead import aead_encrypt, aead_decrypt, build_aead_nonce, build_aead_aad
from sgcp.crypto.transform import transform, untransform, compute_transform_length
from sgcp.exceptions import DecryptionError, KeyIDMismatchError
from sgcp.packet.header import SGCPHeader, HEADER_SIZE


@dataclasses.dataclass
class DataPacket:
    """
    A fully constructed SGCP data packet.

    Attributes
    ----------
    header       : parsed SGCPHeader
    wire_payload : Transform(Ciphertext || Tag) — the encrypted + transformed bytes
    """
    header:       SGCPHeader
    wire_payload: bytes

    def to_wire(self) -> bytes:
        """Full wire bytes: header + wire_payload."""
        hdr = dataclasses.replace(self.header, payload_length=len(self.wire_payload))
        return hdr.pack() + self.wire_payload

    @classmethod
    def from_wire(cls, data: bytes) -> "DataPacket":
        """Parse a DataPacket from raw wire bytes."""
        hdr = SGCPHeader.unpack(data)
        wire_payload = data[HEADER_SIZE: HEADER_SIZE + hdr.payload_length]
        return cls(header=hdr, wire_payload=wire_payload)


# ---------------------------------------------------------------------------
# §5.8  Packet creation (sender side)
# ---------------------------------------------------------------------------

def create_data_packet(
    plaintext:       bytes,
    session_id:      bytes,
    root_secret:     bytes,
    epoch:           int,
    sequence:        int,
    direction:       int,
    context_binding: bytes,
    flags:           int = 0,
) -> DataPacket:
    """
    Implements Phase 8 - Packet Creation (§5.8) in full:

      (1) Read session state
      (2) Derive Epoch_Key and Packet_Key
      (3) Construct AAD
      (4) AEAD-Encrypt
      (5) Derive Transform_State
      (6) Apply state-dependent transformation
      (7) Construct wire packet

    Parameters
    ----------
    plaintext       : application data to protect
    session_id      : 128-bit session identifier
    root_secret     : Root Secret (from §8.1)
    epoch           : current epoch number
    sequence        : current sequence number (consumed by this packet)
    direction       : CLIENT_TO_SERVER or SERVER_TO_CLIENT
    context_binding : Context_Binding (from §5.6)
    flags           : optional PacketFlag bitmask

    Returns
    -------
    DataPacket — ready for wire transmission
    """
    # (2) Derive keys
    epoch_key  = derive_epoch_key(root_secret, epoch, context_binding)
    packet_key = derive_packet_key(epoch_key, direction, sequence)
    key_id     = compute_key_id(session_id, epoch, direction, sequence)

    # (3) Construct AAD
    nonce = build_aead_nonce(epoch, sequence, direction)
    aad   = build_aead_aad(session_id, epoch, sequence, direction,
                           context_binding, key_id)

    # (4) AEAD-Encrypt
    ciphertext, tag = aead_encrypt(packet_key, nonce, plaintext, aad)

    # (5) Derive Transform_State
    tlen           = compute_transform_length(len(ciphertext) + len(tag))
    transform_state = derive_transform_state(epoch_key, sequence, direction, tlen)

    # (6) Apply transformation
    wire_payload = transform(ciphertext + tag, transform_state)

    # (7) Build header
    header = SGCPHeader(
        version        = SGCP_VERSION,
        packet_type    = PacketType.DATA,
        flags          = flags | PacketFlag.FULL_DUPLEX,
        session_id     = session_id,
        epoch          = epoch,
        sequence       = sequence,
        direction      = direction,
        key_id         = key_id,
        payload_length = len(wire_payload),
    )
    return DataPacket(header=header, wire_payload=wire_payload)


# ---------------------------------------------------------------------------
# §5.9  Receiver processing
# ---------------------------------------------------------------------------

def receive_data_packet(
    packet:          DataPacket,
    session_id:      bytes,
    root_secret:     bytes,
    context_binding: bytes,
) -> tuple[bytes, bytes]:
    """
    Implements Phase 9 - Receiver Processing (§5.9) in full:

      (1) Parse header
      (2) Lookup session                   ← caller's responsibility
      (3) Read Epoch from header
      (4) Validate Sequence replay         ← caller's responsibility
      (5) Verify Key_ID
      (6) Derive Epoch_Key and Packet_Key
      (7) Derive Transform_State
      (8) Reverse wire transformation
      (9) Reconstruct AAD
     (10) AEAD-Decrypt and verify tag

    Per §16.4: Only ONE candidate state is tested.  If any step fails,
    DecryptionError or KeyIDMismatchError is raised; the caller MUST
    silently discard the packet.

    Returns
    -------
    (plaintext, aead_tag) — used by StateGraph.accept_packet()
    """
    hdr = packet.header
    epoch     = hdr.epoch
    sequence  = hdr.sequence
    direction = hdr.direction

    # (5) Verify Key_ID
    expected_key_id = compute_key_id(session_id, epoch, direction, sequence)
    if hdr.key_id != expected_key_id:
        raise KeyIDMismatchError(
            f"Key_ID mismatch: expected {expected_key_id.hex()}, "
            f"got {hdr.key_id.hex()}"
        )

    # (6) Derive keys
    epoch_key  = derive_epoch_key(root_secret, epoch, context_binding)
    packet_key = derive_packet_key(epoch_key, direction, sequence)

    # (7) Derive Transform_State
    tlen            = compute_transform_length(len(packet.wire_payload))
    transform_state = derive_transform_state(epoch_key, sequence, direction, tlen)

    # (8) Reverse transformation
    ct_plus_tag = untransform(packet.wire_payload, transform_state)

    from sgcp.constants import TAG_LENGTH
    if len(ct_plus_tag) < TAG_LENGTH:
        raise DecryptionError("Wire payload too short to contain AEAD tag")

    ciphertext = ct_plus_tag[: len(ct_plus_tag) - TAG_LENGTH]
    tag        = ct_plus_tag[len(ct_plus_tag) - TAG_LENGTH:]

    # (9) Reconstruct AAD
    nonce = build_aead_nonce(epoch, sequence, direction)
    aad   = build_aead_aad(session_id, epoch, sequence, direction,
                           context_binding, expected_key_id)

    # (10) AEAD-Decrypt (raises DecryptionError on failure)
    plaintext = aead_decrypt(packet_key, nonce, ciphertext, tag, aad)

    return plaintext, tag

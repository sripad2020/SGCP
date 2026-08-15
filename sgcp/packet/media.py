"""
sgcp/packet/media.py
====================
SGCP Media Segment (0x10) and Media Ack (0x11) packets.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §6.3  Data Packets — Media Segment inner header
  §14   Full-Duplex MP3 Media Transfer Example

Media Segment inner header (inside the encrypted plaintext):

+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Media_Type (8)| Codec    (8)  |  Segment_Index    (32)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Total_Segments      (32)                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Byte_Offset_in_File     (64)                          |
|                                                             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Segment_Byte_Length     (32)                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       File_Hash (SHA-256, 32 bytes)                         |
|                                                             |
|                                                             |
|                                                             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               Segment_Data (variable)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

File_Hash is SHA-256 over the complete unencrypted file, enabling
end-to-end integrity verification after segment reassembly (§6.3).
"""

from __future__ import annotations

import dataclasses
import hashlib
import struct
from typing import Optional

from sgcp.constants import (
    PacketType, PacketFlag, MediaType, MediaCodec, Direction, SGCP_VERSION
)
from sgcp.crypto.kdf import (
    derive_epoch_key, derive_packet_key, derive_transform_state, compute_key_id
)
from sgcp.crypto.aead import aead_encrypt, aead_decrypt, build_aead_nonce, build_aead_aad
from sgcp.crypto.transform import transform, untransform, compute_transform_length
from sgcp.exceptions import DecryptionError, KeyIDMismatchError
from sgcp.packet.header import SGCPHeader, HEADER_SIZE

# Inner media header format (fixed portion before segment data)
# !BB I I Q I 32s
_MEDIA_INNER_FMT  = "!BBIIQII32s"
_MEDIA_INNER_SIZE = struct.calcsize(_MEDIA_INNER_FMT)  # 1+1+4+4+8+4+4+32 = 58 bytes
# Note: we encode segment_byte_length twice (in struct and then data follows)


@dataclasses.dataclass
class MediaSegmentInner:
    """
    The inner header placed INSIDE the AEAD-encrypted plaintext
    for a MEDIA_SEGMENT packet (§6.3).
    """
    media_type:          int    = MediaType.AUDIO
    codec:               int    = MediaCodec.MP3
    segment_index:       int    = 0
    total_segments:      int    = 1
    byte_offset:         int    = 0
    segment_byte_length: int    = 0
    file_hash:           bytes  = b"\x00" * 32  # SHA-256 of whole file
    segment_data:        bytes  = b""

    def serialize(self) -> bytes:
        """Produce the inner plaintext bytes."""
        header = struct.pack(
            _MEDIA_INNER_FMT,
            self.media_type,
            self.codec,
            self.segment_index,
            self.total_segments,
            self.byte_offset,
            self.segment_byte_length,
            len(self.segment_data),
            self.file_hash,
        )
        return header + self.segment_data

    @classmethod
    def deserialize(cls, data: bytes) -> "MediaSegmentInner":
        if len(data) < _MEDIA_INNER_SIZE:
            raise ValueError(f"Media inner header too short: {len(data)}")

        (media_type, codec, seg_idx, total_segs, byte_off,
         seg_byte_len, data_len, file_hash) = struct.unpack(
            _MEDIA_INNER_FMT, data[:_MEDIA_INNER_SIZE]
        )
        seg_data = data[_MEDIA_INNER_SIZE: _MEDIA_INNER_SIZE + data_len]
        return cls(
            media_type          = media_type,
            codec               = codec,
            segment_index       = seg_idx,
            total_segments      = total_segs,
            byte_offset         = byte_off,
            segment_byte_length = seg_byte_len,
            file_hash           = file_hash,
            segment_data        = seg_data,
        )


@dataclasses.dataclass
class MediaAckInner:
    """Inner plaintext for a MEDIA_ACK (0x11) packet."""
    segment_index: int
    status:        int    = 0x00   # 0x00 = OK
    node_id:       bytes  = b"\x00" * 32

    _FMT = "!IB32s"
    _SIZE = struct.calcsize(_FMT)

    def serialize(self) -> bytes:
        return struct.pack(self._FMT, self.segment_index, self.status, self.node_id)

    @classmethod
    def deserialize(cls, data: bytes) -> "MediaAckInner":
        (seg_idx, status, node_id) = struct.unpack(cls._FMT, data[:cls._SIZE])
        return cls(segment_index=seg_idx, status=status, node_id=node_id)


# ---------------------------------------------------------------------------
# Build a MEDIA_SEGMENT wire packet
# ---------------------------------------------------------------------------

def create_media_segment_packet(
    segment:         MediaSegmentInner,
    session_id:      bytes,
    root_secret:     bytes,
    epoch:           int,
    sequence:        int,
    direction:       int,
    context_binding: bytes,
) -> bytes:
    """
    Build a fully protected MEDIA_SEGMENT wire packet.

    The inner header + segment data are encrypted together as plaintext,
    giving end-to-end integrity of all media metadata (§6.3).
    """
    plaintext = segment.serialize()
    epoch_key  = derive_epoch_key(root_secret, epoch, context_binding)
    packet_key = derive_packet_key(epoch_key, direction, sequence)
    key_id     = compute_key_id(session_id, epoch, direction, sequence)

    nonce = build_aead_nonce(epoch, sequence, direction)
    aad   = build_aead_aad(session_id, epoch, sequence, direction,
                           context_binding, key_id)

    ciphertext, tag = aead_encrypt(packet_key, nonce, plaintext, aad)

    tlen  = compute_transform_length(len(ciphertext) + len(tag))
    ts    = derive_transform_state(epoch_key, sequence, direction, tlen)
    wire  = transform(ciphertext + tag, ts)

    hdr = SGCPHeader(
        version        = SGCP_VERSION,
        packet_type    = PacketType.MEDIA_SEGMENT,
        flags          = PacketFlag.FULL_DUPLEX,
        session_id     = session_id,
        epoch          = epoch,
        sequence       = sequence,
        direction      = direction,
        key_id         = key_id,
        payload_length = len(wire),
    )
    return hdr.pack() + wire


def receive_media_segment_packet(
    data:            bytes,
    session_id:      bytes,
    root_secret:     bytes,
    context_binding: bytes,
) -> tuple[MediaSegmentInner, bytes]:
    """
    Parse and decrypt a MEDIA_SEGMENT packet.

    Returns (MediaSegmentInner, aead_tag).
    Raises DecryptionError or KeyIDMismatchError on failure.
    """
    from sgcp.constants import TAG_LENGTH

    hdr = SGCPHeader.unpack(data)
    wire_payload = data[HEADER_SIZE: HEADER_SIZE + hdr.payload_length]

    epoch     = hdr.epoch
    sequence  = hdr.sequence
    direction = hdr.direction

    expected_key_id = compute_key_id(session_id, epoch, direction, sequence)
    if hdr.key_id != expected_key_id:
        raise KeyIDMismatchError("Media segment Key_ID mismatch")

    epoch_key  = derive_epoch_key(root_secret, epoch, context_binding)
    packet_key = derive_packet_key(epoch_key, direction, sequence)

    tlen = compute_transform_length(len(wire_payload))
    ts   = derive_transform_state(epoch_key, sequence, direction, tlen)
    ct_plus_tag = untransform(wire_payload, ts)

    ciphertext = ct_plus_tag[:-TAG_LENGTH]
    tag        = ct_plus_tag[-TAG_LENGTH:]

    nonce = build_aead_nonce(epoch, sequence, direction)
    aad   = build_aead_aad(session_id, epoch, sequence, direction,
                           context_binding, expected_key_id)

    plaintext = aead_decrypt(packet_key, nonce, ciphertext, tag, aad)
    return MediaSegmentInner.deserialize(plaintext), tag


# ---------------------------------------------------------------------------
# File hash helper
# ---------------------------------------------------------------------------

def compute_file_hash(file_data: bytes) -> bytes:
    """SHA-256 of the complete unencrypted file (§6.3 File_Hash)."""
    return hashlib.sha256(file_data).digest()

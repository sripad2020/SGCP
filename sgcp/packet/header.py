"""
sgcp/packet/header.py
=====================
SGCP Common Packet Header (wire format).

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §6.1  Common Packet Header

Wire layout (40 bytes total):

 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Version (8)   | Packet_Type(8)| Flags     (8) | Reserved  (8) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Session_ID  (128 bits)                     |
|                                                               |
|                                                               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Epoch  (32 bits)       |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               |
|              Sequence Number  (64 bits)                       |
|                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                               |   Direction   |  Reserved     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Key_ID   (64 bits)                       |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Payload Length (32)   |       Header Checksum (16)    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Total: 4 + 16 + 4 + 8 + 2 + 8 + 4 + 2 = 48 bytes (see struct format below)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from sgcp.constants import SGCP_VERSION, PacketType, PacketFlag, Direction
from sgcp.exceptions import PacketParseError, PacketChecksumError

# Struct format:
#   !  = network byte order (big-endian)
#   B  = Version (1 byte)
#   B  = Packet_Type (1 byte)
#   B  = Flags (1 byte)
#   B  = Reserved (1 byte)
#   16s= Session_ID (16 bytes)
#   I  = Epoch (4 bytes)
#   Q  = Sequence (8 bytes)
#   B  = Direction (1 byte)
#   B  = Reserved2 (1 byte)
#   8s = Key_ID (8 bytes)
#   I  = Payload_Length (4 bytes)
#   H  = Header_Checksum (2 bytes)

_HEADER_FORMAT  = "!BBBB16sIQBB8sIH"
_HEADER_SIZE    = struct.calcsize(_HEADER_FORMAT)  # should be 48 bytes


@dataclass
class SGCPHeader:
    """
    Parsed SGCP common packet header (§6.1).

    All multi-octet fields are in network (big-endian) byte order.
    """
    version:          int    = SGCP_VERSION
    packet_type:      int    = 0
    flags:            int    = 0
    session_id:       bytes  = b"\x00" * 16
    epoch:            int    = 0
    sequence:         int    = 0
    direction:        int    = Direction.CLIENT_TO_SERVER
    key_id:           bytes  = b"\x00" * 8
    payload_length:   int    = 0
    checksum:         int    = 0

    # ------------------------------------------------------------------
    # Pack / Unpack
    # ------------------------------------------------------------------

    def pack(self) -> bytes:
        """
        Serialize the header to 48 wire bytes.

        The Header_Checksum (CRC-16) is computed over all header fields
        EXCEPT the checksum field itself, which is set to 0 during CRC
        computation.
        """
        raw_no_crc = struct.pack(
            _HEADER_FORMAT,
            self.version,
            self.packet_type,
            self.flags,
            0,                # Reserved
            self.session_id,
            self.epoch,
            self.sequence,
            self.direction,
            0,                # Reserved2
            self.key_id,
            self.payload_length,
            0,                # Checksum = 0 for CRC computation
        )
        crc = _crc16(raw_no_crc)
        # Patch the checksum into the last 2 bytes
        return raw_no_crc[:-2] + struct.pack("!H", crc)

    @classmethod
    def unpack(cls, data: bytes) -> "SGCPHeader":
        """
        Deserialize from wire bytes.

        Raises PacketParseError if data is too short.
        Raises PacketChecksumError if Header_Checksum does not match.
        """
        if len(data) < _HEADER_SIZE:
            raise PacketParseError(
                f"Header too short: need {_HEADER_SIZE} bytes, got {len(data)}"
            )

        raw = data[:_HEADER_SIZE]
        (version, packet_type, flags, _reserved,
         session_id, epoch, sequence,
         direction, _reserved2,
         key_id, payload_length, received_crc) = struct.unpack(_HEADER_FORMAT, raw)

        # Verify CRC-16 (zero out checksum field for comparison)
        raw_for_crc = raw[:-2] + b"\x00\x00"
        computed_crc = _crc16(raw_for_crc)
        if computed_crc != received_crc:
            raise PacketChecksumError(
                f"Header CRC-16 mismatch: expected {computed_crc:#06x}, "
                f"got {received_crc:#06x}"
            )

        return cls(
            version        = version,
            packet_type    = packet_type,
            flags          = flags,
            session_id     = session_id,
            epoch          = epoch,
            sequence       = sequence,
            direction      = direction,
            key_id         = key_id,
            payload_length = payload_length,
            checksum       = received_crc,
        )

    @property
    def size(self) -> int:
        return _HEADER_SIZE

    def has_flag(self, flag: PacketFlag) -> bool:
        return bool(self.flags & flag)

    def set_flag(self, flag: PacketFlag) -> None:
        self.flags |= flag

    def clear_flag(self, flag: PacketFlag) -> None:
        self.flags &= ~flag

    def __repr__(self) -> str:
        try:
            ptype = PacketType(self.packet_type).name
        except ValueError:
            ptype = f"0x{self.packet_type:02X}"
        return (
            f"SGCPHeader(type={ptype} epoch={self.epoch} "
            f"seq={self.sequence} dir={self.direction} "
            f"payload={self.payload_length})"
        )


# ---------------------------------------------------------------------------
# CRC-16/CCITT (x^16 + x^12 + x^5 + 1) — standard CRC-16 for header integrity
# ---------------------------------------------------------------------------

def _crc16(data: bytes, poly: int = 0x1021, init: int = 0xFFFF) -> int:
    """CRC-16/CCITT-FALSE."""
    crc = init
    for byte in data:
        crc ^= (byte << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ poly) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


HEADER_SIZE = _HEADER_SIZE

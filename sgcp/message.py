"""
sgcp/message.py
===============
SGCPMessage — unified received-message envelope.

When an SGCP endpoint calls receive(), it gets back an SGCPMessage
regardless of whether the wire packet carried a normal DATA packet
or a MEDIA_SEGMENT.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §6.1  Packet Types  (0x04 DATA, 0x10 MEDIA_SEGMENT)
  §5.8  Packet Creation
  §5.9  Receiver Processing
  §14   Full-Duplex MP3 Media Transfer
"""

from __future__ import annotations

import dataclasses
from typing import Optional

from sgcp.constants import PacketType
from sgcp.packet.media import MediaSegmentInner


@dataclasses.dataclass
class SGCPMessage:
    """
    Unified received-message envelope.

    One of (plaintext, media_segment) will be set; the other is None.

    Attributes
    ----------
    packet_type    : PacketType.DATA (0x04) or PacketType.MEDIA_SEGMENT (0x10)
    epoch          : epoch the packet was received in
    sequence       : wire sequence number
    direction      : Direction.CLIENT_TO_SERVER or SERVER_TO_CLIENT
    plaintext      : decrypted bytes (set for DATA packets)
    media_segment  : MediaSegmentInner (set for MEDIA_SEGMENT packets)
    aead_tag       : 16-byte AEAD tag (authentication proof for state graph)
    """
    packet_type:   int
    epoch:         int
    sequence:      int
    direction:     int
    plaintext:     Optional[bytes]              = None
    media_segment: Optional[MediaSegmentInner]  = None
    aead_tag:      bytes                        = b""

    @property
    def is_data(self) -> bool:
        """True for normal text/binary message packets."""
        return self.packet_type == PacketType.DATA

    @property
    def is_media(self) -> bool:
        """True for MEDIA_SEGMENT packets (audio, MP3, etc.)."""
        return self.packet_type == PacketType.MEDIA_SEGMENT

    @property
    def text(self) -> str:
        """Decode plaintext as UTF-8 string (for text messages)."""
        if self.plaintext is None:
            raise ValueError("This message is not a text/data packet")
        return self.plaintext.decode("utf-8")

    def __repr__(self) -> str:
        if self.is_data:
            size = len(self.plaintext) if self.plaintext else 0
            return (f"SGCPMessage(DATA seq={self.sequence} "
                    f"epoch={self.epoch} size={size}B)")
        else:
            seg = self.media_segment
            idx  = seg.segment_index if seg else "?"
            tot  = seg.total_segments if seg else "?"
            return (f"SGCPMessage(MEDIA_SEGMENT seq={self.sequence} "
                    f"epoch={self.epoch} seg={idx}/{tot})")

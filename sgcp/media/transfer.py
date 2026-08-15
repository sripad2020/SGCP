"""
sgcp/media/transfer.py
======================
MP3/media file segmentation and full-duplex transfer for SGCP.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §14    Full-Duplex MP3 Media Transfer Example
  §14.1  Scenario Description
  §14.2  MP3 File Parameters
  §14.3  Handshake Phase
  §14.4  MP3 Segment Transfer - Client to Server
  §14.5  Full-Duplex Operation - Simultaneous Exchange
  §14.6  Epoch Transition During Transfer
  §14.7  Completion and Session Summary

This module provides:
  - MediaFileTransferClient  — segments a file and sends via SGCPClient
  - MediaFileTransferServer  — receives and reassembles segments
  - compute_file_hash         — SHA-256 of the complete file (§6.3)

Parameters from the worked example (§14.2):
  File size    : 7,340,032 bytes (7 MB)
  Segment size : 8,192 bytes (8 KiB) → 896 segments
  Bitrate      : 128 kbps
  Codec        : MP3
  Epoch rotate : at Sequence 512 (§14.6)
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import math
from typing import Callable, Iterator, Optional

from sgcp.constants import MediaType, MediaCodec, MEDIA_SEGMENT_SIZE
from sgcp.packet.media import (
    MediaSegmentInner,
    compute_file_hash,
)
from sgcp.exceptions import DecryptionError

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# §14.2  File segmentation
# ---------------------------------------------------------------------------

def segment_file(
    file_data:    bytes,
    segment_size: int = MEDIA_SEGMENT_SIZE,
    media_type:   int = MediaType.AUDIO,
    codec:        int = MediaCodec.MP3,
) -> Iterator[MediaSegmentInner]:
    """
    Split *file_data* into SGCP media segments.

    Each segment carries:
      - Inner header (media_type, codec, segment_index, total_segments,
                       byte_offset, file_hash)
      - Raw segment data

    Yields MediaSegmentInner objects, ready to be encrypted.

    Per §14.2: 7 MB file → 896 × 8 KiB segments.
    """
    file_hash      = compute_file_hash(file_data)
    total_segments = math.ceil(len(file_data) / segment_size)
    file_size      = len(file_data)

    for i in range(total_segments):
        offset  = i * segment_size
        chunk   = file_data[offset: offset + segment_size]
        yield MediaSegmentInner(
            media_type          = media_type,
            codec               = codec,
            segment_index       = i,
            total_segments      = total_segments,
            byte_offset         = offset,
            segment_byte_length = len(chunk),
            file_hash           = file_hash,
            segment_data        = chunk,
        )


def reassemble_file(segments: list[MediaSegmentInner]) -> bytes:
    """
    Reassemble file data from received segments.

    Verifies File_Hash after reassembly for end-to-end integrity (§6.3).

    Raises
    ------
    ValueError — if segments are incomplete or File_Hash does not match.
    """
    if not segments:
        raise ValueError("No segments to reassemble")

    # Sort by segment_index
    sorted_segs = sorted(segments, key=lambda s: s.segment_index)
    total       = sorted_segs[0].total_segments
    expected_hash = sorted_segs[0].file_hash

    if len(sorted_segs) != total:
        raise ValueError(
            f"Expected {total} segments but got {len(sorted_segs)}"
        )

    # Verify indices are contiguous
    for i, seg in enumerate(sorted_segs):
        if seg.segment_index != i:
            raise ValueError(f"Missing segment index {i}")

    file_data = b"".join(s.segment_data for s in sorted_segs)

    # §6.3  End-to-end integrity check
    actual_hash = compute_file_hash(file_data)
    if actual_hash != expected_hash:
        raise ValueError(
            f"File_Hash mismatch after reassembly: "
            f"expected {expected_hash.hex()}, got {actual_hash.hex()}"
        )

    logger.info("File reassembled: %d bytes, hash verified ✓", len(file_data))
    return file_data


# ---------------------------------------------------------------------------
# §14.4 / §14.5  MediaFileTransferClient
# ---------------------------------------------------------------------------

class MediaFileTransferClient:
    """
    Sends a media file over SGCP using MEDIA_SEGMENT packets.

    Implements the client side of §14.4 (MP3 Segment Transfer - Client to
    Server) and §14.5 (Full-Duplex Operation).

    Parameters
    ----------
    client           : SGCPClient instance (post-handshake)
    epoch_rotate_at  : sequence number at which to trigger key rotation
                       (§14.6: rotates at seq=512)
    segment_size     : bytes per segment (default 8192, per §14.2)
    """

    def __init__(
        self,
        client,
        epoch_rotate_at: int = 512,
        segment_size:    int = MEDIA_SEGMENT_SIZE,
    ) -> None:
        self._client         = client
        self._epoch_rotate   = epoch_rotate_at
        self._segment_size   = segment_size
        self._stats          = TransferStats()

    def send_file(
        self,
        file_data: bytes,
        codec:     int = MediaCodec.MP3,
        on_progress: Optional[Callable[[int, int], None]] = None,
    ) -> "TransferStats":
        """
        Segment and send *file_data*.

        Parameters
        ----------
        file_data    : complete file bytes
        codec        : MediaCodec enum value
        on_progress  : optional callback(sent_segments, total_segments)

        Returns
        -------
        TransferStats
        """
        segments     = list(segment_file(file_data, self._segment_size,
                                         MediaType.AUDIO, codec))
        total        = len(segments)
        self._stats  = TransferStats(total_segments=total,
                                     file_size=len(file_data))

        logger.info("Starting transfer: %d bytes, %d segments", len(file_data), total)

        for seg in segments:
            idx = seg.segment_index

            # §14.6  Key rotation at configured boundary
            if idx == self._epoch_rotate:
                new_epoch = self._client.rotate_epoch()
                logger.info("Epoch rotated at segment %d → epoch %d", idx, new_epoch)
                self._stats.epoch_rotations += 1

            wire = self._client.send_media_segment(seg)
            self._stats.segments_sent += 1
            self._stats.bytes_sent    += len(seg.segment_data)

            if on_progress:
                on_progress(self._stats.segments_sent, total)

            logger.debug(
                "Segment %d/%d sent (%d bytes)",
                idx + 1, total, len(seg.segment_data),
            )

        self._stats.complete = True
        logger.info(
            "Transfer complete: %d segments, %d bytes, %d epoch rotation(s)",
            self._stats.segments_sent,
            self._stats.bytes_sent,
            self._stats.epoch_rotations,
        )
        return self._stats


# ---------------------------------------------------------------------------
# §14.5  MediaFileTransferServer
# ---------------------------------------------------------------------------

class MediaFileTransferServer:
    """
    Receives media segments from an SGCPClient and reassembles the file.

    Implements §14.5 (Full-Duplex — server receive path).

    Uses the unified server.receive() API which returns an SGCPMessage
    for both DATA and MEDIA_SEGMENT packets.

    Parameters
    ----------
    server        : SGCPServer instance (post-handshake)
    total_segments: expected number of segments (if known)
    """

    def __init__(
        self,
        server,
        total_segments: Optional[int] = None,
    ) -> None:
        self._server              = server
        self._total               = total_segments
        self._received: dict[int, MediaSegmentInner] = {}
        self._stats               = TransferStats(total_segments=total_segments or 0)

    def receive_segment(self, wire_data: bytes) -> MediaSegmentInner:
        """
        Receive and decrypt one MEDIA_SEGMENT packet via server.receive().

        server.receive() auto-detects the packet type and returns SGCPMessage.
        This method asserts the message is a media segment, stores it, and
        returns the MediaSegmentInner for caller use.
        """
        try:
            msg = self._server.receive(wire_data)   # → SGCPMessage
        except DecryptionError:
            logger.warning("Server: media segment decryption failed — discarded")
            raise

        if not msg.is_media:
            raise ValueError(
                f"Expected MEDIA_SEGMENT packet, got packet_type=0x{msg.packet_type:02X}"
            )

        seg = msg.media_segment
        self._received[seg.segment_index] = seg
        self._stats.segments_received  = len(self._received)
        self._stats.bytes_received    += len(seg.segment_data)

        if self._total is None:
            self._total                = seg.total_segments
            self._stats.total_segments = self._total

        logger.debug(
            "Received segment %d/%d (%d bytes)",
            seg.segment_index + 1, self._total or "?", len(seg.segment_data)
        )
        return seg

    def is_complete(self) -> bool:
        """True if all expected segments have been received."""
        if self._total is None:
            return False
        return len(self._received) >= self._total

    def reassemble(self) -> bytes:
        """
        Reassemble and return the complete file data.

        Verifies File_Hash (§6.3).  Raises ValueError if incomplete or
        hash mismatch.
        """
        segs = list(self._received.values())
        return reassemble_file(segs)


# ---------------------------------------------------------------------------
# Transfer statistics (§14.7)
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class TransferStats:
    """Transfer statistics summary (§14.7 Completion and Session Summary)."""
    total_segments:    int  = 0
    # Sender (client) fields
    segments_sent:     int  = 0
    bytes_sent:        int  = 0
    # Receiver (server) fields
    segments_received: int  = 0
    bytes_received:    int  = 0
    # Shared
    epoch_rotations:   int  = 0
    file_size:         int  = 0
    complete:          bool = False

    def summary(self) -> dict:
        return {
            "total_segments":    self.total_segments,
            "segments_sent":     self.segments_sent,
            "bytes_sent":        self.bytes_sent,
            "segments_received": self.segments_received,
            "bytes_received":    self.bytes_received,
            "epoch_rotations":   self.epoch_rotations,
            "file_size_bytes":   self.file_size,
            "complete":          self.complete,
            "unique_keys_used":  self.segments_sent or self.segments_received,
        }


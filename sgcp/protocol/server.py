"""
sgcp/protocol/server.py
=======================
SGCPServer — full-duplex server endpoint.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.9  Phase 9  - Receiver Processing
  §5.10 Phase 10 - State Advancement
  §5.11 Phase 11 - Replay Protection
  §5.12 Phase 12 - Continuous Context Monitoring
  §6.1  Packet Types: DATA (0x04), MEDIA_SEGMENT (0x10)
  §13   Sender-Receiver Synchronization
  §14   Full-Duplex MP3 Media Transfer

Public API
----------
  send(plaintext: bytes | str)               → wire bytes  [DATA packet]
  send_media_segment(segment)                → wire bytes  [MEDIA_SEGMENT]
  receive(wire_data: bytes)                  → SGCPMessage [DATA or MEDIA]
  rotate_epoch()                             → int
"""

from __future__ import annotations

import logging
from typing import Union

from sgcp.constants import Direction, TransitionEvent, PacketType
from sgcp.exceptions import (
    ReplayError,
    SequenceTooOldError,
    DecryptionError,
    KeyIDMismatchError,
)
from sgcp.graph.state_graph import StateGraph
from sgcp.message import SGCPMessage
from sgcp.packet.data import create_data_packet, receive_data_packet, DataPacket
from sgcp.packet.header import SGCPHeader
from sgcp.packet.media import (
    MediaSegmentInner,
    create_media_segment_packet,
    receive_media_segment_packet,
)
from sgcp.protocol.handshake import HandshakeResult
from sgcp.protocol.transition import StateTransitionEngine
from sgcp.session.context import ContextTuple, ContextMonitor
from sgcp.session.epoch import EpochManager
from sgcp.session.state import SGCPSessionState

logger = logging.getLogger(__name__)


class SGCPServer:
    """
    SGCP server endpoint — full-duplex, handles both DATA and MEDIA packets.

    Mirror of SGCPClient with directions swapped:
      send()    operates on the S->C channel
      receive() operates on the C->S channel

    receive() returns an SGCPMessage that is identical regardless of
    whether the client sent a normal message or a media segment:

        msg = server.receive(wire)
        if msg.is_data:
            print("Message from client:", msg.text)
        elif msg.is_media:
            seg = msg.media_segment
            save(seg.segment_data, seg.segment_index)
    """

    def __init__(
        self,
        handshake_result: HandshakeResult,
        context:          ContextTuple,
    ) -> None:
        self._hs      = handshake_result
        self._context = context.with_session_id(handshake_result.session_id)
        ctx_binding   = self._context.compute_binding()

        # §5.5 — server sends S->C, receives C->S
        self._send_state = SGCPSessionState.initial(
            handshake_result.session_id, handshake_result.root_secret,
            ctx_binding, Direction.SERVER_TO_CLIENT,
        )
        self._recv_state = SGCPSessionState.initial(
            handshake_result.session_id, handshake_result.root_secret,
            ctx_binding, Direction.CLIENT_TO_SERVER,
        )

        self._send_graph = StateGraph(
            handshake_result.session_id, ctx_binding, Direction.SERVER_TO_CLIENT
        )
        self._recv_graph = StateGraph(
            handshake_result.session_id, ctx_binding, Direction.CLIENT_TO_SERVER
        )

        self._epoch_mgr   = EpochManager(handshake_result.root_secret, ctx_binding)
        self._transition  = StateTransitionEngine()
        self._ctx_monitor = ContextMonitor(initial_context=self._context)

    # ------------------------------------------------------------------
    # §5.8  SEND — DATA packet
    # ------------------------------------------------------------------

    def send(self, data: Union[bytes, str]) -> bytes:
        """
        Send a normal message to the client (S->C DATA packet).

        Parameters
        ----------
        data : bytes or str (auto-encoded to UTF-8)
        """
        if isinstance(data, str):
            data = data.encode("utf-8")

        state = self._send_state
        seq   = state.sequence

        pkt = create_data_packet(
            plaintext       = data,
            session_id      = state.session_id,
            root_secret     = state.root_secret,
            epoch           = state.epoch,
            sequence        = seq,
            direction       = Direction.SERVER_TO_CLIENT,
            context_binding = state.context_binding,
        )

        self._send_graph.accept_packet(b"\x00" * 16, state.epoch, seq)
        state.advance()

        logger.debug("Server SENT DATA seq=%d epoch=%d size=%dB",
                     seq, state.epoch - 1, len(data))
        return pkt.to_wire()

    # ------------------------------------------------------------------
    # §5.8  SEND — MEDIA_SEGMENT packet
    # ------------------------------------------------------------------

    def send_media_segment(self, segment: MediaSegmentInner) -> bytes:
        """Send a media segment to the client (S->C MEDIA_SEGMENT packet)."""
        state = self._send_state
        seq   = state.sequence

        wire = create_media_segment_packet(
            segment         = segment,
            session_id      = state.session_id,
            root_secret     = state.root_secret,
            epoch           = state.epoch,
            sequence        = seq,
            direction       = Direction.SERVER_TO_CLIENT,
            context_binding = state.context_binding,
        )

        self._send_graph.accept_packet(b"\x00" * 16, state.epoch, seq)
        state.advance()

        logger.debug("Server SENT MEDIA seg=%d/%d seq=%d",
                     segment.segment_index + 1, segment.total_segments, seq)
        return wire

    # ------------------------------------------------------------------
    # §5.9  RECEIVE — unified for DATA and MEDIA_SEGMENT
    # ------------------------------------------------------------------

    def receive(self, wire_data: bytes) -> SGCPMessage:
        """
        Receive and decrypt any incoming SGCP packet from the client.

        Returns an SGCPMessage — check .is_data or .is_media to branch:

            msg = server.receive(wire)
            if msg.is_data:
                print("Client says:", msg.text)
            elif msg.is_media:
                process_segment(msg.media_segment)
        """
        hdr   = SGCPHeader.unpack(wire_data)
        state = self._recv_state

        # §5.11 — replay protection
        try:
            state.replay_window.check_and_accept(hdr.sequence)
        except (ReplayError, SequenceTooOldError) as exc:
            logger.warning("Server replay protection: %s", exc)
            raise

        if hdr.packet_type == PacketType.MEDIA_SEGMENT:
            return self._receive_media(wire_data, hdr, state)
        else:
            return self._receive_data(wire_data, hdr, state)

    def _receive_data(self, wire_data: bytes, hdr: SGCPHeader,
                      state: SGCPSessionState) -> SGCPMessage:
        pkt = DataPacket.from_wire(wire_data)
        try:
            plaintext, tag = receive_data_packet(
                pkt,
                session_id      = state.session_id,
                root_secret     = state.root_secret,
                context_binding = state.context_binding,
            )
        except (DecryptionError, KeyIDMismatchError):
            logger.warning("Server: DATA decryption failed (seq=%d)", hdr.sequence)
            raise

        self._recv_graph.accept_packet(tag, hdr.epoch, hdr.sequence)
        state.advance()
        self._transition.evaluate(TransitionEvent.PACKET_ACCEPTED)

        logger.debug("Server RECV DATA seq=%d epoch=%d size=%dB",
                     hdr.sequence, hdr.epoch, len(plaintext))
        return SGCPMessage(
            packet_type = PacketType.DATA,
            epoch       = hdr.epoch,
            sequence    = hdr.sequence,
            direction   = hdr.direction,
            plaintext   = plaintext,
            aead_tag    = tag,
        )

    def _receive_media(self, wire_data: bytes, hdr: SGCPHeader,
                       state: SGCPSessionState) -> SGCPMessage:
        try:
            seg, tag = receive_media_segment_packet(
                wire_data,
                session_id      = state.session_id,
                root_secret     = state.root_secret,
                context_binding = state.context_binding,
            )
        except (DecryptionError, KeyIDMismatchError):
            logger.warning("Server: MEDIA decryption failed (seq=%d)", hdr.sequence)
            raise

        self._recv_graph.accept_packet(tag, hdr.epoch, hdr.sequence)
        state.advance()
        self._transition.evaluate(TransitionEvent.PACKET_ACCEPTED)

        logger.debug("Server RECV MEDIA seg=%d/%d seq=%d",
                     seg.segment_index + 1, seg.total_segments, hdr.sequence)
        return SGCPMessage(
            packet_type   = PacketType.MEDIA_SEGMENT,
            epoch         = hdr.epoch,
            sequence      = hdr.sequence,
            direction     = hdr.direction,
            media_segment = seg,
            aead_tag      = tag,
        )

    # ------------------------------------------------------------------
    # §10.2  Epoch rotation
    # ------------------------------------------------------------------

    def rotate_epoch(self) -> int:
        """Rotate to a new epoch (§10.2). Returns the new epoch number."""
        new_epoch   = self._epoch_mgr.rotate_epoch(erase_old=True)
        new_binding = self._send_state.context_binding
        self._send_state.start_new_epoch(new_epoch, new_binding)
        self._recv_state.start_new_epoch(new_epoch, new_binding)
        logger.info("Server: epoch rotated → %d", new_epoch)
        return new_epoch

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def session_id(self) -> bytes:
        return self._hs.session_id

    @property
    def send_sequence(self) -> int:
        return self._send_state.sequence

    @property
    def recv_sequence(self) -> int:
        return self._recv_state.sequence

    @property
    def current_epoch(self) -> int:
        return self._send_state.epoch

    def send_graph(self) -> StateGraph:
        return self._send_graph

    def recv_graph(self) -> StateGraph:
        return self._recv_graph

    def __repr__(self) -> str:
        return (
            f"SGCPServer(session={self.session_id.hex()[:8]}... "
            f"send_seq={self.send_sequence} recv_seq={self.recv_sequence} "
            f"epoch={self.current_epoch})"
        )

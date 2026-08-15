"""
tests/test_protocol.py
======================
End-to-end protocol tests:
  - Full-duplex data exchange (without X.509 — uses pre-shared root)
  - Epoch rotation
  - Replay attack rejection
  - Media file transfer + reassembly (§14 MP3 example)
  - State graph synchronization (§13)

Note: X.509 handshake tests require actual certificate files.
      These tests bypass the handshake and use a pre-shared root secret
      to test all phases from §5.5 onwards.
"""

import os
import pytest

from sgcp.constants   import Direction
from sgcp.crypto.kdf  import (
    derive_root_secret_classic, derive_session_id, compute_context_binding
)
from sgcp.crypto.ecdh import generate_nonce
from sgcp.exceptions  import ReplayError, DecryptionError
from sgcp.graph.state_graph import StateGraph
from sgcp.session.context   import ContextTuple
from sgcp.session.state     import SGCPSessionState
from sgcp.session.epoch     import EpochManager
from sgcp.packet.data       import create_data_packet, receive_data_packet, DataPacket
from sgcp.protocol.transition import StateTransitionEngine
from sgcp.media.transfer    import segment_file, reassemble_file, MediaFileTransferClient
from sgcp.packet.media      import compute_file_hash
from sgcp.constants         import MediaCodec


# ============================================================
# Fixtures: pre-shared session setup (bypass handshake)
# ============================================================

@pytest.fixture
def shared_session():
    """
    Returns (root_secret, session_id, context_binding) for use in tests.
    """
    dh_s   = generate_nonce(32)
    cn     = generate_nonce(32)
    sn     = generate_nonce(32)
    ch     = generate_nonce(32)
    sh_h   = generate_nonce(32)

    root   = derive_root_secret_classic(dh_s, cn, sn, ch, sh_h)
    sid    = derive_session_id(root, cn, sn)
    ctx    = compute_context_binding(1, "DEV-CLIENT-42", 6, 443, 12345,
                                     b"socket001", sid)
    return root, sid, ctx


# ============================================================
# §5.8 / §5.9  Full-duplex data exchange
# ============================================================

def test_client_server_data_round_trip(shared_session):
    root, sid, ctx = shared_session

    # Client sends C->S
    plaintext = b"This is SGCP secured data."
    pkt = create_data_packet(
        plaintext=plaintext, session_id=sid, root_secret=root,
        epoch=0, sequence=0, direction=Direction.CLIENT_TO_SERVER,
        context_binding=ctx,
    )
    wire = pkt.to_wire()

    # Server receives
    received_pkt = DataPacket.from_wire(wire)
    recovered, tag = receive_data_packet(
        received_pkt, session_id=sid, root_secret=root, context_binding=ctx
    )
    assert recovered == plaintext
    assert len(tag) == 16


def test_full_duplex_independence(shared_session):
    """C->S and S->C keys are independent — same plaintext, same epoch+seq = different wire."""
    root, sid, ctx = shared_session
    pt = b"same message"

    p_cs = create_data_packet(pt, sid, root, 0, 0,
                              Direction.CLIENT_TO_SERVER, ctx)
    p_sc = create_data_packet(pt, sid, root, 0, 0,
                              Direction.SERVER_TO_CLIENT, ctx)
    # Different directions → different wire payloads
    assert p_cs.wire_payload != p_sc.wire_payload

    # But each can be decrypted correctly by its own receiver
    pt2, _ = receive_data_packet(DataPacket.from_wire(p_sc.to_wire()),
                                 sid, root, ctx)
    assert pt2 == pt


# ============================================================
# §5.11  Replay protection
# ============================================================

def test_replay_protection_blocks_duplicate(shared_session):
    """§5.11: A duplicate sequence must be rejected."""
    root, sid, ctx = shared_session
    from sgcp.session.replay import ReplayWindow

    w   = ReplayWindow()
    pkt = create_data_packet(b"test", sid, root, 0, 0,
                             Direction.CLIENT_TO_SERVER, ctx)

    w.check_and_accept(0)
    with pytest.raises(ReplayError):
        w.check_and_accept(0)  # replay!


def test_replay_window_resets_on_epoch_rotation(shared_session):
    """§5.11: A new epoch resets the replay window."""
    root, sid, ctx = shared_session
    from sgcp.session.replay import ReplayWindow
    w = ReplayWindow()
    w.check_and_accept(100)
    w.reset()
    w.check_and_accept(100)  # OK — window was reset


# ============================================================
# §5.10  State Advancement
# ============================================================

def test_state_advancement_sequence(shared_session):
    root, sid, ctx = shared_session
    state = SGCPSessionState.initial(sid, root, ctx, Direction.CLIENT_TO_SERVER)
    for i in range(10):
        old_seq   = state.sequence
        old_node  = state.node_id
        old_chain = state.chain_hash
        state.advance()
        assert state.sequence  == old_seq + 1
        assert state.node_id   != old_node
        assert state.chain_hash != old_chain


# ============================================================
# §10.2  Epoch rotation
# ============================================================

def test_epoch_rotation(shared_session):
    root, sid, ctx = shared_session
    em = EpochManager(root, ctx)

    ek0 = em.get_epoch_state(Direction.CLIENT_TO_SERVER).epoch_key
    new_ep = em.rotate_epoch(erase_old=False)

    assert new_ep == 1
    ek1 = em.get_epoch_state(Direction.CLIENT_TO_SERVER).epoch_key
    assert ek0 != ek1


def test_epoch_key_erased_after_rotation(shared_session):
    root, sid, ctx = shared_session
    em = EpochManager(root, ctx)
    old_state = em.get_epoch_state(Direction.CLIENT_TO_SERVER)
    em.rotate_epoch(erase_old=True)
    assert old_state.is_erased


# ============================================================
# §7  State Graph — sender and receiver stay in sync
# ============================================================

def test_graphs_stay_synchronized(shared_session):
    """§13: Both endpoints derive the same state independently."""
    root, sid, ctx = shared_session

    send_graph = StateGraph(sid, ctx, Direction.CLIENT_TO_SERVER)
    recv_graph = StateGraph(sid, ctx, Direction.CLIENT_TO_SERVER)

    for seq in range(1, 11):
        send_graph.accept_packet(b"\x00"*16, epoch=0, sequence=seq)
        recv_graph.accept_packet(b"\x00"*16, epoch=0, sequence=seq)

    # Both must be at the same node
    assert send_graph.current_node.node_id == recv_graph.current_node.node_id
    assert send_graph.current_node.chain_hash == recv_graph.current_node.chain_hash


# ============================================================
# §14  Full-duplex MP3 media transfer
# ============================================================

def test_media_file_segmentation():
    """§14.2 / §14.4: 7 MB file → 896 × 8 KiB segments."""
    file_data = os.urandom(7 * 1024 * 1024)   # 7 MB
    segments  = list(segment_file(file_data, segment_size=8192))
    assert len(segments) == 896
    assert segments[0].total_segments == 896
    assert segments[-1].segment_index == 895


def test_media_file_reassembly_integrity():
    """§6.3 / §14.7: File_Hash must match after reassembly."""
    file_data = os.urandom(1024 * 128)    # 128 KiB
    segments  = list(segment_file(file_data, segment_size=4096))
    reassembled = reassemble_file(segments)
    assert reassembled == file_data


def test_media_file_hash_mismatch_detection():
    """§6.3: File_Hash mismatch → ValueError."""
    from sgcp.media.transfer import reassemble_file
    from sgcp.packet.media   import MediaSegmentInner

    file_data = os.urandom(8192)
    segments  = list(segment_file(file_data))

    # Tamper with the segment data AFTER segmentation
    tampered = [
        MediaSegmentInner(
            media_type          = s.media_type,
            codec               = s.codec,
            segment_index       = s.segment_index,
            total_segments      = s.total_segments,
            byte_offset         = s.byte_offset,
            segment_byte_length = s.segment_byte_length,
            file_hash           = s.file_hash,
            segment_data        = b"TAMPERED" + s.segment_data[8:],
        ) for s in segments
    ]
    with pytest.raises(ValueError, match="File_Hash"):
        reassemble_file(tampered)


# ============================================================
# §11  State Transition Engine
# ============================================================

def test_transition_engine_normal():
    from sgcp.constants import TransitionEvent, StateStatus
    engine = StateTransitionEngine()
    assert engine.status == StateStatus.ACTIVE
    new_status = engine.evaluate(TransitionEvent.PACKET_ACCEPTED)
    assert new_status == StateStatus.ACTIVE


def test_transition_engine_revocation():
    from sgcp.constants import TransitionEvent, StateStatus
    from sgcp.exceptions import RevocationError
    engine = StateTransitionEngine()
    with pytest.raises(RevocationError):
        engine.evaluate(TransitionEvent.REVOCATION)
    assert engine.status == StateStatus.TERMINATED


def test_transition_engine_timeout_then_reauth():
    from sgcp.constants import TransitionEvent, StateStatus
    engine = StateTransitionEngine()
    engine.evaluate(TransitionEvent.TIMEOUT)
    assert engine.status == StateStatus.SUSPENDED
    engine.evaluate(TransitionEvent.REAUTHENTICATED)
    assert engine.status == StateStatus.ACTIVE

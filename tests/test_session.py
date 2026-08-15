"""
tests/test_session.py
=====================
Tests for sgcp.session: ReplayWindow, ContextTuple, EpochManager, SGCPSessionState.
"""

import pytest
from sgcp.session.replay   import ReplayWindow
from sgcp.session.context  import ContextTuple
from sgcp.session.epoch    import EpochManager
from sgcp.session.state    import SGCPSessionState
from sgcp.exceptions import ReplayError, SequenceTooOldError
from sgcp.constants  import Direction
from sgcp.crypto.kdf import derive_root_secret_classic, compute_context_binding

SESSION_ID  = b"\xBB" * 16
ROOT_SECRET = derive_root_secret_classic(
    b"A"*32, b"B"*32, b"C"*32, b"D"*32, b"E"*32
)
CONTEXT = compute_context_binding(1, "DEV-SRV", 6, 443, 9001, b"socket0", SESSION_ID)


# ============================================================
# ReplayWindow tests
# ============================================================

def test_replay_window_first_accept():
    w = ReplayWindow(window_size=64)
    w.check_and_accept(0)   # should not raise


def test_replay_window_sequential():
    w = ReplayWindow()
    for i in range(10):
        w.check_and_accept(i)
    assert w.window_high == 9


def test_replay_window_duplicate():
    w = ReplayWindow()
    w.check_and_accept(5)
    with pytest.raises(ReplayError):
        w.check_and_accept(5)


def test_replay_window_too_old():
    w = ReplayWindow(window_size=4)
    for i in range(10):
        w.check_and_accept(i)
    with pytest.raises(SequenceTooOldError):
        w.check_and_accept(3)


def test_replay_window_reset():
    w = ReplayWindow()
    w.check_and_accept(100)
    w.reset()
    assert w.window_high == -1
    w.check_and_accept(0)  # ok after reset


def test_replay_window_out_of_order_accepted():
    w = ReplayWindow(window_size=64)
    w.check_and_accept(10)
    w.check_and_accept(5)   # within window, not yet accepted


# ============================================================
# ContextTuple tests
# ============================================================

def test_context_prelim_hash():
    ctx = ContextTuple("DEV-1", 6, 443, 9000, b"sock01")
    h = ctx.compute_prelim_hash()
    assert len(h) == 32


def test_context_binding_requires_session_id():
    ctx = ContextTuple("DEV-1", 6, 443, 9000, b"sock01")
    with pytest.raises(ValueError):
        ctx.compute_binding()


def test_context_binding_with_session_id():
    ctx = ContextTuple("DEV-1", 6, 443, 9000, b"sock01", session_id=SESSION_ID)
    b = ctx.compute_binding()
    assert len(b) == 32


def test_context_binding_sensitive():
    ctx1 = ContextTuple("DEV-1", 6, 443, 9000, b"sock01", session_id=SESSION_ID)
    ctx2 = ContextTuple("DEV-2", 6, 443, 9000, b"sock01", session_id=SESSION_ID)
    assert ctx1.compute_binding() != ctx2.compute_binding()


# ============================================================
# EpochManager tests
# ============================================================

def test_epoch_manager_initial():
    em = EpochManager(ROOT_SECRET, CONTEXT)
    assert em.current_epoch == 0


def test_epoch_manager_rotate():
    em = EpochManager(ROOT_SECRET, CONTEXT)
    new = em.rotate_epoch(erase_old=False)
    assert new == 1
    assert em.current_epoch == 1


def test_epoch_keys_differ():
    em = EpochManager(ROOT_SECRET, CONTEXT)
    ek0 = em.get_epoch_state(Direction.CLIENT_TO_SERVER).epoch_key
    em.rotate_epoch(erase_old=False)
    ek1 = em.get_epoch_state(Direction.CLIENT_TO_SERVER).epoch_key
    assert ek0 != ek1


def test_epoch_erase_prevents_key_derivation():
    em = EpochManager(ROOT_SECRET, CONTEXT)
    state = em.get_epoch_state(Direction.CLIENT_TO_SERVER)
    state.erase()
    assert state.is_erased
    with pytest.raises(RuntimeError):
        state.derive_packet_key(0)


# ============================================================
# SGCPSessionState tests
# ============================================================

def test_session_state_initial():
    state = SGCPSessionState.initial(SESSION_ID, ROOT_SECRET, CONTEXT,
                                      Direction.CLIENT_TO_SERVER)
    assert state.epoch    == 0
    assert state.sequence == 0
    assert len(state.node_id) == 32


def test_session_state_advance():
    state = SGCPSessionState.initial(SESSION_ID, ROOT_SECRET, CONTEXT,
                                      Direction.CLIENT_TO_SERVER)
    old_node    = state.node_id
    old_chain   = state.chain_hash
    state.advance()
    assert state.sequence == 1
    assert state.node_id  != old_node
    assert state.chain_hash != old_chain


def test_session_state_new_epoch():
    state = SGCPSessionState.initial(SESSION_ID, ROOT_SECRET, CONTEXT,
                                      Direction.CLIENT_TO_SERVER)
    for _ in range(5):
        state.advance()
    new_ctx = compute_context_binding(1, "DEV-SRV", 6, 444, 9001, b"socket1", SESSION_ID)
    state.start_new_epoch(1, new_ctx)
    assert state.epoch    == 1
    assert state.sequence == 0
    assert state.context_binding == new_ctx

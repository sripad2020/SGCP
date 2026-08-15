"""
tests/test_graph.py
===================
Tests for sgcp.graph: SGCPNode, SGCPEdge, StateGraph.
"""

import pytest
from sgcp.constants import Direction, StateStatus, TransitionEvent, TransitionType
from sgcp.crypto.kdf import derive_root_secret_classic, compute_context_binding
from sgcp.graph.node import SGCPNode
from sgcp.graph.edge import SGCPEdge
from sgcp.graph.state_graph import StateGraph
from sgcp.exceptions import InvalidEdgeError


SESSION_ID = b"\xAA" * 16
CONTEXT    = compute_context_binding(1, "DEV-TEST", 6, 443, 9000, b"sock0001", SESSION_ID)


# ============================================================
# Node tests
# ============================================================

def test_node_creation():
    node = SGCPNode.create(
        session_id      = SESSION_ID,
        epoch           = 0,
        sequence        = 0,
        context_binding = CONTEXT,
        direction       = Direction.CLIENT_TO_SERVER,
        chain_hash      = b"\x00" * 32,
    )
    assert len(node.node_id) == 32
    assert len(node.key_id)  == 8
    assert node.state_status == StateStatus.ACTIVE


def test_node_ids_differ_by_sequence():
    n0 = SGCPNode.create(SESSION_ID, 0, 0, CONTEXT, Direction.CLIENT_TO_SERVER)
    n1 = SGCPNode.create(SESSION_ID, 0, 1, CONTEXT, Direction.CLIENT_TO_SERVER)
    assert n0.node_id != n1.node_id


def test_node_ids_differ_by_epoch():
    n0 = SGCPNode.create(SESSION_ID, 0, 5, CONTEXT, Direction.CLIENT_TO_SERVER)
    n1 = SGCPNode.create(SESSION_ID, 1, 5, CONTEXT, Direction.CLIENT_TO_SERVER)
    assert n0.node_id != n1.node_id


# ============================================================
# Edge tests
# ============================================================

def test_edge_normal_creation():
    n0 = SGCPNode.create(SESSION_ID, 0, 0, CONTEXT, Direction.CLIENT_TO_SERVER,
                         chain_hash=b"\x00"*32)
    n1 = SGCPNode.create(SESSION_ID, 0, 1, CONTEXT, Direction.CLIENT_TO_SERVER,
                         chain_hash=b"\x01"*32)
    edge = SGCPEdge.create_normal(n0, n1, aead_tag=b"\xFF"*16)
    assert edge.verify()


def test_edge_empty_auth_proof_fails():
    n0 = SGCPNode.create(SESSION_ID, 0, 0, CONTEXT, Direction.CLIENT_TO_SERVER)
    n1 = SGCPNode.create(SESSION_ID, 0, 1, CONTEXT, Direction.CLIENT_TO_SERVER)
    bad_edge = SGCPEdge(
        previous_node        = n0,
        next_node            = n1,
        sequence             = 0,
        authentication_proof = b"",  # empty — should fail verify()
    )
    assert not bad_edge.verify()


# ============================================================
# StateGraph tests
# ============================================================

def make_graph() -> StateGraph:
    return StateGraph(SESSION_ID, CONTEXT, Direction.CLIENT_TO_SERVER)


def test_graph_initial_node():
    g = make_graph()
    assert len(g) == 1
    assert g.current_node.sequence == 0
    assert g.current_node.epoch    == 0


def test_graph_grows_with_accept():
    g = make_graph()
    g.accept_packet(b"\xFF"*16, epoch=0, sequence=1)
    assert len(g) == 2
    assert g.current_node.sequence == 1


def test_graph_sequential_growth():
    g = make_graph()
    for i in range(1, 6):
        g.accept_packet(b"\xAB"*16, epoch=0, sequence=i)
    assert len(g) == 6
    assert g.current_node.sequence == 5


def test_graph_hash_chain_changes_each_step():
    g = make_graph()
    chain0 = g.current_node.chain_hash
    g.accept_packet(b"\xFF"*16, epoch=0, sequence=1)
    chain1 = g.current_node.chain_hash
    g.accept_packet(b"\xFF"*16, epoch=0, sequence=2)
    chain2 = g.current_node.chain_hash
    assert chain0 != chain1
    assert chain1 != chain2


def test_graph_c2s_and_s2c_diverge():
    """Two graphs for the same session but different directions produce different node IDs."""
    g_cs = StateGraph(SESSION_ID, CONTEXT, Direction.CLIENT_TO_SERVER)
    g_sc = StateGraph(SESSION_ID, CONTEXT, Direction.SERVER_TO_CLIENT)
    # N0 node_ids are computed from the same (session, epoch, seq) so they match
    # but chain_hashes differ due to direction_label
    assert g_cs.current_node.chain_hash != g_sc.current_node.chain_hash

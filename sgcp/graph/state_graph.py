"""
sgcp/graph/state_graph.py
=========================
SGCP State Graph with deterministic node creation and hash chain.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §7    State Graph Model
  §7.3  Deterministic State Derivation
  §7.4  Node and Edge Relationship
  §5.7  Phase 7 - Creation of the State Graph
  §13   Sender-Receiver Synchronization

Normal graph growth:
  N0 --E0--> N1 --E1--> N2 --E2--> N3 --E3--> N4 ...

The graph is reproducible from the authenticated state; it does not need to
be transmitted as a secret object.  Any endpoint that knows the session
Root Secret and Context_Binding can independently reproduce the entire graph.

Security rule (§16.4):
  Only ONE deterministically derived state is ever tested per packet.
  Attempting multiple candidate states is FORBIDDEN.
"""

from __future__ import annotations

from collections import deque
from typing import Iterator, Optional

from sgcp.constants import Direction, StateStatus, TransitionEvent, TransitionType
from sgcp.crypto.kdf import (
    compute_genesis_chain_hash,
    compute_chain_hash,
    compute_node_id,
)
from sgcp.exceptions import (
    InvalidNodeError,
    InvalidEdgeError,
    OracleAttemptError,
    StateMismatchError,
)
from sgcp.graph.node import SGCPNode
from sgcp.graph.edge import SGCPEdge


class StateGraph:
    """
    Per-direction state graph for an SGCP session.

    Maintains the linked list of nodes and edges, enforces hash-chain
    integrity, and exposes accept_packet() which is the single gatekeeper
    for state advancement.

    Parameters
    ----------
    session_id      : session identifier
    context_binding : initial Context_Binding
    direction       : CLIENT_TO_SERVER or SERVER_TO_CLIENT
    max_history     : how many old nodes/edges to keep in memory
                      (None = keep all; useful for debugging)
    """

    def __init__(
        self,
        session_id:      bytes,
        context_binding: bytes,
        direction:       int,
        max_history:     Optional[int] = 256,
    ) -> None:
        self._session_id      = session_id
        self._context_binding = context_binding
        self._direction       = direction
        self._max_history     = max_history

        # Build genesis node N0
        genesis_chain = compute_genesis_chain_hash(
            session_id,
            direction_label=bytes([direction]),
        )
        n0 = SGCPNode.create(
            session_id      = session_id,
            epoch           = 0,
            sequence        = 0,
            context_binding = context_binding,
            direction       = direction,
            chain_hash      = genesis_chain,
        )

        self._nodes: deque[SGCPNode] = deque([n0], maxlen=max_history)
        self._edges: deque[SGCPEdge] = deque(maxlen=max_history)
        self._current: SGCPNode      = n0

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def current_node(self) -> SGCPNode:
        """The current (head) node of the graph."""
        return self._current

    @property
    def direction(self) -> int:
        return self._direction

    @property
    def session_id(self) -> bytes:
        return self._session_id

    # ------------------------------------------------------------------
    # §7.4  accept_packet — the ONLY path to advance the graph
    # ------------------------------------------------------------------

    def accept_packet(
        self,
        aead_tag:            bytes,
        epoch:               int,
        sequence:            int,
        context_version:     Optional[bytes] = None,
        transition_type:     TransitionType  = TransitionType.NORMAL,
        transition_event:    TransitionEvent = TransitionEvent.PACKET_ACCEPTED,
    ) -> SGCPEdge:
        """
        Accept a packet and advance the state graph by one node.

        This is the SINGLE entry point for state advancement.  It:
          1. Validates the new node against the expected deterministic state.
          2. Builds N(k+1) from the session parameters.
          3. Creates E(k) with the AEAD tag as Authentication_Proof.
          4. Advances the current node pointer.

        Per §16.4: Only ONE candidate state is tested.  This method
        does NOT retry with different parameters — if the caller provides
        wrong parameters, InvalidEdgeError is raised and the packet
        MUST be discarded.

        Parameters
        ----------
        aead_tag         : 16-byte AEAD tag from the packet (auth proof)
        epoch            : epoch from packet header
        sequence         : sequence from packet header
        context_version  : Context_Binding at time of packet (default = current)
        transition_type  : NORMAL for data packets, EPOCH_BOUNDARY for rotations

        Returns
        -------
        The newly created SGCPEdge.
        """
        ctx = context_version or self._context_binding
        prev = self._current

        # Compute the expected next node_id deterministically
        expected_node_id = compute_node_id(self._session_id, epoch, sequence)

        # Build the next node
        new_chain = compute_chain_hash(
            prev_chain_hash = prev.chain_hash,
            node_id         = prev.node_id,
            sequence        = sequence,
            epoch           = epoch,
        )
        next_node = SGCPNode.create(
            session_id      = self._session_id,
            epoch           = epoch,
            sequence        = sequence,
            context_binding = ctx,
            direction       = self._direction,
            chain_hash      = new_chain,
        )

        # Verify node_id matches expectation
        if next_node.node_id != expected_node_id:
            raise InvalidNodeError(
                f"Node_ID mismatch: expected {expected_node_id.hex()}, "
                f"got {next_node.node_id.hex()}"
            )

        # Create edge
        edge = SGCPEdge(
            previous_node        = prev,
            next_node            = next_node,
            sequence             = prev.sequence,
            event                = transition_event,
            context_version      = ctx,
            transition_type      = transition_type,
            authentication_proof = aead_tag,
        )

        if not edge.verify():
            raise InvalidEdgeError("Edge consistency check failed")

        # Advance state
        self._nodes.append(next_node)
        self._edges.append(edge)
        self._current = next_node

        if transition_type == TransitionType.EPOCH_BOUNDARY:
            self._context_binding = ctx

        return edge

    # ------------------------------------------------------------------
    # Iteration
    # ------------------------------------------------------------------

    def nodes(self) -> list[SGCPNode]:
        """Return all remembered nodes (oldest first)."""
        return list(self._nodes)

    def edges(self) -> list[SGCPEdge]:
        """Return all remembered edges (oldest first)."""
        return list(self._edges)

    def __len__(self) -> int:
        """Number of nodes in the graph (including N0)."""
        return len(self._nodes)

    def __repr__(self) -> str:
        d = "C->S" if self._direction == Direction.CLIENT_TO_SERVER else "S->C"
        cur = self._current
        return (
            f"StateGraph({d} nodes={len(self)} "
            f"current=N{cur.sequence} epoch={cur.epoch})"
        )

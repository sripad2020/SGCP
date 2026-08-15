"""
sgcp/graph/node.py
==================
SGCP State Graph Node.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §7.1  Graph Nodes
  §5.7  Phase 7 - Creation of the State Graph

A node represents a valid cryptographic communication state.
Each node is identified by (Session_ID, Epoch, Sequence, Direction).

Node structure (§7.1):

  Node = {
      Node_ID         : H("SGCP_NODE"  || Session_ID || Epoch || Sequence),
      Session_ID      : <session identifier>,
      Epoch           : <epoch number>,
      Sequence        : <sequence number>,
      Context_Binding : <from Phase 6>,
      Key_ID          : H(Session_ID || Epoch || Direction || Sequence)[0:8],
      Direction       : Client->Server or Server->Client,
      State_Status    : ACTIVE,
      Chain_Hash      : <hash chain value>,
  }
"""

from __future__ import annotations

import dataclasses
from typing import Optional

from sgcp.constants import Direction, StateStatus, KEY_ID_LEN, CHAIN_HASH_LEN
from sgcp.crypto.kdf import compute_node_id, compute_key_id


@dataclasses.dataclass(frozen=True)
class SGCPNode:
    """
    An immutable SGCP state graph node (§7.1).

    Attributes
    ----------
    node_id         : H("SGCP_NODE" || Session_ID || Epoch || Sequence)
    session_id      : 128-bit session identifier
    epoch           : epoch number
    sequence        : sequence number this node corresponds to
    context_binding : Context_Binding at the time of node creation
    key_id          : truncated Key_ID
    direction       : traffic direction
    state_status    : ACTIVE / SUSPENDED / TERMINATED
    chain_hash      : hash-chain value linking this node to its predecessor
    """
    node_id:         bytes
    session_id:      bytes
    epoch:           int
    sequence:        int
    context_binding: bytes
    key_id:          bytes
    direction:       int
    state_status:    StateStatus = StateStatus.ACTIVE
    chain_hash:      bytes       = b""

    def __post_init__(self) -> None:
        if len(self.key_id) != KEY_ID_LEN:
            raise ValueError(f"key_id must be {KEY_ID_LEN} bytes")

    @classmethod
    def create(
        cls,
        session_id:      bytes,
        epoch:           int,
        sequence:        int,
        context_binding: bytes,
        direction:       int,
        chain_hash:      bytes = b"",
        state_status:    StateStatus = StateStatus.ACTIVE,
    ) -> "SGCPNode":
        """
        Deterministically create a node from session state.
        Node_ID and Key_ID are computed according to §7.1.
        """
        node_id = compute_node_id(session_id, epoch, sequence)
        key_id  = compute_key_id(session_id, epoch, direction, sequence)
        return cls(
            node_id         = node_id,
            session_id      = session_id,
            epoch           = epoch,
            sequence        = sequence,
            context_binding = context_binding,
            key_id          = key_id,
            direction       = direction,
            state_status    = state_status,
            chain_hash      = chain_hash,
        )

    @property
    def direction_label(self) -> str:
        if self.direction == Direction.CLIENT_TO_SERVER:
            return "C->S"
        return "S->C"

    def __repr__(self) -> str:
        return (
            f"SGCPNode(N{self.sequence} epoch={self.epoch} "
            f"{self.direction_label} status={self.state_status.value})"
        )

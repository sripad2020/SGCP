"""
sgcp/graph/edge.py
==================
SGCP State Graph Edge.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §7.2  Graph Edges
  §5.7  Phase 7 - state graph structure

An edge represents a permitted, cryptographically authenticated transition
between two nodes.

Edge structure (§7.2):

  E(k) = {
      Previous_Node      : N(k),
      Next_Node          : N(k+1),
      Sequence           : k,
      Event              : PACKET_ACCEPTED,
      Context_Version    : <current Context_Binding>,
      Transition_Type    : NORMAL,
      Authentication_Proof: AEAD_Tag(Packet(k)),
  }

The Authentication_Proof is the AEAD tag from the packet that caused
the transition.  It cannot be forged without knowledge of the Packet_Key.
"""

from __future__ import annotations

import dataclasses

from sgcp.constants import TransitionEvent, TransitionType
from sgcp.graph.node import SGCPNode


@dataclasses.dataclass(frozen=True)
class SGCPEdge:
    """
    An immutable SGCP state graph edge (§7.2).

    Attributes
    ----------
    previous_node      : source node N(k)
    next_node          : destination node N(k+1)
    sequence           : sequence number k
    event              : transition event type
    context_version    : Context_Binding at time of transition
    transition_type    : NORMAL / EPOCH_BOUNDARY / REAUTH / RECOVERY / REVOCATION
    authentication_proof: AEAD tag of the packet causing this transition
    """
    previous_node:       SGCPNode
    next_node:           SGCPNode
    sequence:            int
    event:               TransitionEvent = TransitionEvent.PACKET_ACCEPTED
    context_version:     bytes           = b""
    transition_type:     TransitionType  = TransitionType.NORMAL
    authentication_proof: bytes          = b""

    def verify(self) -> bool:
        """
        Verify internal consistency of the edge.

        The edge is consistent if:
          - previous_node.sequence + 1 == next_node.sequence  (for NORMAL)
          - next_node.epoch >= previous_node.epoch
          - authentication_proof is non-empty

        Full cryptographic verification of the proof requires access to the
        Packet_Key, which is done in StateGraph.accept_packet().
        """
        if self.transition_type == TransitionType.NORMAL:
            if self.next_node.sequence != self.previous_node.sequence + 1:
                return False

        if self.next_node.epoch < self.previous_node.epoch:
            return False

        if not self.authentication_proof:
            return False

        return True

    @classmethod
    def create_normal(
        cls,
        previous_node:       SGCPNode,
        next_node:           SGCPNode,
        aead_tag:            bytes,
        context_version:     bytes = b"",
    ) -> "SGCPEdge":
        """Create a normal PACKET_ACCEPTED edge."""
        return cls(
            previous_node       = previous_node,
            next_node           = next_node,
            sequence            = previous_node.sequence,
            event               = TransitionEvent.PACKET_ACCEPTED,
            context_version     = context_version,
            transition_type     = TransitionType.NORMAL,
            authentication_proof= aead_tag,
        )

    @classmethod
    def create_epoch_boundary(
        cls,
        previous_node: SGCPNode,
        next_node:     SGCPNode,
        mac:           bytes,
    ) -> "SGCPEdge":
        """Create an epoch-boundary edge (key rotation or context change)."""
        return cls(
            previous_node       = previous_node,
            next_node           = next_node,
            sequence            = previous_node.sequence,
            event               = TransitionEvent.KEY_ROTATION,
            context_version     = next_node.context_binding,
            transition_type     = TransitionType.EPOCH_BOUNDARY,
            authentication_proof= mac,
        )

    def __repr__(self) -> str:
        return (
            f"SGCPEdge(N{self.previous_node.sequence}"
            f"->N{self.next_node.sequence} "
            f"{self.transition_type.value})"
        )

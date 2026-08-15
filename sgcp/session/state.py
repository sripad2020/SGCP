"""
sgcp/session/state.py
=====================
Complete per-direction session state for SGCP.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.5   Phase 5  - Session Creation
  §5.10  Phase 10 - State Advancement
  §13    Sender-Receiver Synchronization
  §15    Complete State Model

Per §15 the complete state record per direction is:

  Session_ID, Epoch, Sequence, Direction, Context_Binding,
  Node_ID, State_Status, Chain_Hash, Key_ID, Trust_State,
  Replay_Window, Root_Secret (never transmitted)

The state is maintained identically on both endpoints (sender and receiver)
through deterministic derivation — no explicit state messages are required
for normal operation (§13).
"""

from __future__ import annotations

import dataclasses
import time
from typing import Optional

from sgcp.constants import (
    Direction,
    StateStatus,
    SGCP_VERSION,
    SESSION_ID_LEN,
)
from sgcp.crypto.kdf import (
    compute_node_id,
    compute_genesis_chain_hash,
    compute_chain_hash,
    compute_key_id,
)
from sgcp.session.replay import ReplayWindow
from sgcp.session.context import ContextTuple


@dataclasses.dataclass
class SGCPSessionState:
    """
    Complete per-direction SGCP session state (§15).

    This is the authoritative record maintained by both endpoints.
    Because all fields are deterministically derived, both sides stay
    in sync without exchanging explicit state messages.

    Attributes
    ----------
    session_id      : 128-bit session identifier
    root_secret     : session Root Secret (MUST never be transmitted)
    epoch           : current epoch number
    sequence        : next outgoing / last accepted sequence number
    direction       : CLIENT_TO_SERVER or SERVER_TO_CLIENT
    context_binding : current Context_Binding hash
    node_id         : current Node_ID in the state graph
    state_status    : ACTIVE / SUSPENDED / TERMINATED
    chain_hash      : current hash-chain value
    key_id          : Key_ID for the next packet
    trust_state     : opaque trust-level indicator (0=full, higher=degraded)
    replay_window   : ReplayWindow instance
    created_at      : session creation timestamp
    packet_count    : number of packets sent/received in this direction
    """

    session_id:      bytes
    root_secret:     bytes
    epoch:           int
    sequence:        int
    direction:       int
    context_binding: bytes
    node_id:         bytes
    state_status:    StateStatus          = StateStatus.ACTIVE
    chain_hash:      bytes               = b""
    key_id:          bytes               = b""
    trust_state:     int                 = 0
    replay_window:   ReplayWindow        = dataclasses.field(
        default_factory=ReplayWindow
    )
    created_at:      float               = dataclasses.field(
        default_factory=time.monotonic
    )
    packet_count:    int                 = 0

    def __post_init__(self) -> None:
        if len(self.session_id) != SESSION_ID_LEN:
            raise ValueError(f"session_id must be {SESSION_ID_LEN} bytes")

    # ------------------------------------------------------------------
    # §5.10  State Advancement
    # ------------------------------------------------------------------

    def advance(self) -> None:
        """
        Advance the session state after a successful packet.

          Sequence  += 1
          Node_ID    = H("SGCP_NODE" || Session_ID || Epoch || Sequence)
          chain_hash = H("SGCP_CHAIN" || prev_chain_hash || prev_node_id
                          || Sequence || Epoch)
          key_id     = compute_key_id(...)
          packet_count += 1

        Both endpoints call this identically after every successful
        packet, maintaining synchronisation without extra messages (§13).
        """
        old_node_id   = self.node_id
        old_chain     = self.chain_hash
        new_seq       = self.sequence + 1

        # §7.1 Node_ID
        new_node_id   = compute_node_id(self.session_id, self.epoch, new_seq)

        # §5.7 Hash chain
        new_chain     = compute_chain_hash(
            prev_chain_hash = old_chain,
            node_id         = old_node_id,
            sequence        = new_seq,
            epoch           = self.epoch,
        )

        # §6.1 Key_ID for the NEXT packet
        new_key_id    = compute_key_id(
            session_id = self.session_id,
            epoch      = self.epoch,
            direction  = self.direction,
            sequence   = new_seq,
        )

        self.sequence     = new_seq
        self.node_id      = new_node_id
        self.chain_hash   = new_chain
        self.key_id       = new_key_id
        self.packet_count += 1

    # ------------------------------------------------------------------
    # Epoch transition helpers
    # ------------------------------------------------------------------

    def start_new_epoch(self, new_epoch: int, new_context_binding: bytes) -> None:
        """
        Reset state for a new epoch (§10).

          - epoch              ← new_epoch
          - sequence           ← 0
          - context_binding    ← new_context_binding
          - node_id            ← N0' for the new epoch
          - chain_hash         ← genesis for the new epoch
          - replay_window.reset()
        """
        self.epoch            = new_epoch
        self.sequence         = 0
        self.context_binding  = new_context_binding

        # Recompute N0 for the new epoch
        self.node_id          = compute_node_id(
            self.session_id, new_epoch, 0
        )
        self.chain_hash       = compute_genesis_chain_hash(
            self.session_id,
            direction_label=bytes([self.direction]),
        )
        self.key_id           = compute_key_id(
            self.session_id, new_epoch, self.direction, 0
        )
        # Reset replay window per §5.11
        self.replay_window.reset()

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    @classmethod
    def initial(
        cls,
        session_id:      bytes,
        root_secret:     bytes,
        context_binding: bytes,
        direction:       int,
    ) -> "SGCPSessionState":
        """
        Create the initial N0 state for a new session (§5.5 / §5.7).

          Epoch     = 0
          Sequence  = 0
          Node_ID   = H("SGCP_NODE" || Session_ID || 0 || 0)
          chain_hash = H("SGCP_CHAIN_GENESIS" || Session_ID)
        """
        node_id    = compute_node_id(session_id, 0, 0)
        chain_hash = compute_genesis_chain_hash(
            session_id,
            direction_label=bytes([direction]),
        )
        key_id     = compute_key_id(session_id, 0, direction, 0)

        return cls(
            session_id      = session_id,
            root_secret     = root_secret,
            epoch           = 0,
            sequence        = 0,
            direction       = direction,
            context_binding = context_binding,
            node_id         = node_id,
            chain_hash      = chain_hash,
            key_id          = key_id,
        )

    def __repr__(self) -> str:
        d = "C->S" if self.direction == Direction.CLIENT_TO_SERVER else "S->C"
        return (
            f"SGCPSessionState({d} epoch={self.epoch} seq={self.sequence} "
            f"status={self.state_status.value})"
        )

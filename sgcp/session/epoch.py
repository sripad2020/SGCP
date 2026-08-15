"""
sgcp/session/epoch.py
=====================
Epoch management for SGCP sessions.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §10    Epoch Architecture
  §10.1  Context Change  →  Epoch trigger
  §10.2  Key Rotation    →  Epoch trigger
  §12    Session Recovery →  Epoch trigger

An epoch is a cryptographic generation.  Each epoch possesses:
  - A distinct Epoch Key (derived from Root Secret + Epoch number + Context_Binding)
  - Packet keys for all packets in the epoch
  - An independent sequence counter per direction

A new epoch is created on:
  - Key-rotation event (§10.2)
  - Context change requiring reauthentication (§10.1)
  - Session recovery (§12)

Old Epoch Keys SHOULD be erased after epoch transition (forward secrecy).
"""

from __future__ import annotations

import dataclasses
import os
import time
from typing import Optional

from sgcp.constants import Direction, KEY_LENGTH
from sgcp.crypto.kdf import derive_epoch_key, derive_packet_key, derive_transform_state
from sgcp.session.replay import ReplayWindow


@dataclasses.dataclass
class EpochState:
    """
    State for one epoch in one direction.

    Attributes
    ----------
    epoch           : epoch number
    epoch_key       : 32-byte derived Epoch Key
    sequence        : next sequence number to use / expect
    direction       : Direction.CLIENT_TO_SERVER or SERVER_TO_CLIENT
    replay_window   : ReplayWindow for incoming packets
    created_at      : monotonic time of epoch creation
    """
    epoch:          int
    epoch_key:      bytes
    sequence:       int          = 0
    direction:      int          = Direction.CLIENT_TO_SERVER
    replay_window:  ReplayWindow = dataclasses.field(default_factory=ReplayWindow)
    created_at:     float        = dataclasses.field(default_factory=time.monotonic)
    _erased:        bool         = dataclasses.field(default=False, repr=False)

    def derive_packet_key(self, seq: Optional[int] = None) -> bytes:
        """Derive Packet_Key for a given sequence number."""
        if self._erased:
            raise RuntimeError("Epoch key has been erased (forward secrecy)")
        s = seq if seq is not None else self.sequence
        return derive_packet_key(self.epoch_key, self.direction, s)

    def derive_transform_state(self, length: int, seq: Optional[int] = None) -> bytes:
        """Derive Transform_State for a given sequence number."""
        if self._erased:
            raise RuntimeError("Epoch key has been erased (forward secrecy)")
        s = seq if seq is not None else self.sequence
        return derive_transform_state(self.epoch_key, s, self.direction, length)

    def erase(self) -> None:
        """
        Erase the Epoch Key from memory.

        Old Epoch Keys SHOULD be erased after epoch transition (§10).
        After erasure, no further key derivations are possible.
        """
        if not self._erased:
            # Overwrite with zeros before deleting
            self.epoch_key = bytes(KEY_LENGTH)
            self._erased   = True

    @property
    def is_erased(self) -> bool:
        return self._erased


class EpochManager:
    """
    Manages epoch lifecycle for a full-duplex SGCP session.

    Maintains independent EpochState for each direction (§5.5):
      Direction.CLIENT_TO_SERVER
      Direction.SERVER_TO_CLIENT

    Parameters
    ----------
    root_secret     : session Root Secret (from §8.1)
    context_binding : Context_Binding hash (from §5.6)
    """

    def __init__(self, root_secret: bytes, context_binding: bytes) -> None:
        self._root_secret      = root_secret
        self._context_binding  = context_binding
        self._current_epoch    = 0
        self._history: list[dict] = []  # archived epoch records

        # Create Epoch 0 for both directions
        self._epochs: dict[int, EpochState] = {
            Direction.CLIENT_TO_SERVER: self._create_epoch(
                0, Direction.CLIENT_TO_SERVER
            ),
            Direction.SERVER_TO_CLIENT: self._create_epoch(
                0, Direction.SERVER_TO_CLIENT
            ),
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _create_epoch(self, epoch_num: int, direction: int) -> EpochState:
        key = derive_epoch_key(self._root_secret, epoch_num, self._context_binding)
        return EpochState(
            epoch     = epoch_num,
            epoch_key = key,
            sequence  = 0,
            direction = direction,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def current_epoch(self) -> int:
        """Current epoch number."""
        return self._current_epoch

    def get_epoch_state(self, direction: int) -> EpochState:
        """Return the active EpochState for *direction*."""
        return self._epochs[direction]

    def advance_sequence(self, direction: int) -> int:
        """
        Atomically read and advance the sequence counter for *direction*.

        Returns the sequence number that was just consumed.
        """
        state = self._epochs[direction]
        seq = state.sequence
        state.sequence += 1
        return seq

    def rotate_epoch(self, erase_old: bool = True) -> int:
        """
        Advance to a new epoch (§10.2).

          1. Archive current epoch states (optional: erase keys)
          2. Increment epoch counter
          3. Derive new Epoch Keys for both directions
          4. Reset sequence counters and replay windows

        Returns the new epoch number.

        Per §5.11: A new epoch resets the replay window for that direction.
        """
        old_epoch = self._current_epoch
        new_epoch = old_epoch + 1

        # Archive old
        for direction, state in self._epochs.items():
            self._history.append({
                "epoch":     old_epoch,
                "direction": direction,
                "seq_high":  state.sequence,
            })
            if erase_old:
                state.erase()

        # Create new epoch states
        self._current_epoch = new_epoch
        self._epochs = {
            Direction.CLIENT_TO_SERVER: self._create_epoch(
                new_epoch, Direction.CLIENT_TO_SERVER
            ),
            Direction.SERVER_TO_CLIENT: self._create_epoch(
                new_epoch, Direction.SERVER_TO_CLIENT
            ),
        }
        return new_epoch

    def update_context_binding(
        self,
        new_context_binding: bytes,
        erase_old: bool = True,
    ) -> int:
        """
        Trigger an epoch rotation due to a context change (§10.1).

        Updates the context_binding used for future Epoch Key derivation
        and rotates to a new epoch.

        Returns the new epoch number.
        """
        self._context_binding = new_context_binding
        return self.rotate_epoch(erase_old=erase_old)

    def epoch_history(self) -> list[dict]:
        """Return a copy of archived epoch records."""
        return list(self._history)

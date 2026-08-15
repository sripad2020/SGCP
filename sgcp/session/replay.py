"""
sgcp/session/replay.py
======================
Sliding-window replay protection per §5.11.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.11  Phase 11 - Replay Protection

Algorithm (§5.11):
  Each endpoint maintains a replay window per (Session_ID, Epoch, Direction).

    Window_High = highest accepted Sequence number
    Window_Bits = a bitmap covering [Window_High - W + 1, Window_High]

  where W is the configured window size (RECOMMENDED: W >= 64).

  Upon receipt of a packet with Sequence S:
    - If S <= Window_High - W        : DISCARD (too old)
    - If S is within window & bit set: DISCARD (duplicate)
    - If S > Window_High             : advance Window_High, set bit
    - If S is within window & bit=0  : accept, set bit

  A new epoch resets the replay window for that direction.
"""

from __future__ import annotations

from sgcp.constants import DEFAULT_REPLAY_WINDOW
from sgcp.exceptions import ReplayError, SequenceTooOldError


class ReplayWindow:
    """
    Per-direction sliding-window replay protection.

    Parameters
    ----------
    window_size : W (RECOMMENDED >= 64, per §5.11)
    """

    def __init__(self, window_size: int = DEFAULT_REPLAY_WINDOW) -> None:
        if window_size < 1:
            raise ValueError("window_size must be >= 1")
        self._W    = window_size
        self._high = -1               # highest accepted sequence
        self._bits: dict[int, bool] = {}  # seq → True means accepted

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def check_and_accept(self, sequence: int) -> None:
        """
        Validate *sequence* against the replay window and mark it accepted.

        Raises
        ------
        SequenceTooOldError — sequence is below the window (too old)
        ReplayError         — sequence has already been accepted
        """
        if self._high == -1:
            # First packet ever
            self._high = sequence
            self._bits[sequence] = True
            return

        lower_bound = self._high - self._W + 1

        if sequence <= lower_bound - 1:
            raise SequenceTooOldError(
                f"Sequence {sequence} is below replay window lower bound {lower_bound}"
            )

        if sequence <= self._high:
            # Within window
            if self._bits.get(sequence, False):
                raise ReplayError(
                    f"Sequence {sequence} is a replay (already accepted)"
                )
            self._bits[sequence] = True
        else:
            # Advance window
            old_high = self._high
            self._high = sequence
            self._bits[sequence] = True
            # Evict entries outside the new window
            new_lower = self._high - self._W + 1
            for seq in list(self._bits.keys()):
                if seq < new_lower:
                    del self._bits[seq]

    def reset(self) -> None:
        """
        Reset the replay window.

        Per §5.11: A new epoch resets the replay window for that direction.
        """
        self._high = -1
        self._bits.clear()

    @property
    def window_high(self) -> int:
        """Highest accepted sequence number (-1 if no packet accepted yet)."""
        return self._high

    @property
    def window_size(self) -> int:
        """Configured window size W."""
        return self._W

    def is_accepted(self, sequence: int) -> bool:
        """Return True if *sequence* has already been accepted."""
        return self._bits.get(sequence, False)

    def __repr__(self) -> str:
        return (
            f"ReplayWindow(W={self._W}, high={self._high}, "
            f"entries={len(self._bits)})"
        )

"""
sgcp/protocol/transition.py
============================
State Transition Engine and Trust Engine for SGCP.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §11    State Transition Engine
  §11.1  Transition Events
  §11.2  Transition Examples
  §5.12  Phase 12 - Continuous Context Monitoring
  §10.1  Context Change
  §10.2  Key Rotation

Transition Events (§11.1):
  PACKET_ACCEPTED  — successful decryption + verification → advance state
  KEY_ROTATION     — proactive key rotation → new epoch
  CONTEXT_CHANGED  — context change detected → trust engine evaluation
  REAUTHENTICATED  — reauth completed → resume
  SESSION_RECOVERY — reconnect + new epoch
  TIMEOUT          — inactivity timeout → reauth or terminate
  POLICY_CHANGE    — policy update → epoch boundary
  REVOCATION       — device/cert revoked → terminate

Trust Engine responses (§5.12):
  ACCEPT  → continue normally
  REAUTH  → initiate reauthentication
  REVOKE  → terminate session
"""

from __future__ import annotations

import logging
from typing import Callable, Optional

from sgcp.constants import (
    TrustDecision,
    TransitionEvent,
    TransitionType,
    StateStatus,
    Direction,
)
from sgcp.exceptions import (
    StateTransitionError,
    PolicyViolationError,
    ContextViolationError,
    RevocationError,
)
from sgcp.session.context import ContextChangeEvent

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# §11.1  Transition event handler type
# ---------------------------------------------------------------------------

TrustPolicy = Callable[[ContextChangeEvent], TrustDecision]


def default_trust_policy(event: ContextChangeEvent) -> TrustDecision:
    """
    Default trust policy (§5.12):
      - Critical field changes (device_id, protocol, socket_id) → REAUTH
      - Port-only changes → ACCEPT
      - Other → ACCEPT
    """
    if event.is_critical:
        logger.warning("Critical context change: %s", event.changed_fields)
        return TrustDecision.REAUTH
    if event.is_port_only:
        logger.info("Port-only context change: %s", event.changed_fields)
        return TrustDecision.ACCEPT
    return TrustDecision.ACCEPT


# ---------------------------------------------------------------------------
# §11  State Transition Engine
# ---------------------------------------------------------------------------

class StateTransitionEngine:
    """
    Evaluates transition events and determines whether they are permitted.

    Maintains the allowed set of transitions per (current_state, event) pair.
    Calls the configured trust policy for context-change events.

    Parameters
    ----------
    trust_policy : callable(ContextChangeEvent) -> TrustDecision
    """

    # Allowed transitions: (status, event) → new status
    _ALLOWED: dict[tuple[StateStatus, TransitionEvent], StateStatus] = {
        (StateStatus.ACTIVE,    TransitionEvent.PACKET_ACCEPTED):  StateStatus.ACTIVE,
        (StateStatus.ACTIVE,    TransitionEvent.KEY_ROTATION):     StateStatus.ACTIVE,
        (StateStatus.ACTIVE,    TransitionEvent.CONTEXT_CHANGED):  StateStatus.ACTIVE,
        (StateStatus.ACTIVE,    TransitionEvent.REAUTHENTICATED):  StateStatus.ACTIVE,
        (StateStatus.ACTIVE,    TransitionEvent.SESSION_RECOVERY): StateStatus.ACTIVE,
        (StateStatus.ACTIVE,    TransitionEvent.TIMEOUT):          StateStatus.SUSPENDED,
        (StateStatus.ACTIVE,    TransitionEvent.POLICY_CHANGE):    StateStatus.ACTIVE,
        (StateStatus.ACTIVE,    TransitionEvent.REVOCATION):       StateStatus.TERMINATED,
        (StateStatus.SUSPENDED, TransitionEvent.REAUTHENTICATED):  StateStatus.ACTIVE,
        (StateStatus.SUSPENDED, TransitionEvent.SESSION_RECOVERY): StateStatus.ACTIVE,
        (StateStatus.SUSPENDED, TransitionEvent.REVOCATION):       StateStatus.TERMINATED,
        (StateStatus.SUSPENDED, TransitionEvent.TIMEOUT):          StateStatus.TERMINATED,
    }

    def __init__(
        self,
        trust_policy: TrustPolicy = default_trust_policy,
    ) -> None:
        self._policy      = trust_policy
        self._current_status = StateStatus.ACTIVE

    @property
    def status(self) -> StateStatus:
        return self._current_status

    def evaluate(
        self,
        event:          TransitionEvent,
        context_event:  Optional[ContextChangeEvent] = None,
    ) -> StateStatus:
        """
        Evaluate a transition event and update internal status.

        Raises StateTransitionError if the transition is not permitted.
        Raises ContextViolationError if trust policy returns REVOKE.
        """
        key = (self._current_status, event)

        if key not in self._ALLOWED:
            raise StateTransitionError(
                f"Transition not allowed: {self._current_status.value} + "
                f"{event.value}"
            )

        # For context-change events, run through the trust engine (§5.12)
        if event == TransitionEvent.CONTEXT_CHANGED and context_event is not None:
            decision = self._policy(context_event)
            if decision == TrustDecision.REVOKE:
                self._current_status = StateStatus.TERMINATED
                raise ContextViolationError(
                    f"Context change triggered REVOKE: {context_event.changed_fields}"
                )
            if decision == TrustDecision.REAUTH:
                logger.info("Trust engine: REAUTH required")
                # Status stays ACTIVE but reauth must be initiated by caller
                return self._current_status

        if event == TransitionEvent.REVOCATION:
            self._current_status = StateStatus.TERMINATED
            raise RevocationError("Session revoked by transition engine")

        new_status = self._ALLOWED[key]
        logger.debug(
            "Transition: %s + %s → %s",
            self._current_status.value, event.value, new_status.value,
        )
        self._current_status = new_status
        return new_status

    def reset_to_active(self) -> None:
        """Force status to ACTIVE (called after successful session recovery)."""
        self._current_status = StateStatus.ACTIVE

    def terminate(self) -> None:
        """Force termination."""
        self._current_status = StateStatus.TERMINATED


# ---------------------------------------------------------------------------
# §10.2 / §11  Key rotation flow helpers
# ---------------------------------------------------------------------------

class KeyRotationCoordinator:
    """
    Coordinates the 4-step key rotation flow (§10.2).

    Steps:
      (1) Sender sends KEY_ROTATION packet with rotation_mac
      (2) Receiver verifies rotation_mac
      (3) Both advance to new Epoch
      (4) Both reset sequence numbers and replay windows
    """

    def __init__(self, epoch_manager) -> None:
        self._epoch_manager = epoch_manager
        self._pending_epoch: Optional[int] = None

    def initiate_rotation(self) -> dict:
        """
        Prepare a key rotation.  Returns metadata to include in the
        KEY_ROTATION packet.
        """
        current_epoch = self._epoch_manager.current_epoch
        next_epoch    = current_epoch + 1
        self._pending_epoch = next_epoch

        from sgcp.crypto.kdf import compute_key_rotation_mac
        from sgcp.session.epoch import EpochState
        cs_state = self._epoch_manager.get_epoch_state(Direction.CLIENT_TO_SERVER)
        mac = compute_key_rotation_mac(
            cs_state.epoch_key, b"", next_epoch
        )
        return {
            "current_epoch": current_epoch,
            "next_epoch":    next_epoch,
            "rotation_mac":  mac,
        }

    def complete_rotation(self, erase_old: bool = True) -> int:
        """
        Complete the epoch rotation.  Returns the new epoch number.
        """
        new_epoch = self._epoch_manager.rotate_epoch(erase_old=erase_old)
        self._pending_epoch = None
        return new_epoch

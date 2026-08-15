"""
sgcp/exceptions.py
==================
All SGCP protocol exception classes.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
"""

from __future__ import annotations


class SGCPError(Exception):
    """Base class for all SGCP exceptions."""


# ---------------------------------------------------------------------------
# Authentication and certificate errors  (§4, §5.3)
# ---------------------------------------------------------------------------
class AuthenticationError(SGCPError):
    """Raised when certificate validation or challenge-response fails."""


class CertificateError(SGCPError):
    """Raised when an X.509 certificate is invalid, expired, or revoked."""


class ChallengeResponseError(SGCPError):
    """Raised when the challenge-response signature verification fails."""


# ---------------------------------------------------------------------------
# Cryptographic errors  (§8, §9)
# ---------------------------------------------------------------------------
class DecryptionError(SGCPError):
    """Raised when AEAD decryption / tag verification fails.
    
    Per §16.4: The receiver MUST NOT retry with alternate states.
    The packet MUST be silently discarded.
    """


class KeyDerivationError(SGCPError):
    """Raised when a KDF operation fails."""


# ---------------------------------------------------------------------------
# State graph errors  (§7, §11)
# ---------------------------------------------------------------------------
class StateTransitionError(SGCPError):
    """Raised when a requested state transition is not permitted."""


class StateMismatchError(SGCPError):
    """Raised when sender/receiver state diverges irrecoverably (§13)."""


class InvalidNodeError(SGCPError):
    """Raised when a graph node cannot be validated."""


class InvalidEdgeError(SGCPError):
    """Raised when an edge authentication proof fails."""


# ---------------------------------------------------------------------------
# Packet errors  (§6)
# ---------------------------------------------------------------------------
class PacketParseError(SGCPError):
    """Raised when a wire packet cannot be parsed."""


class InvalidPacketTypeError(SGCPError):
    """Raised when an unknown or unexpected packet type is received."""


class PacketChecksumError(SGCPError):
    """Raised when the header CRC-16 does not match."""


class KeyIDMismatchError(SGCPError):
    """Raised when the received Key_ID does not match the expected value.
    
    Per §5.9 step 5: If it does not match, the packet MUST be discarded.
    """


# ---------------------------------------------------------------------------
# Replay protection errors  (§5.11)
# ---------------------------------------------------------------------------
class ReplayError(SGCPError):
    """Raised when a packet is detected as a replay."""


class SequenceTooOldError(ReplayError):
    """Raised when sequence number falls outside the replay window."""


# ---------------------------------------------------------------------------
# Session errors  (§12, §13)
# ---------------------------------------------------------------------------
class SessionExpiredError(SGCPError):
    """Raised when a session has exceeded its configured lifetime."""


class SessionNotFoundError(SGCPError):
    """Raised when a Session_ID cannot be located."""


class RecoveryError(SGCPError):
    """Raised when session recovery authentication fails."""


# ---------------------------------------------------------------------------
# Epoch errors  (§10)
# ---------------------------------------------------------------------------
class EpochError(SGCPError):
    """Raised on epoch-related errors (e.g. wrong-epoch packet)."""


class EpochBoundaryViolation(EpochError):
    """Raised when a packet from an old epoch is received in a new epoch.
    
    Per §10: old-epoch packets MUST NOT be accepted in a new epoch.
    """


# ---------------------------------------------------------------------------
# Context / trust errors  (§5.12)
# ---------------------------------------------------------------------------
class ContextViolationError(SGCPError):
    """Raised when a context change triggers REVOKE."""


class PolicyViolationError(SGCPError):
    """Raised when a packet or transition violates the session policy."""


# ---------------------------------------------------------------------------
# Security rule violations  (§16)
# ---------------------------------------------------------------------------
class OracleAttemptError(SGCPError):
    """Raised if code attempts multiple candidate states — forbidden by §16.4."""


class RevocationError(SGCPError):
    """Raised when a certificate or session is revoked."""

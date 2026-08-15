"""
sgcp/session/context.py
=======================
Device-Port-Socket context binding for SGCP sessions.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.2  Phase 2  - Initial Connection (Prelim_Context_Hash)
  §5.6  Phase 6  - Device-Port-Socket Context (Context_Binding)
  §5.12 Phase 12 - Continuous Context Monitoring

Context fields (§5.6):
  Version    (SGCP version integer)
  Device_ID  (stable device identifier)
  Protocol   (transport protocol, e.g., 6=TCP, 17=UDP)
  Local_Port (16-bit port number)
  Remote_Port(16-bit port number)
  Socket_ID  (implementation-specific socket cookie)
  Session_ID (from Phase 5)

The Context_Binding is computed as H("SGCP_CTX_BIND_v1" || all fields),
and is an input to ALL epoch-key derivations, binding every packet key
to the communication environment.
"""

from __future__ import annotations

import dataclasses
from typing import Optional

from sgcp.constants import SGCP_VERSION, Protocol
from sgcp.crypto.kdf import (
    compute_context_binding,
    compute_prelim_context_hash,
)


@dataclasses.dataclass
class ContextTuple:
    """
    The communication context tuple (§5.2 / §5.6).

    Attributes
    ----------
    device_id   : Stable device identifier (string)
    protocol    : Transport protocol number (6=TCP, 17=UDP)
    local_port  : Local port number (0–65535)
    remote_port : Remote port number (0–65535)
    socket_id   : Implementation-specific socket cookie (bytes)
    session_id  : Session_ID from Phase 5 (bytes, may be None pre-session)
    version     : SGCP version (default 1)
    """
    device_id:   str
    protocol:    int
    local_port:  int
    remote_port: int
    socket_id:   bytes
    session_id:  Optional[bytes] = None
    version:     int = SGCP_VERSION

    def __post_init__(self) -> None:
        if not self.device_id:
            raise ValueError("device_id must not be empty")
        if not (0 <= self.local_port <= 65535):
            raise ValueError("local_port must be in [0, 65535]")
        if not (0 <= self.remote_port <= 65535):
            raise ValueError("remote_port must be in [0, 65535]")

    def compute_prelim_hash(self) -> bytes:
        """
        Prelim_Context_Hash = H("SGCP_CTX_v1" || Device_ID || Protocol
                                || Local_Port || Remote_Port || Socket_ID)

        Computed during Phase 2 before Session_ID is known (§5.2).
        """
        return compute_prelim_context_hash(
            device_id   = self.device_id,
            protocol    = self.protocol,
            local_port  = self.local_port,
            remote_port = self.remote_port,
            socket_id   = self.socket_id,
        )

    def compute_binding(self) -> bytes:
        """
        Context_Binding = H("SGCP_CTX_BIND_v1" || Version || Device_ID
                             || Protocol || Local_Port || Remote_Port
                             || Socket_ID || Session_ID)

        Computed during Phase 6 after Session_ID is known (§5.6).
        Raises ValueError if session_id is not set.
        """
        if self.session_id is None:
            raise ValueError(
                "session_id must be set before computing Context_Binding (Phase 6)"
            )
        return compute_context_binding(
            version     = self.version,
            device_id   = self.device_id,
            protocol    = self.protocol,
            local_port  = self.local_port,
            remote_port = self.remote_port,
            socket_id   = self.socket_id,
            session_id  = self.session_id,
        )

    def with_session_id(self, session_id: bytes) -> "ContextTuple":
        """Return a new ContextTuple with session_id set."""
        import dataclasses
        return dataclasses.replace(self, session_id=session_id)


@dataclasses.dataclass
class ContextMonitor:
    """
    Tracks context changes for continuous monitoring (§5.12).

    The trust engine evaluates changes and returns one of:
      ACCEPT  → continue normally
      REAUTH  → trigger reauthentication
      REVOKE  → terminate session
    """
    initial_context:  ContextTuple
    current_context:  Optional[ContextTuple] = None
    change_count:     int = 0

    def __post_init__(self) -> None:
        if self.current_context is None:
            self.current_context = self.initial_context

    def update(self, new_context: ContextTuple) -> "ContextChangeEvent":
        """Record a context update and return a change event for the trust engine."""
        old = self.current_context
        self.current_context = new_context
        self.change_count += 1

        changed_fields = []
        for field in dataclasses.fields(ContextTuple):
            fname = field.name
            if getattr(old, fname) != getattr(new_context, fname):
                changed_fields.append(fname)

        return ContextChangeEvent(
            old_context     = old,
            new_context     = new_context,
            changed_fields  = changed_fields,
            change_index    = self.change_count,
        )


@dataclasses.dataclass
class ContextChangeEvent:
    """Describes a single context-change event for the trust engine (§5.12)."""
    old_context:    ContextTuple
    new_context:    ContextTuple
    changed_fields: list[str]
    change_index:   int

    @property
    def is_critical(self) -> bool:
        """
        A change is critical if device_id, protocol, or socket_id changed —
        these are the fields most likely to indicate a MITM or session hijack.
        """
        critical = {"device_id", "protocol", "socket_id"}
        return bool(set(self.changed_fields) & critical)

    @property
    def is_port_only(self) -> bool:
        """True if only port numbers changed (less severe)."""
        return set(self.changed_fields) <= {"local_port", "remote_port"}

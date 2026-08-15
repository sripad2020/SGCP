"""
sgcp/constants.py
=================
All protocol constants, enumerations, and KDF domain-separation labels
for the State Graph Cryptographic Protocol (SGCP).

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §2.2  Terminology
  §6.1  Packet Types and Flags
  §8.5  KDF Domain Separation Labels
"""

from __future__ import annotations

import enum

# ---------------------------------------------------------------------------
# Protocol version
# ---------------------------------------------------------------------------
SGCP_VERSION: int = 1  # §6.1

# ---------------------------------------------------------------------------
# KDF domain-separation labels  (§8.5)
# All labels are ASCII, no null terminator, used as HKDF info strings.
# ---------------------------------------------------------------------------
LABEL_ROOT_CLASSIC:  bytes = b"SGCP_ROOT_v1"
LABEL_ROOT_PQ:       bytes = b"SGCP_ROOT_PQ_v1"
LABEL_SESSION_ID:    bytes = b"SGCP_SID"
LABEL_HANDSHAKE:     bytes = b"SGCP_HANDSHAKE"
LABEL_EPOCH:         bytes = b"SGCP_EPOCH"
LABEL_PACKET:        bytes = b"SGCP_PACKET"
LABEL_TRANSFORM:     bytes = b"SGCP_TRANSFORM"
LABEL_NODE_KEY:      bytes = b"SGCP_NODEKEY"
LABEL_CHAIN:         bytes = b"SGCP_CHAIN"
LABEL_CHAIN_GENESIS: bytes = b"SGCP_CHAIN_GENESIS"
LABEL_CTX_BIND:      bytes = b"SGCP_CTX_BIND_v1"
LABEL_RECOVERY:      bytes = b"SGCP_RECOVERY"
LABEL_KEY_ROT:       bytes = b"SGCP_KEYROT"
LABEL_KEY_ROT_ACK:   bytes = b"SGCP_KEYROT_ACK"
LABEL_CHALLENGE:     bytes = b"SGCP_CHALLENGE"
LABEL_SHELLO:        bytes = b"SGCP_SHELLO"
LABEL_CFIN:          bytes = b"SGCP_CFIN"
LABEL_CTX_PRELIM:    bytes = b"SGCP_CTX_v1"

# ---------------------------------------------------------------------------
# Key and digest lengths
# ---------------------------------------------------------------------------
KEY_LENGTH:       int = 32   # 256-bit keys (AES-256-GCM)
NONCE_LENGTH:     int = 12   # 96-bit GCM nonce
TAG_LENGTH:       int = 16   # 128-bit GCM tag
SESSION_ID_LEN:   int = 16   # 128-bit session ID
CHAIN_HASH_LEN:   int = 32   # SHA-256 chain hashes
KEY_ID_LEN:       int = 8    # 64-bit (truncated) Key_ID

# ---------------------------------------------------------------------------
# Replay window
# ---------------------------------------------------------------------------
DEFAULT_REPLAY_WINDOW: int = 64   # §5.11 RECOMMENDED W >= 64

# ---------------------------------------------------------------------------
# Packet type codes  (§6.1)
# ---------------------------------------------------------------------------
class PacketType(enum.IntEnum):
    CLIENT_HELLO    = 0x01
    SERVER_HELLO    = 0x02
    CLIENT_FINISH   = 0x03
    DATA            = 0x04
    CONTEXT_CHANGE  = 0x05
    KEY_ROTATION    = 0x06
    REAUTH_REQUEST  = 0x07
    REAUTH_RESPONSE = 0x08
    RECOVERY_INIT   = 0x09
    RECOVERY_ACK    = 0x0A
    ALERT           = 0x0B
    SESSION_CLOSE   = 0x0C
    MEDIA_SEGMENT   = 0x10
    MEDIA_ACK       = 0x11


# ---------------------------------------------------------------------------
# Packet flags  (§6.1)
# ---------------------------------------------------------------------------
class PacketFlag(enum.IntEnum):
    FULL_DUPLEX           = 0x01  # Bit 0
    EPOCH_BOUNDARY        = 0x02  # Bit 1
    CONTEXT_CHANGED       = 0x04  # Bit 2
    KEY_ROTATION_PENDING  = 0x08  # Bit 3


# ---------------------------------------------------------------------------
# Direction codes  (§6.1)
# ---------------------------------------------------------------------------
class Direction(enum.IntEnum):
    CLIENT_TO_SERVER = 0x01  # C->S
    SERVER_TO_CLIENT = 0x02  # S->C


# ---------------------------------------------------------------------------
# Alert codes  (§17 IANA)
# ---------------------------------------------------------------------------
class AlertCode(enum.IntEnum):
    AUTH_FAILURE       = 0x01
    DECRYPTION_FAILURE = 0x02
    REPLAY_DETECTED    = 0x03
    STATE_MISMATCH     = 0x04
    CONTEXT_VIOLATION  = 0x05
    POLICY_VIOLATION   = 0x06
    SESSION_EXPIRED    = 0x07
    REVOCATION         = 0x08
    INTERNAL_ERROR     = 0x09
    CLOSE_NOTIFY       = 0xFF


# ---------------------------------------------------------------------------
# State statuses
# ---------------------------------------------------------------------------
class StateStatus(enum.Enum):
    ACTIVE     = "ACTIVE"
    SUSPENDED  = "SUSPENDED"
    TERMINATED = "TERMINATED"


# ---------------------------------------------------------------------------
# Transition event types  (§11.1)
# ---------------------------------------------------------------------------
class TransitionEvent(enum.Enum):
    PACKET_ACCEPTED  = "PACKET_ACCEPTED"
    KEY_ROTATION     = "KEY_ROTATION"
    CONTEXT_CHANGED  = "CONTEXT_CHANGED"
    REAUTHENTICATED  = "REAUTHENTICATED"
    SESSION_RECOVERY = "SESSION_RECOVERY"
    TIMEOUT          = "TIMEOUT"
    POLICY_CHANGE    = "POLICY_CHANGE"
    REVOCATION       = "REVOCATION"


# ---------------------------------------------------------------------------
# Transition types for edges  (§7.2)
# ---------------------------------------------------------------------------
class TransitionType(enum.Enum):
    NORMAL          = "NORMAL"
    EPOCH_BOUNDARY  = "EPOCH_BOUNDARY"
    REAUTH          = "REAUTH"
    RECOVERY        = "RECOVERY"
    REVOCATION      = "REVOCATION"


# ---------------------------------------------------------------------------
# Trust engine responses  (§5.12)
# ---------------------------------------------------------------------------
class TrustDecision(enum.Enum):
    ACCEPT  = "ACCEPT"
    REAUTH  = "REAUTH"
    REVOKE  = "REVOKE"


# ---------------------------------------------------------------------------
# Media types and codecs  (§6.3 Media Segment)
# ---------------------------------------------------------------------------
class MediaType(enum.IntEnum):
    AUDIO = 0x01


class MediaCodec(enum.IntEnum):
    MP3  = 0x01
    AAC  = 0x02
    OPUS = 0x03
    RAW  = 0xFF


# ---------------------------------------------------------------------------
# Cipher suite identifiers  (§17 IANA)
# ---------------------------------------------------------------------------
class CipherSuite(enum.IntEnum):
    X25519_AESGCM256_SHA256              = 0x0001
    P256_AESGCM256_SHA256                = 0x0002
    X25519_MLKEM768_AESGCM256_SHA256     = 0x0003
    P256_MLKEM1024_AESGCM256_SHA384      = 0x0004


# ---------------------------------------------------------------------------
# Transport protocol numbers (for context binding)
# ---------------------------------------------------------------------------
class Protocol(enum.IntEnum):
    TCP = 6
    UDP = 17


# ---------------------------------------------------------------------------
# Segment size for media transfer example  (§14.2)
# ---------------------------------------------------------------------------
MEDIA_SEGMENT_SIZE: int = 8192  # 8 KiB

"""
sgcp — State Graph Cryptographic Protocol
==========================================

A Python implementation of the State Graph Cryptographic Protocol (SGCP),
as specified in draft-sgcp-state-graph-cryptographic-protocol-00.

Protocol Stack
--------------

    SGCP
     |
     +-- X.509 Certificates  (§4)  → identity binding via OpenSSL/cryptography
     |
     +-- ECDH / ML-KEM        (§5.4) → shared secret establishment
     |
     +-- KDF (HKDF)           (§8)  → Root Secret, Epoch Key, Packet Key
     |
     +-- SGCP State Graph     (§7)  → nodes + hash chain + authenticated edges
     |
     +-- Packet Protection    (§5.8/§5.9) → AEAD + state-dependent transform

Quick Start
-----------

    from sgcp.crypto.ecdh import X25519KeyPair
    from sgcp.crypto.kdf import derive_root_secret_classic, derive_session_id
    from sgcp.session.context import ContextTuple
    from sgcp.session.state import SGCPSessionState
    from sgcp.packet.data import create_data_packet, receive_data_packet
    from sgcp.constants import Direction

See the full documentation and worked MP3 example in the IETF draft:
  draft-sgcp-state-graph-cryptographic-protocol-00

Authors
-------
Sripad Karthik <sripadkarthik@gmail.com>
"""

from sgcp.constants import (
    SGCP_VERSION,
    PacketType,
    PacketFlag,
    Direction,
    CipherSuite,
    AlertCode,
    StateStatus,
    TransitionEvent,
    TransitionType,
    TrustDecision,
    MediaType,
    MediaCodec,
)
from sgcp.exceptions import (
    SGCPError,
    AuthenticationError,
    CertificateError,
    DecryptionError,
    ReplayError,
    StateTransitionError,
    StateMismatchError,
    EpochBoundaryViolation,
    RevocationError,
)
from sgcp.x509_integration import (
    CertificateCredential,
    load_certificate_pem,
    load_certificate_file,
    load_private_key_file,
    compute_certificate_hash,
    extract_device_id,
    verify_certificate_chain,
    sign_message,
    verify_signature,
)
from sgcp.crypto import (
    derive_root_secret_classic,
    derive_root_secret_pq,
    derive_session_id,
    derive_epoch_key,
    derive_packet_key,
    derive_transform_state,
    compute_key_id,
    compute_context_binding,
    aead_encrypt,
    aead_decrypt,
    X25519KeyPair,
    P256KeyPair,
    generate_nonce,
    transform,
    untransform,
)
from sgcp.session import (
    ReplayWindow,
    ContextTuple,
    ContextMonitor,
    EpochManager,
    SGCPSessionState,
)
from sgcp.graph import (
    SGCPNode,
    SGCPEdge,
    StateGraph,
)
from sgcp.packet import (
    SGCPHeader,
    HEADER_SIZE,
    ClientHello,
    ServerHello,
    ClientFinish,
    DataPacket,
    create_data_packet,
    receive_data_packet,
    MediaSegmentInner,
    create_media_segment_packet,
    receive_media_segment_packet,
    compute_file_hash,
)
from sgcp.message import SGCPMessage
from sgcp.protocol import (
    HandshakeClient,
    HandshakeServer,
    HandshakeResult,
    SGCPClient,
    SGCPServer,
    StateTransitionEngine,
    SessionRecoveryClient,
)
from sgcp.media import (
    segment_file,
    reassemble_file,
    MediaFileTransferClient,
    MediaFileTransferServer,
    TransferStats,
)

__version__ = "0.1.0"
__author__  = "Sripad Karthik"
__email__   = "sripadkarthik@gmail.com"
__draft__   = "draft-sgcp-state-graph-cryptographic-protocol-00"

__all__ = [
    # Version
    "__version__", "__draft__",

    # Constants
    "SGCP_VERSION", "PacketType", "PacketFlag", "Direction",
    "CipherSuite", "AlertCode", "StateStatus", "TransitionEvent",
    "TransitionType", "TrustDecision", "MediaType", "MediaCodec",

    # Exceptions
    "SGCPError", "AuthenticationError", "CertificateError",
    "DecryptionError", "ReplayError", "StateTransitionError",
    "StateMismatchError", "EpochBoundaryViolation", "RevocationError",

    # X.509
    "CertificateCredential", "load_certificate_pem", "load_certificate_file",
    "load_private_key_file", "compute_certificate_hash", "extract_device_id",
    "verify_certificate_chain", "sign_message", "verify_signature",

    # Crypto
    "derive_root_secret_classic", "derive_root_secret_pq",
    "derive_session_id", "derive_epoch_key", "derive_packet_key",
    "derive_transform_state", "compute_key_id", "compute_context_binding",
    "aead_encrypt", "aead_decrypt", "X25519KeyPair", "P256KeyPair",
    "generate_nonce", "transform", "untransform",

    # Session
    "ReplayWindow", "ContextTuple", "ContextMonitor",
    "EpochManager", "SGCPSessionState",

    # Graph
    "SGCPNode", "SGCPEdge", "StateGraph",

    # Packet
    "SGCPHeader", "HEADER_SIZE", "ClientHello", "ServerHello", "ClientFinish",
    "DataPacket", "create_data_packet", "receive_data_packet",
    "MediaSegmentInner", "create_media_segment_packet",
    "receive_media_segment_packet", "compute_file_hash",

    # Message envelope
    "SGCPMessage",

    # Protocol
    "HandshakeClient", "HandshakeServer", "HandshakeResult",
    "SGCPClient", "SGCPServer", "StateTransitionEngine",
    "SessionRecoveryClient",

    # Media
    "segment_file", "reassemble_file",
    "MediaFileTransferClient", "MediaFileTransferServer", "TransferStats",
]

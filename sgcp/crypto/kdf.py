"""
sgcp/crypto/kdf.py
==================
All HKDF-based key-derivation operations for SGCP.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.4  Shared Secret Establishment  (Root Secret)
  §5.6  Context Binding
  §5.7  State Graph hash chain
  §8.1  Root Secret
  §8.2  Epoch Key
  §8.3  Packet Key
  §8.4  Transformation State Key
  §8.5  Domain Separation Labels

All derivations use HKDF-SHA256 (RFC 5869) with domain-separated labels.
Implementations MUST NOT use unlabeled or unscoped derivations (§8.5).
"""

from __future__ import annotations

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.hashes import SHA256, Hash
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.backends import default_backend

from sgcp.constants import (
    KEY_LENGTH, SESSION_ID_LEN, KEY_ID_LEN,
    LABEL_ROOT_CLASSIC, LABEL_ROOT_PQ,
    LABEL_SESSION_ID, LABEL_HANDSHAKE,
    LABEL_EPOCH, LABEL_PACKET, LABEL_TRANSFORM,
    LABEL_NODE_KEY, LABEL_CHAIN, LABEL_CHAIN_GENESIS,
    LABEL_CTX_BIND, LABEL_RECOVERY,
    LABEL_KEY_ROT, LABEL_KEY_ROT_ACK,
    LABEL_CHALLENGE, LABEL_SHELLO, LABEL_CFIN,
    LABEL_CTX_PRELIM,
)


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------

def _sha256(*parts: bytes) -> bytes:
    """Concatenate *parts and return SHA-256 digest."""
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def _hkdf_extract(label: bytes, input_key_material: bytes) -> bytes:
    """HKDF-Extract with *label* as salt and *input_key_material* as IKM."""
    # salt = SHA-256(label)  — provides domain separation even in Extract phase
    salt = _sha256(label)
    h = hmac.new(salt, input_key_material, hashlib.sha256)
    return h.digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand (RFC 5869) with SHA-256."""
    hkdf = HKDFExpand(
        algorithm=SHA256(),
        length=length,
        info=info,
        backend=default_backend(),
    )
    return hkdf.derive(prk)


# ---------------------------------------------------------------------------
# §8.1  Root Secret
# ---------------------------------------------------------------------------

def derive_root_secret_classic(
    dh_secret: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
    client_cert_hash: bytes,
    server_cert_hash: bytes,
) -> bytes:
    """
    Classic (non-PQ) Root Secret.

        Root_Secret = HKDF-Extract("SGCP_ROOT_v1",
                          DH_Secret || Client_Nonce || Server_Nonce
                          || Client_Cert_Hash || Server_Cert_Hash)
    """
    ikm = dh_secret + client_nonce + server_nonce + client_cert_hash + server_cert_hash
    return _hkdf_extract(LABEL_ROOT_CLASSIC, ikm)


def derive_root_secret_pq(
    dh_secret: bytes,
    kem_secret: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
    client_cert_hash: bytes,
    server_cert_hash: bytes,
) -> bytes:
    """
    Post-quantum hybrid Root Secret.

        Root_Secret = HKDF-Extract("SGCP_ROOT_PQ_v1",
                          DH_Secret || KEM_Secret || Client_Nonce
                          || Server_Nonce || Client_Cert_Hash
                          || Server_Cert_Hash)
    """
    ikm = (dh_secret + kem_secret + client_nonce + server_nonce
           + client_cert_hash + server_cert_hash)
    return _hkdf_extract(LABEL_ROOT_PQ, ikm)


# ---------------------------------------------------------------------------
# §5.5  Session ID
# ---------------------------------------------------------------------------

def derive_session_id(
    root_secret: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
) -> bytes:
    """
    Session_ID = HKDF-Expand(Root_Secret,
                     "SGCP_SID" || client_nonce || server_nonce, 16)
    """
    info = LABEL_SESSION_ID + client_nonce + server_nonce
    return _hkdf_expand(root_secret, info, SESSION_ID_LEN)


# ---------------------------------------------------------------------------
# §5.3  Handshake Key
# ---------------------------------------------------------------------------

def derive_handshake_key(root_secret: bytes) -> bytes:
    """
    Handshake_Key = HKDF-Expand(Root_Secret, "SGCP_HANDSHAKE", 32)
    """
    return _hkdf_expand(root_secret, LABEL_HANDSHAKE, KEY_LENGTH)


# ---------------------------------------------------------------------------
# §8.2  Epoch Key
# ---------------------------------------------------------------------------

def derive_epoch_key(
    root_secret: bytes,
    epoch: int,
    context_binding: bytes,
) -> bytes:
    """
    Epoch_Key = HKDF-Expand(Root_Secret,
                    "SGCP_EPOCH" || uint32(Epoch) || Context_Binding,
                    32)
    """
    info = LABEL_EPOCH + struct.pack(">I", epoch) + context_binding
    return _hkdf_expand(root_secret, info, KEY_LENGTH)


# ---------------------------------------------------------------------------
# §8.3  Packet Key
# ---------------------------------------------------------------------------

def derive_packet_key(
    epoch_key: bytes,
    direction: int,
    sequence: int,
) -> bytes:
    """
    Packet_Key = HKDF-Expand(Epoch_Key,
                     "SGCP_PACKET" || Direction || uint64(Sequence),
                     32)
    """
    info = LABEL_PACKET + struct.pack(">B", direction) + struct.pack(">Q", sequence)
    return _hkdf_expand(epoch_key, info, KEY_LENGTH)


# ---------------------------------------------------------------------------
# §8.4  Transformation State Key
# ---------------------------------------------------------------------------

def derive_transform_state(
    epoch_key: bytes,
    sequence: int,
    direction: int,
    length: int,
) -> bytes:
    """
    Transform_State = HKDF-Expand(Epoch_Key,
                          "SGCP_TRANSFORM" || uint64(Sequence)
                          || Direction, length)
    """
    info = (LABEL_TRANSFORM
            + struct.pack(">Q", sequence)
            + struct.pack(">B", direction))
    return _hkdf_expand(epoch_key, info, length)


# ---------------------------------------------------------------------------
# §7.1  Node Key
# ---------------------------------------------------------------------------

def derive_node_key(
    root_secret: bytes,
    session_id: bytes,
    epoch: int,
    node_id: bytes,
) -> bytes:
    """
    Node_Key = HKDF-Expand(Root_Secret,
                   "SGCP_NODEKEY" || Session_ID || Epoch || Node_ID,
                   32)
    """
    info = (LABEL_NODE_KEY + session_id
            + struct.pack(">I", epoch) + node_id)
    return _hkdf_expand(root_secret, info, KEY_LENGTH)


# ---------------------------------------------------------------------------
# §8.2  Recovery Secret
# ---------------------------------------------------------------------------

def derive_recovery_secret(
    dh_r_secret: bytes,
    old_root_secret_hash: bytes,
    client_nonce_r: bytes,
    server_nonce_r: bytes,
) -> bytes:
    """
    Recovery_Secret = HKDF-Extract("SGCP_RECOVERY",
                          DH_R || Old_Root_Secret_Hash
                          || Client_Nonce_R || Server_Nonce_R)
    """
    ikm = dh_r_secret + old_root_secret_hash + client_nonce_r + server_nonce_r
    return _hkdf_extract(LABEL_RECOVERY, ikm)


# ---------------------------------------------------------------------------
# §6.1  Key_ID (non-secret identifier)
# ---------------------------------------------------------------------------

def compute_key_id(
    session_id: bytes,
    epoch: int,
    direction: int,
    sequence: int,
) -> bytes:
    """
    Key_ID = H(Session_ID || Epoch || Direction || Sequence)[0:8]
    """
    digest = _sha256(
        session_id,
        struct.pack(">I", epoch),
        struct.pack(">B", direction),
        struct.pack(">Q", sequence),
    )
    return digest[:KEY_ID_LEN]


# ---------------------------------------------------------------------------
# §5.6  Context Binding
# ---------------------------------------------------------------------------

def compute_context_binding(
    version: int,
    device_id: str,
    protocol: int,
    local_port: int,
    remote_port: int,
    socket_id: bytes,
    session_id: bytes,
) -> bytes:
    """
    Context_Binding = H("SGCP_CTX_BIND_v1"
                        || Version || Device_ID || Protocol
                        || Local_Port || Remote_Port
                        || Socket_ID || Session_ID)
    """
    return _sha256(
        LABEL_CTX_BIND,
        struct.pack(">H", version),
        device_id.encode(),
        struct.pack(">B", protocol),
        struct.pack(">H", local_port),
        struct.pack(">H", remote_port),
        socket_id,
        session_id,
    )


# ---------------------------------------------------------------------------
# §5.7  Hash Chain  (state graph node linking)
# ---------------------------------------------------------------------------

def compute_genesis_chain_hash(session_id: bytes, direction_label: bytes = b"") -> bytes:
    """
    N0.Chain_Hash = H("SGCP_CHAIN_GENESIS" || Session_ID [|| direction_label])
    """
    return _sha256(LABEL_CHAIN_GENESIS, session_id, direction_label)


def compute_chain_hash(
    prev_chain_hash: bytes,
    node_id: bytes,
    sequence: int,
    epoch: int,
) -> bytes:
    """
    N(k+1).Chain_Hash = H("SGCP_CHAIN" || prev_chain_hash || node_id
                           || Sequence(k+1) || Epoch)
    """
    return _sha256(
        LABEL_CHAIN,
        prev_chain_hash,
        node_id,
        struct.pack(">Q", sequence),
        struct.pack(">I", epoch),
    )


# ---------------------------------------------------------------------------
# §7.1  Node_ID
# ---------------------------------------------------------------------------

def compute_node_id(session_id: bytes, epoch: int, sequence: int) -> bytes:
    """
    Node_ID = H("SGCP_NODE" || Session_ID || Epoch || Sequence)
    """
    return _sha256(
        b"SGCP_NODE",
        session_id,
        struct.pack(">I", epoch),
        struct.pack(">Q", sequence),
    )


# ---------------------------------------------------------------------------
# §5.2  Preliminary Context Hash (pre-session)
# ---------------------------------------------------------------------------

def compute_prelim_context_hash(
    device_id: str,
    protocol: int,
    local_port: int,
    remote_port: int,
    socket_id: bytes,
) -> bytes:
    """
    Prelim_Context_Hash = H("SGCP_CTX_v1" || Device_ID || Protocol
                             || Local_Port || Remote_Port || Socket_ID)
    """
    return _sha256(
        LABEL_CTX_PRELIM,
        device_id.encode(),
        struct.pack(">B", protocol),
        struct.pack(">H", local_port),
        struct.pack(">H", remote_port),
        socket_id,
    )


# ---------------------------------------------------------------------------
# §5.3  Transcript hashes used in handshake MACs
# ---------------------------------------------------------------------------

def compute_hello_signature_input(
    client_hello_bytes: bytes,
    server_hello_data: bytes,
) -> bytes:
    """H("SGCP_SHELLO" || ClientHello || ServerHello_data)"""
    return _sha256(LABEL_SHELLO, client_hello_bytes, server_hello_data)


def compute_challenge_input(
    server_challenge: bytes,
    client_nonce: bytes,
) -> bytes:
    """H("SGCP_CHALLENGE" || Server_Challenge || Client_Nonce)"""
    return _sha256(LABEL_CHALLENGE, server_challenge, client_nonce)


def compute_client_finish_input(
    client_hello_bytes: bytes,
    server_hello_bytes: bytes,
) -> bytes:
    """H("SGCP_CFIN" || ClientHello || ServerHello)"""
    return _sha256(LABEL_CFIN, client_hello_bytes, server_hello_bytes)


# ---------------------------------------------------------------------------
# §5.4 / §10.2  Key-Rotation MAC
# ---------------------------------------------------------------------------

def compute_key_rotation_mac(
    epoch_key: bytes,
    session_id: bytes,
    new_epoch: int,
) -> bytes:
    """
    MAC = HMAC-SHA256(Epoch_Key, "SGCP_KEYROT" || Session_ID || new_epoch)
    """
    msg = LABEL_KEY_ROT + session_id + struct.pack(">I", new_epoch)
    return hmac.new(epoch_key, msg, hashlib.sha256).digest()


def compute_key_rotation_ack_mac(
    epoch_key: bytes,
    session_id: bytes,
    new_epoch: int,
) -> bytes:
    """
    ACK_MAC = HMAC-SHA256(Epoch_Key, "SGCP_KEYROT_ACK" || Session_ID || new_epoch)
    """
    msg = LABEL_KEY_ROT_ACK + session_id + struct.pack(">I", new_epoch)
    return hmac.new(epoch_key, msg, hashlib.sha256).digest()

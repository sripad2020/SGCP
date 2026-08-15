"""
sgcp/protocol/recovery.py
=========================
Session recovery for SGCP (§12).

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §12  Session Recovery

When a network interruption causes a session to disconnect, the reconnecting
endpoint MUST prove its identity and establish a new epoch.  Old key material
MUST NOT be reused.

Recovery flow:
  1. Client sends RECOVERY_INIT with new DH key, signed with identity key
  2. Server verifies identity, performs new ECDH
  3. Recovery_Secret = HKDF-Extract("SGCP_RECOVERY",
         DH_R || Old_Root_Secret_Hash || Client_Nonce_R || Server_Nonce_R)
  4. Both derive new Root_Secret and advance to new Epoch
  5. Sequence counters reset to 0, replay windows cleared

After recovery, the session state advances:
  Old_Epoch → New_Epoch (e.g., Epoch 5 in the example in §12)
  N0' → N1' → N2' → ...
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os

from sgcp.constants import PacketType, SGCP_VERSION
from sgcp.crypto.ecdh import X25519KeyPair, generate_nonce
from sgcp.crypto.kdf import derive_recovery_secret, derive_session_id
from sgcp.exceptions import RecoveryError, AuthenticationError
from sgcp.packet.header import SGCPHeader, HEADER_SIZE


@dataclasses.dataclass
class RecoveryInit:
    """RECOVERY_INIT packet payload (sent by reconnecting client, §12)."""
    device_id:              str
    client_nonce_r:         bytes
    client_dh_r_public_key: bytes
    identity_signature:     bytes    # Sign(identity_key, H("SGCP_RECOVERY" || ...))
    old_session_id:         bytes
    old_root_secret_hash:   bytes    # SHA-256(old_root_secret)

    def serialize(self) -> bytes:
        return json.dumps({
            "dev_id":       self.device_id,
            "nonce_r":      self.client_nonce_r.hex(),
            "dh_pub_r":     self.client_dh_r_public_key.hex(),
            "sig":          self.identity_signature.hex(),
            "old_sid":      self.old_session_id.hex(),
            "old_rsh":      self.old_root_secret_hash.hex(),
        }).encode()

    @classmethod
    def deserialize(cls, data: bytes) -> "RecoveryInit":
        d = json.loads(data)
        return cls(
            device_id              = d["dev_id"],
            client_nonce_r         = bytes.fromhex(d["nonce_r"]),
            client_dh_r_public_key = bytes.fromhex(d["dh_pub_r"]),
            identity_signature     = bytes.fromhex(d["sig"]),
            old_session_id         = bytes.fromhex(d["old_sid"]),
            old_root_secret_hash   = bytes.fromhex(d["old_rsh"]),
        )

    def to_wire(self, session_id: bytes, epoch: int) -> bytes:
        payload = self.serialize()
        hdr = SGCPHeader(
            version        = SGCP_VERSION,
            packet_type    = PacketType.RECOVERY_INIT,
            session_id     = session_id,
            epoch          = epoch,
            sequence       = 0,
            key_id         = b"\x00" * 8,
            payload_length = len(payload),
        )
        return hdr.pack() + payload


@dataclasses.dataclass
class RecoveryAck:
    """RECOVERY_ACK packet payload (sent by server, §12)."""
    server_nonce_r:         bytes
    server_dh_r_public_key: bytes
    new_epoch:              int
    server_signature:       bytes
    new_session_id:         bytes

    def serialize(self) -> bytes:
        return json.dumps({
            "nonce_r":    self.server_nonce_r.hex(),
            "dh_pub_r":   self.server_dh_r_public_key.hex(),
            "new_epoch":  self.new_epoch,
            "sig":        self.server_signature.hex(),
            "new_sid":    self.new_session_id.hex(),
        }).encode()

    @classmethod
    def deserialize(cls, data: bytes) -> "RecoveryAck":
        d = json.loads(data)
        return cls(
            server_nonce_r         = bytes.fromhex(d["nonce_r"]),
            server_dh_r_public_key = bytes.fromhex(d["dh_pub_r"]),
            new_epoch              = d["new_epoch"],
            server_signature       = bytes.fromhex(d["sig"]),
            new_session_id         = bytes.fromhex(d["new_sid"]),
        )

    def to_wire(self, session_id: bytes, epoch: int) -> bytes:
        payload = self.serialize()
        hdr = SGCPHeader(
            version        = SGCP_VERSION,
            packet_type    = PacketType.RECOVERY_ACK,
            session_id     = session_id,
            epoch          = epoch,
            sequence       = 0,
            key_id         = b"\x00" * 8,
            payload_length = len(payload),
        )
        return hdr.pack() + payload


# ---------------------------------------------------------------------------
# Recovery secret derivation (§12 / §8.1)
# ---------------------------------------------------------------------------

def compute_old_root_secret_hash(root_secret: bytes) -> bytes:
    """SHA-256(old_root_secret) — sent in RECOVERY_INIT to bind to old session."""
    return hashlib.sha256(root_secret).digest()


def derive_new_root_from_recovery(
    dh_r_secret:          bytes,
    old_root_secret_hash: bytes,
    client_nonce_r:       bytes,
    server_nonce_r:       bytes,
) -> bytes:
    """
    Recovery_Secret = HKDF-Extract("SGCP_RECOVERY",
                          DH_R || Old_Root_Secret_Hash
                          || Client_Nonce_R || Server_Nonce_R)
    """
    return derive_recovery_secret(
        dh_r_secret, old_root_secret_hash, client_nonce_r, server_nonce_r
    )


# ---------------------------------------------------------------------------
# Client-side recovery helpers
# ---------------------------------------------------------------------------

class SessionRecoveryClient:
    """
    Manages client-side session recovery (§12).

    Usage:
        rec = SessionRecoveryClient(credential, old_root_secret, old_session_id)
        init_pkt = rec.build_init()
        # ... send init_pkt, receive ack ...
        new_root, new_session_id = rec.process_ack(ack)
    """

    def __init__(
        self,
        credential,          # CertificateCredential
        old_root_secret: bytes,
        old_session_id:  bytes,
    ) -> None:
        from sgcp.x509_integration import CertificateCredential
        self._cred           = credential
        self._old_root       = old_root_secret
        self._old_session_id = old_session_id
        self._dh_keypair     = X25519KeyPair()
        self._client_nonce_r = generate_nonce(32)

    def build_init(self) -> RecoveryInit:
        """Build the RECOVERY_INIT payload."""
        from sgcp.crypto.kdf import compute_challenge_input

        old_rsh = compute_old_root_secret_hash(self._old_root)
        msg     = compute_challenge_input(old_rsh, self._client_nonce_r)
        sig     = self._cred.sign(msg)

        return RecoveryInit(
            device_id              = self._cred.device_id,
            client_nonce_r         = self._client_nonce_r,
            client_dh_r_public_key = self._dh_keypair.public_bytes,
            identity_signature     = sig,
            old_session_id         = self._old_session_id,
            old_root_secret_hash   = old_rsh,
        )

    def process_ack(self, ack: RecoveryAck) -> tuple[bytes, bytes]:
        """
        Process RECOVERY_ACK and derive new Root Secret.

        Returns (new_root_secret, new_session_id).
        """
        dh_r = self._dh_keypair.exchange(ack.server_dh_r_public_key)
        old_rsh = compute_old_root_secret_hash(self._old_root)

        new_root = derive_new_root_from_recovery(
            dh_r, old_rsh, self._client_nonce_r, ack.server_nonce_r
        )
        return new_root, ack.new_session_id

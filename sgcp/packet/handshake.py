"""
sgcp/packet/handshake.py
========================
SGCP handshake packet types: ClientHello, ServerHello, ClientFinish.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.3  Phase 3 - Authentication
  §6.2  Handshake Packets

Handshake packets carry their data in cleartext TLV (Type-Length-Value)
structures within the payload field.  Epoch and Sequence are set to zero
for MESSAGE_1 (CLIENT_HELLO) and populated from Phase 5 for MESSAGE_3
(CLIENT_FINISH).
"""

from __future__ import annotations

import dataclasses
import json
from typing import Optional

from sgcp.constants import PacketType, SGCP_VERSION
from sgcp.packet.header import SGCPHeader, HEADER_SIZE


# ---------------------------------------------------------------------------
# §5.3  ClientHello
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ClientHello:
    """
    Message 1 (Client Hello) — §5.3.

      ClientHello {
          ProtocolVersion,
          SupportedCipherSuites,
          Device_ID,
          Certificate,
          Client_Nonce,
          Client_DH_Public_Key,
          Client_KEM_Public_Key   (if ML-KEM is negotiated)
      }
    """
    protocol_version:      int
    supported_suites:      list[int]
    device_id:             str
    certificate_pem:       bytes       # X.509 cert in PEM
    client_nonce:          bytes       # 32-byte random nonce
    client_dh_public_key:  bytes       # X25519 or P-256 public key
    client_kem_public_key: Optional[bytes] = None  # ML-KEM (if PQ)

    def serialize(self) -> bytes:
        """Serialize to JSON bytes for wire transmission."""
        d: dict = {
            "version": self.protocol_version,
            "suites":  self.supported_suites,
            "dev_id":  self.device_id,
            "cert":    self.certificate_pem.hex(),
            "nonce":   self.client_nonce.hex(),
            "dh_pub":  self.client_dh_public_key.hex(),
        }
        if self.client_kem_public_key:
            d["kem_pub"] = self.client_kem_public_key.hex()
        return json.dumps(d).encode()

    @classmethod
    def deserialize(cls, data: bytes) -> "ClientHello":
        d = json.loads(data)
        return cls(
            protocol_version      = d["version"],
            supported_suites      = d["suites"],
            device_id             = d["dev_id"],
            certificate_pem       = bytes.fromhex(d["cert"]),
            client_nonce          = bytes.fromhex(d["nonce"]),
            client_dh_public_key  = bytes.fromhex(d["dh_pub"]),
            client_kem_public_key = bytes.fromhex(d["kem_pub"]) if "kem_pub" in d else None,
        )

    def to_wire(self) -> bytes:
        """Full wire packet: header + payload."""
        payload = self.serialize()
        hdr = SGCPHeader(
            packet_type    = PacketType.CLIENT_HELLO,
            payload_length = len(payload),
            session_id     = b"\x00" * 16,
            epoch          = 0,
            sequence       = 0,
            key_id         = b"\x00" * 8,
        )
        return hdr.pack() + payload

    @classmethod
    def from_wire(cls, data: bytes) -> tuple["ClientHello", SGCPHeader]:
        hdr = SGCPHeader.unpack(data)
        payload = data[HEADER_SIZE: HEADER_SIZE + hdr.payload_length]
        return cls.deserialize(payload), hdr


# ---------------------------------------------------------------------------
# §5.3  ServerHello
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ServerHello:
    """
    Message 2 (Server Hello) — §5.3.

      ServerHello {
          SelectedCipherSuite,
          Server_Certificate,
          Server_Nonce,
          Server_DH_Public_Key,
          Server_KEM_Ciphertext,  (if ML-KEM)
          Server_Challenge,
          ServerHello_Signature
      }
    """
    selected_suite:        int
    server_certificate_pem: bytes
    server_nonce:          bytes
    server_dh_public_key:  bytes
    server_challenge:      bytes
    server_hello_signature: bytes
    server_kem_ciphertext: Optional[bytes] = None

    def serialize(self) -> bytes:
        d: dict = {
            "suite":     self.selected_suite,
            "cert":      self.server_certificate_pem.hex(),
            "nonce":     self.server_nonce.hex(),
            "dh_pub":    self.server_dh_public_key.hex(),
            "challenge": self.server_challenge.hex(),
            "sig":       self.server_hello_signature.hex(),
        }
        if self.server_kem_ciphertext:
            d["kem_ct"] = self.server_kem_ciphertext.hex()
        return json.dumps(d).encode()

    @classmethod
    def deserialize(cls, data: bytes) -> "ServerHello":
        d = json.loads(data)
        return cls(
            selected_suite           = d["suite"],
            server_certificate_pem   = bytes.fromhex(d["cert"]),
            server_nonce             = bytes.fromhex(d["nonce"]),
            server_dh_public_key     = bytes.fromhex(d["dh_pub"]),
            server_challenge         = bytes.fromhex(d["challenge"]),
            server_hello_signature   = bytes.fromhex(d["sig"]),
            server_kem_ciphertext    = bytes.fromhex(d["kem_ct"]) if "kem_ct" in d else None,
        )

    def to_wire(self) -> bytes:
        payload = self.serialize()
        hdr = SGCPHeader(
            packet_type    = PacketType.SERVER_HELLO,
            payload_length = len(payload),
            session_id     = b"\x00" * 16,
            epoch          = 0,
            sequence       = 0,
            key_id         = b"\x00" * 8,
        )
        return hdr.pack() + payload

    @classmethod
    def from_wire(cls, data: bytes) -> tuple["ServerHello", SGCPHeader]:
        hdr = SGCPHeader.unpack(data)
        payload = data[HEADER_SIZE: HEADER_SIZE + hdr.payload_length]
        return cls.deserialize(payload), hdr


# ---------------------------------------------------------------------------
# §5.3  ClientFinish
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ClientFinish:
    """
    Message 3 (Client Finish) — §5.3.

      ClientFinish {
          Challenge_Response,     (signed with client.key)
          ClientFinish_MAC,
      }
    """
    challenge_response:  bytes   # Sign(Client_Private_Key, H("SGCP_CHALLENGE" || ...))
    client_finish_mac:   bytes   # HMAC(Handshake_Key, H("SGCP_CFIN" || ...))
    session_id:          bytes   = b"\x00" * 16
    epoch:               int     = 0
    sequence:            int     = 0
    key_id:              bytes   = b"\x00" * 8

    def serialize(self) -> bytes:
        d = {
            "cr":  self.challenge_response.hex(),
            "mac": self.client_finish_mac.hex(),
        }
        return json.dumps(d).encode()

    @classmethod
    def deserialize(cls, data: bytes) -> "ClientFinish":
        d = json.loads(data)
        return cls(
            challenge_response = bytes.fromhex(d["cr"]),
            client_finish_mac  = bytes.fromhex(d["mac"]),
        )

    def to_wire(self) -> bytes:
        payload = self.serialize()
        hdr = SGCPHeader(
            packet_type    = PacketType.CLIENT_FINISH,
            payload_length = len(payload),
            session_id     = self.session_id,
            epoch          = self.epoch,
            sequence       = self.sequence,
            key_id         = self.key_id,
        )
        return hdr.pack() + payload

    @classmethod
    def from_wire(cls, data: bytes) -> tuple["ClientFinish", SGCPHeader]:
        hdr = SGCPHeader.unpack(data)
        payload = data[HEADER_SIZE: HEADER_SIZE + hdr.payload_length]
        obj = cls.deserialize(payload)
        obj.session_id = hdr.session_id
        obj.epoch      = hdr.epoch
        obj.sequence   = hdr.sequence
        obj.key_id     = hdr.key_id
        return obj, hdr

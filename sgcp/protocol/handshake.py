"""
sgcp/protocol/handshake.py
==========================
SGCP handshake orchestration — Phases 1 through 5.

Draft reference: draft-sgcp-state-graph-cryptographic-protocol-00
  §5.1  Phase 1 - Client Initialization
  §5.2  Phase 2 - Initial Connection
  §5.3  Phase 3 - Authentication (3-message exchange)
  §5.4  Phase 4 - Shared Secret Establishment
  §5.5  Phase 5 - Session Creation
  §4.5  SGCP Handshake with X.509 Certificate Flow

Handshake result feeds into Phase 6 (Context Binding) and Phase 7
(State Graph Creation) which are handled by SGCPClient / SGCPServer.
"""

from __future__ import annotations

import dataclasses
import hmac
import hashlib
import os
from typing import Optional

from sgcp.constants import SGCP_VERSION, CipherSuite, Direction
from sgcp.crypto.ecdh import X25519KeyPair, generate_nonce
from sgcp.crypto.kdf import (
    derive_root_secret_classic,
    derive_root_secret_pq,
    derive_session_id,
    derive_handshake_key,
    compute_hello_signature_input,
    compute_challenge_input,
    compute_client_finish_input,
)
from sgcp.exceptions import AuthenticationError, ChallengeResponseError
from sgcp.packet.handshake import ClientHello, ServerHello, ClientFinish
from sgcp.x509_integration import (
    CertificateCredential,
    load_certificate_pem,
    verify_signature,
    verify_certificate_chain,
)


@dataclasses.dataclass
class HandshakeResult:
    """
    Result of a completed SGCP handshake (Phases 1-5).

    Attributes
    ----------
    root_secret         : derived Root Secret (§8.1) — MUST NOT be transmitted
    session_id          : 128-bit Session_ID (§5.5)
    client_nonce        : client's nonce (archived for binding)
    server_nonce        : server's nonce
    client_cert_hash    : SHA-256(client X.509 certificate)
    server_cert_hash    : SHA-256(server X.509 certificate)
    selected_suite      : negotiated CipherSuite
    """
    root_secret:      bytes
    session_id:       bytes
    client_nonce:     bytes
    server_nonce:     bytes
    client_cert_hash: bytes
    server_cert_hash: bytes
    selected_suite:   int


# ---------------------------------------------------------------------------
# Client-side handshake (§4.5 left column)
# ---------------------------------------------------------------------------

class HandshakeClient:
    """
    Performs the client side of the SGCP handshake (Phases 1-5).

    Usage:
        hs = HandshakeClient(credential, ca_certs, [suites])
        hello_wire  = hs.build_client_hello()
        # ... send hello_wire, receive server_hello_wire ...
        finish_wire = hs.process_server_hello(server_hello_wire)
        # ... send finish_wire ...
        result = hs.result  # HandshakeResult
    """

    def __init__(
        self,
        credential:      CertificateCredential,
        ca_certs:        list,
        suites:          Optional[list[int]] = None,
    ) -> None:
        self._cred       = credential
        self._ca_certs   = ca_certs
        self._suites     = suites or [CipherSuite.X25519_AESGCM256_SHA256]
        self._dh         = X25519KeyPair()
        self._nonce      = generate_nonce(32)
        self._result: Optional[HandshakeResult] = None
        self._client_hello_bytes: Optional[bytes] = None
        self._server_hello_bytes: Optional[bytes] = None

    # ------------------------------------------------------------------
    # Phase 1+2+3  → ClientHello
    # ------------------------------------------------------------------

    def build_client_hello(self) -> bytes:
        """
        Build and return wire-encoded ClientHello (§5.3 Message 1).

        Contains: ProtocolVersion, SupportedCipherSuites, Device_ID,
                  Certificate, Client_Nonce, Client_DH_Public_Key
        """
        msg = ClientHello(
            protocol_version     = SGCP_VERSION,
            supported_suites     = self._suites,
            device_id            = self._cred.device_id,
            certificate_pem      = self._cred.cert_pem(),
            client_nonce         = self._nonce,
            client_dh_public_key = self._dh.public_bytes,
        )
        wire = msg.to_wire()
        # Archive serialized payload for transcript hash
        self._client_hello_bytes = msg.serialize()
        return wire

    # ------------------------------------------------------------------
    # Phase 3  → process ServerHello, build ClientFinish
    # ------------------------------------------------------------------

    def process_server_hello(self, server_hello_wire: bytes) -> bytes:
        """
        Process ServerHello and return wire-encoded ClientFinish.

        Validates:
          - Server certificate chain
          - ServerHello_Signature
          - Derives Root Secret and Session_ID

        Then builds ClientFinish with challenge response and HMAC.
        """
        if self._client_hello_bytes is None:
            raise RuntimeError("Must call build_client_hello() first")

        sh, _ = ServerHello.from_wire(server_hello_wire)
        self._server_hello_bytes = sh.serialize()

        # 1. Verify server certificate
        server_cert = load_certificate_pem(sh.server_certificate_pem)
        verify_certificate_chain(server_cert, self._ca_certs,
                                 allow_self_signed=not self._ca_certs)

        # 2. Verify ServerHello_Signature
        sig_input = compute_hello_signature_input(
            self._client_hello_bytes,
            self._server_hello_bytes,
        )
        try:
            verify_signature(server_cert, sig_input, sh.server_hello_signature)
        except AuthenticationError as exc:
            raise ChallengeResponseError("ServerHello signature invalid") from exc

        # 3. ECDH
        dh_secret = self._dh.exchange(sh.server_dh_public_key)

        # 4. Root Secret (§8.1)
        client_cert_hash = self._cred.cert_hash
        server_cert_hash = compute_cert_hash(server_cert)

        root_secret = derive_root_secret_classic(
            dh_secret, self._nonce, sh.server_nonce,
            client_cert_hash, server_cert_hash,
        )

        # 5. Session_ID (§5.5)
        session_id = derive_session_id(root_secret, self._nonce, sh.server_nonce)

        # 6. Handshake Key (for ClientFinish_MAC)
        hk = derive_handshake_key(root_secret)

        # 7. Challenge_Response
        challenge_input = compute_challenge_input(sh.server_challenge, self._nonce)
        challenge_resp  = self._cred.sign(challenge_input)

        # 8. ClientFinish_MAC
        cfin_input = compute_client_finish_input(
            self._client_hello_bytes, self._server_hello_bytes
        )
        finish_mac = hmac.new(hk, cfin_input, hashlib.sha256).digest()

        # Build ClientFinish
        cf = ClientFinish(
            challenge_response = challenge_resp,
            client_finish_mac  = finish_mac,
            session_id         = session_id,
            epoch              = 0,
            sequence           = 0,
        )
        wire = cf.to_wire()

        self._result = HandshakeResult(
            root_secret      = root_secret,
            session_id       = session_id,
            client_nonce     = self._nonce,
            server_nonce     = sh.server_nonce,
            client_cert_hash = client_cert_hash,
            server_cert_hash = server_cert_hash,
            selected_suite   = sh.selected_suite,
        )
        return wire

    @property
    def result(self) -> HandshakeResult:
        if self._result is None:
            raise RuntimeError("Handshake not complete")
        return self._result


# ---------------------------------------------------------------------------
# Server-side handshake (§4.5 right column)
# ---------------------------------------------------------------------------

class HandshakeServer:
    """
    Performs the server side of the SGCP handshake (Phases 1-5).

    Usage:
        hs = HandshakeServer(credential, ca_certs, device_registry)
        server_hello_wire = hs.process_client_hello(client_hello_wire)
        # ... send server_hello_wire, receive client_finish_wire ...
        hs.process_client_finish(client_finish_wire)
        result = hs.result
    """

    def __init__(
        self,
        credential:       CertificateCredential,
        ca_certs:         list,
        device_registry:  Optional[dict] = None,
    ) -> None:
        self._cred       = credential
        self._ca_certs   = ca_certs
        self._registry   = device_registry or {}
        self._dh         = X25519KeyPair()
        self._nonce      = generate_nonce(32)
        self._challenge  = generate_nonce(32)
        self._result: Optional[HandshakeResult] = None
        self._client_hello_bytes: Optional[bytes] = None
        self._server_hello_bytes: Optional[bytes] = None
        self._client_cert = None
        self._client_cert_hash: Optional[bytes] = None
        self._client_nonce: Optional[bytes] = None
        self._root_secret: Optional[bytes] = None
        self._session_id:  Optional[bytes] = None
        self._selected_suite = CipherSuite.X25519_AESGCM256_SHA256

    # ------------------------------------------------------------------
    # Process ClientHello → ServerHello
    # ------------------------------------------------------------------

    def process_client_hello(self, client_hello_wire: bytes) -> bytes:
        """
        Validate ClientHello and build ServerHello.

        Validates:
          - Client certificate chain (§5.3)
          - Device_ID against registry
          - Selects cipher suite
        """
        ch, _ = ClientHello.from_wire(client_hello_wire)
        self._client_hello_bytes = ch.serialize()
        self._client_nonce       = ch.client_nonce

        # Verify client cert
        client_cert = load_certificate_pem(ch.certificate_pem)
        verify_certificate_chain(client_cert, self._ca_certs,
                                 allow_self_signed=not self._ca_certs)
        self._client_cert      = client_cert
        self._client_cert_hash = compute_cert_hash(client_cert)

        # Registry check (§5.1)
        if self._registry:
            entry = self._registry.get(ch.device_id)
            if entry is None:
                raise AuthenticationError(
                    f"Device_ID {ch.device_id!r} not in registry"
                )
            if entry.get("status") != "AUTHORIZED":
                raise AuthenticationError(
                    f"Device_ID {ch.device_id!r} is not AUTHORIZED"
                )

        # Select suite
        for s in ch.supported_suites:
            if s in (CipherSuite.X25519_AESGCM256_SHA256,
                     CipherSuite.P256_AESGCM256_SHA256):
                self._selected_suite = s
                break

        # Build ServerHello (§5.3 Message 2)
        sh_data_for_sig = {
            "suite":     self._selected_suite,
            "cert":      self._cred.cert_pem().hex(),
            "nonce":     self._nonce.hex(),
            "dh_pub":    self._dh.public_bytes.hex(),
            "challenge": self._challenge.hex(),
        }
        import json
        sh_data_bytes = json.dumps(sh_data_for_sig).encode()

        sig_input = compute_hello_signature_input(
            self._client_hello_bytes, sh_data_bytes
        )
        signature = self._cred.sign(sig_input)

        sh = ServerHello(
            selected_suite           = self._selected_suite,
            server_certificate_pem   = self._cred.cert_pem(),
            server_nonce             = self._nonce,
            server_dh_public_key     = self._dh.public_bytes,
            server_challenge         = self._challenge,
            server_hello_signature   = signature,
        )
        wire = sh.to_wire()
        self._server_hello_bytes = sh.serialize()

        # Pre-compute shared secret (we have client's DH key)
        dh_secret = self._dh.exchange(ch.client_dh_public_key)
        self._root_secret = derive_root_secret_classic(
            dh_secret, ch.client_nonce, self._nonce,
            self._client_cert_hash, self._cred.cert_hash,
        )
        self._session_id = derive_session_id(
            self._root_secret, ch.client_nonce, self._nonce
        )
        self._client_nonce = ch.client_nonce
        return wire

    # ------------------------------------------------------------------
    # Process ClientFinish → complete handshake
    # ------------------------------------------------------------------

    def process_client_finish(self, client_finish_wire: bytes) -> None:
        """
        Validate ClientFinish (§5.3 Message 3).

        Validates:
          - Challenge_Response signature
          - ClientFinish_MAC
        """
        if self._client_cert is None:
            raise RuntimeError("Must call process_client_hello() first")

        cf, _ = ClientFinish.from_wire(client_finish_wire)

        # Verify Challenge_Response
        challenge_input = compute_challenge_input(self._challenge, self._client_nonce)
        try:
            verify_signature(self._client_cert, challenge_input, cf.challenge_response)
        except AuthenticationError as exc:
            raise ChallengeResponseError("ClientFinish: challenge response invalid") from exc

        # Verify ClientFinish_MAC
        hk          = derive_handshake_key(self._root_secret)
        cfin_input  = compute_client_finish_input(
            self._client_hello_bytes, self._server_hello_bytes
        )
        expected_mac = hmac.new(hk, cfin_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_mac, cf.client_finish_mac):
            raise AuthenticationError("ClientFinish_MAC verification failed")

        self._result = HandshakeResult(
            root_secret      = self._root_secret,
            session_id       = self._session_id,
            client_nonce     = self._client_nonce,
            server_nonce     = self._nonce,
            client_cert_hash = self._client_cert_hash,
            server_cert_hash = self._cred.cert_hash,
            selected_suite   = self._selected_suite,
        )

    @property
    def result(self) -> HandshakeResult:
        if self._result is None:
            raise RuntimeError("Handshake not complete")
        return self._result


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------

def compute_cert_hash(cert) -> bytes:
    """SHA-256 of DER certificate (§4.3 / §8.1)."""
    from cryptography.hazmat.primitives import serialization
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).digest()

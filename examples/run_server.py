"""
examples/run_server.py
======================
SGCP TCP Server — ready to run.

Usage:
    python examples/run_server.py [--host 0.0.0.0] [--port 9443]

What it does:
  1. Loads server certificate + private key
  2. Listens on TCP port 9443
  3. Performs SGCP handshake with the connecting client
  4. Receives messages (text or media) and echoes them back
  5. Prints every packet with its type, sequence, and epoch

Requires:
    certs/ca.crt, certs/server.crt, certs/server.key
    (generate with: python examples/generate_certs.py)
"""

import argparse
import logging
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sgcp.protocol.handshake import HandshakeServer, HandshakeResult
from sgcp.protocol.server    import SGCPServer
from sgcp.session.context    import ContextTuple
from sgcp.x509_integration   import (
    CertificateCredential, load_certificate_file, verify_certificate_chain
)
from sgcp.media.transfer     import reassemble_file
from sgcp.message            import SGCPMessage

# ── logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  SERVER  %(levelname)-7s  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("sgcp.server")

# ── cert paths ────────────────────────────────────────────────────────────────
BASE    = os.path.join(os.path.dirname(__file__), "..", "certs")
CA_CRT  = os.path.join(BASE, "ca.crt")
SRV_CRT = os.path.join(BASE, "server.crt")
SRV_KEY = os.path.join(BASE, "server.key")
CLI_CRT = os.path.join(BASE, "client.crt")   # trusted client cert


# ── framing helpers (4-byte length prefix) ───────────────────────────────────

def send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_frame(sock: socket.socket) -> bytes:
    raw_len = _recv_exact(sock, 4)
    length  = struct.unpack(">I", raw_len)[0]
    return _recv_exact(sock, length)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly")
        buf += chunk
    return buf


# ── handshake ─────────────────────────────────────────────────────────────────

def do_handshake(conn: socket.socket, addr) -> tuple[HandshakeResult, ContextTuple]:
    log.info("Handshake starting with %s:%d", *addr)

    credential  = CertificateCredential.from_files(SRV_CRT, SRV_KEY)
    ca_cert     = load_certificate_file(CA_CRT)
    client_cert = load_certificate_file(CLI_CRT)
    ca_certs    = [ca_cert, client_cert]   # trust both CA and pre-known client cert

    hs = HandshakeServer(credential, ca_certs)

    # ── Message 1: ClientHello ────────────────────────────────────────────────
    log.info("  Waiting for ClientHello…")
    client_hello_wire = recv_frame(conn)
    server_hello_wire = hs.process_client_hello(client_hello_wire)
    log.info("  ✓ ClientHello received — client cert validated")

    # ── Message 2: ServerHello ────────────────────────────────────────────────
    send_frame(conn, server_hello_wire)
    log.info("  ✓ ServerHello sent")

    # ── Message 3: ClientFinish ───────────────────────────────────────────────
    client_finish_wire = recv_frame(conn)
    hs.process_client_finish(client_finish_wire)
    log.info("  ✓ ClientFinish received — handshake complete!")

    result = hs.result
    log.info("  Session-ID : %s", result.session_id.hex())
    log.info("  Root-Secret: %s…  (never transmitted)", result.root_secret.hex()[:32])

    context = ContextTuple(
        device_id   = "sgcp-server-device-001",
        protocol    = 6,                    # TCP
        local_port  = addr[1],
        remote_port = addr[1],
        socket_id   = os.urandom(8),        # unique per connection
        session_id  = result.session_id,
    )
    return result, context


# ── message handler ───────────────────────────────────────────────────────────

def handle_connection(conn: socket.socket, addr) -> None:
    """Handle one connected client for its entire session."""
    result, context = do_handshake(conn, addr)
    server = SGCPServer(result, context)
    log.info("=== Session active — listening for messages ===")

    # Accumulate media segments for reassembly
    media_buffer: dict[bytes, list] = {}   # file_hash → [segments]

    try:
        while True:
            wire = recv_frame(conn)
            if not wire:
                break

            msg: SGCPMessage = server.receive(wire)

            if msg.is_data:
                # ── Normal text / binary message ──────────────────────────────
                try:
                    text = msg.text
                    log.info("📨  DATA  seq=%-4d  epoch=%d  \"%s\"",
                             msg.sequence, msg.epoch,
                             text[:80] + ("…" if len(text) > 80 else ""))
                except UnicodeDecodeError:
                    log.info("📨  DATA  seq=%-4d  epoch=%d  [%d raw bytes]",
                             msg.sequence, msg.epoch, len(msg.plaintext))

                # Echo back to the client
                reply = f"[Server echo | seq={msg.sequence}]: {msg.plaintext.decode(errors='replace')}"
                wire_reply = server.send(reply)
                send_frame(conn, wire_reply)
                log.info("📤  Echoed back to client")

            elif msg.is_media:
                # ── Media segment ─────────────────────────────────────────────
                seg = msg.media_segment
                fh  = seg.file_hash

                if fh not in media_buffer:
                    media_buffer[fh] = []
                    log.info("🎵  MEDIA transfer started — %d segments expected",
                             seg.total_segments)

                media_buffer[fh].append(seg)
                pct = 100 * len(media_buffer[fh]) // seg.total_segments
                log.info("🎵  MEDIA seg %-4d/%d  seq=%-4d  epoch=%d  [%d%%]",
                         seg.segment_index + 1, seg.total_segments,
                         msg.sequence, msg.epoch, pct)

                # All segments received → reassemble
                if len(media_buffer[fh]) >= seg.total_segments:
                    data = reassemble_file(media_buffer[fh])
                    log.info("✅  MEDIA complete!  %d bytes  SHA-256=%s…",
                             len(data), fh.hex()[:32])

                    # Save to disk
                    out_path = f"received_file_{fh.hex()[:8]}.bin"
                    with open(out_path, "wb") as f:
                        f.write(data)
                    log.info("💾  Saved to: %s", out_path)

                    # Acknowledge completion
                    ack = server.send(f"MEDIA_COMPLETE:{fh.hex()[:16]}")
                    send_frame(conn, ack)
                    del media_buffer[fh]

    except ConnectionError:
        log.info("Client disconnected.")
    except Exception as exc:
        log.error("Error: %s", exc, exc_info=True)
    finally:
        conn.close()
        log.info("=== Session closed ===")


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SGCP TCP Server")
    parser.add_argument("--host", default="0.0.0.0",  help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--port", default=9443, type=int, help="TCP port (default: 9443)")
    args = parser.parse_args()

    # Verify cert files exist
    for path in [CA_CRT, SRV_CRT, SRV_KEY]:
        if not os.path.exists(path):
            log.error("Missing cert file: %s", path)
            log.error("Run: python examples/generate_certs.py")
            sys.exit(1)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((args.host, args.port))
        sock.listen(1)
        log.info("╔══════════════════════════════════════════════╗")
        log.info("║  SGCP Server listening on %s:%d       ║", args.host, args.port)
        log.info("║  Waiting for client connection…             ║")
        log.info("╚══════════════════════════════════════════════╝")

        while True:
            conn, addr = sock.accept()
            log.info("New connection from %s:%d", *addr)
            handle_connection(conn, addr)


if __name__ == "__main__":
    main()

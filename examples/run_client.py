"""
examples/run_client.py
======================
SGCP TCP Client — interactive terminal client.

Usage:
    python examples/run_client.py [--host SERVER_IP] [--port 9443]

Commands (type at the prompt after connecting):
    msg <text>          Send a normal text message to the server
    file <path>         Send any file as SGCP media segments
    rotate              Manually trigger epoch key rotation
    quit                Disconnect

What it does:
  1. Loads client certificate + private key
  2. Connects to the server over TCP
  3. Performs full SGCP handshake (ClientHello → ServerHello → ClientFinish)
  4. Enters interactive mode: send messages and files
  5. Receives and prints server replies

Requires:
    certs/ca.crt, certs/client.crt, certs/client.key, certs/server.crt
    (generate with: python examples/generate_certs.py)
"""

import argparse
import logging
import os
import socket
import struct
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sgcp.protocol.handshake import HandshakeClient, HandshakeResult
from sgcp.protocol.client    import SGCPClient
from sgcp.session.context    import ContextTuple
from sgcp.x509_integration   import (
    CertificateCredential, load_certificate_file
)
from sgcp.media.transfer     import segment_file, TransferStats
from sgcp.constants          import MediaCodec
from sgcp.message            import SGCPMessage

# ── logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  CLIENT  %(levelname)-7s  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("sgcp.client")

# ── cert paths ────────────────────────────────────────────────────────────────
BASE    = os.path.join(os.path.dirname(__file__), "..", "certs")
CA_CRT  = os.path.join(BASE, "ca.crt")
SRV_CRT = os.path.join(BASE, "server.crt")
CLI_CRT = os.path.join(BASE, "client.crt")
CLI_KEY = os.path.join(BASE, "client.key")


# ── framing helpers ───────────────────────────────────────────────────────────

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

def do_handshake(sock: socket.socket, server_addr: tuple) -> tuple[HandshakeResult, ContextTuple]:
    log.info("Starting SGCP handshake with %s:%d…", *server_addr)

    credential  = CertificateCredential.from_files(CLI_CRT, CLI_KEY)
    ca_cert     = load_certificate_file(CA_CRT)
    server_cert = load_certificate_file(SRV_CRT)
    ca_certs    = [ca_cert, server_cert]   # trust both CA and pre-known server cert

    hs = HandshakeClient(credential, ca_certs)

    # ── Message 1: ClientHello ────────────────────────────────────────────────
    client_hello_wire = hs.build_client_hello()
    send_frame(sock, client_hello_wire)
    log.info("  ✓ ClientHello sent (cert + DH key + nonce)")

    # ── Message 2: ServerHello ────────────────────────────────────────────────
    server_hello_wire = recv_frame(sock)
    client_finish_wire = hs.process_server_hello(server_hello_wire)
    log.info("  ✓ ServerHello received — server cert and signature verified")

    # ── Message 3: ClientFinish ───────────────────────────────────────────────
    send_frame(sock, client_finish_wire)
    log.info("  ✓ ClientFinish sent — handshake complete!")

    result = hs.result
    log.info("  Session-ID : %s", result.session_id.hex())
    log.info("  Root-Secret: %s…  (derived locally, never sent)", result.root_secret.hex()[:32])

    local_port  = sock.getsockname()[1]
    remote_port = server_addr[1]

    context = ContextTuple(
        device_id   = "sgcp-client-device-001",
        protocol    = 6,            # TCP
        local_port  = local_port,
        remote_port = remote_port,
        socket_id   = os.urandom(8),
        session_id  = result.session_id,
    )
    return result, context


# ── background receiver thread ────────────────────────────────────────────────

def receive_loop(sock: socket.socket, client: SGCPClient) -> None:
    """Background thread that receives all incoming server packets."""
    try:
        while True:
            wire = recv_frame(sock)
            if not wire:
                break

            try:
                msg: SGCPMessage = client.receive(wire)
            except Exception as exc:
                log.warning("Receive error: %s — packet discarded", exc)
                continue

            if msg.is_data:
                try:
                    print(f"\n  📨  Server  seq={msg.sequence}  epoch={msg.epoch}")
                    print(f"      \"{msg.text}\"")
                except UnicodeDecodeError:
                    print(f"\n  📨  Server  seq={msg.sequence}  "
                          f"[{len(msg.plaintext)} raw bytes]")
            elif msg.is_media:
                seg = msg.media_segment
                print(f"\n  🎵  Server media seg {seg.segment_index + 1}"
                      f"/{seg.total_segments}  seq={msg.sequence}")

            print("> ", end="", flush=True)

    except (ConnectionError, OSError):
        print("\n  [Server disconnected]")


# ── interactive send loop ─────────────────────────────────────────────────────

def interactive_loop(sock: socket.socket, client: SGCPClient) -> None:
    """
    Interactive REPL for sending messages and files.

    Commands:
        msg <text>          Send a text message
        file <path>         Send a file as media segments
        rotate              Rotate the epoch key
        quit                Disconnect
    """
    print("""
┌──────────────────────────────────────────────────────┐
│  SGCP Client — Interactive Mode                      │
│                                                      │
│  Commands:                                           │
│    msg <text>    Send a text message                 │
│    file <path>   Send a file (any type) as media     │
│    rotate        Rotate epoch key (forward secrecy)  │
│    quit          Disconnect                          │
└──────────────────────────────────────────────────────┘
""")

    while True:
        try:
            line = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            line = "quit"

        if not line:
            continue

        parts = line.split(None, 1)
        cmd   = parts[0].lower()
        arg   = parts[1] if len(parts) > 1 else ""

        # ── msg ──────────────────────────────────────────────────────────────
        if cmd == "msg":
            if not arg:
                print("  Usage: msg <text>")
                continue
            wire = client.send(arg)
            send_frame(sock, wire)
            log.info("📤  Sent DATA  seq=%d  epoch=%d  \"%s\"",
                     client.send_sequence - 1, client.current_epoch,
                     arg[:60] + ("…" if len(arg) > 60 else ""))

        # ── file ─────────────────────────────────────────────────────────────
        elif cmd == "file":
            if not arg or not os.path.isfile(arg):
                print(f"  Error: file not found: {arg!r}")
                continue

            with open(arg, "rb") as f:
                file_data = f.read()

            file_size  = len(file_data)
            seg_size   = 8192
            import math
            total_segs = math.ceil(file_size / seg_size)

            print(f"  Sending: {arg}")
            print(f"  Size   : {file_size:,} bytes")
            print(f"  Segments: {total_segs} × {seg_size} bytes")

            segments = list(segment_file(file_data, segment_size=seg_size,
                                          codec=MediaCodec.MP3))
            for seg in segments:
                # Rotate epoch at segment 512 (§14.6)
                if seg.segment_index == 512:
                    new_ep = client.rotate_epoch()
                    log.info("  Epoch rotated → %d at segment 512", new_ep)

                wire = client.send_media_segment(seg)
                send_frame(sock, wire)

                # Progress bar
                pct = 100 * (seg.segment_index + 1) // total_segs
                bar = "█" * (pct // 5) + "░" * (20 - pct // 5)
                print(f"\r  [{bar}] {pct:3d}%  ({seg.segment_index + 1}/{total_segs})",
                      end="", flush=True)

            print(f"\n  ✓ Transfer complete — {file_size:,} bytes in {total_segs} segments")
            log.info("File transfer complete: %s", arg)

        # ── rotate ───────────────────────────────────────────────────────────
        elif cmd == "rotate":
            new_epoch = client.rotate_epoch()
            print(f"  ✓ Epoch rotated → {new_epoch}  (old keys erased)")

        # ── quit ─────────────────────────────────────────────────────────────
        elif cmd == "quit":
            print("  Disconnecting…")
            break

        else:
            print(f"  Unknown command: {cmd!r}  (try: msg, file, rotate, quit)")


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SGCP TCP Client")
    parser.add_argument("--host", default="127.0.0.1", help="Server IP (default: 127.0.0.1)")
    parser.add_argument("--port", default=9443, type=int, help="Server port (default: 9443)")
    args = parser.parse_args()

    for path in [CA_CRT, CLI_CRT, CLI_KEY, SRV_CRT]:
        if not os.path.exists(path):
            log.error("Missing cert file: %s", path)
            log.error("Run: python examples/generate_certs.py")
            sys.exit(1)

    log.info("Connecting to %s:%d…", args.host, args.port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((args.host, args.port))
    log.info("TCP connected ✓")

    try:
        result, context = do_handshake(sock, (args.host, args.port))
        client = SGCPClient(result, context)
        log.info("SGCP session established ✓  %s", client)

        # Start background receiver
        t = threading.Thread(target=receive_loop, args=(sock, client),
                             daemon=True)
        t.start()

        # Interactive loop (blocks until user types 'quit')
        interactive_loop(sock, client)

    finally:
        sock.close()
        log.info("Disconnected.")


if __name__ == "__main__":
    main()

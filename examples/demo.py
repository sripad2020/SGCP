"""
examples/demo.py
================
Complete SGCP demonstration — Normal Messages + Media Transfer.

This script shows EXACTLY how the client and server work,
step by step, with printed output at every stage.

Run it with:
    cd sgcp-protocol
    pip install -e .
    python examples/demo.py

STEPS DEMONSTRATED
==================
  Phase 0  — Pre-shared session setup (replaces handshake for demo)
  Phase 1  — Client sends a normal TEXT message
  Phase 2  — Server replies with a normal BINARY message
  Phase 3  — Interleaved messages (full-duplex conversation)
  Phase 4  — Client sends an MP3 file as media segments
  Phase 5  — Epoch rotation mid-transfer
  Phase 6  — File reassembly + integrity verification
  Phase 7  — Session summary
"""

import os
import sys
import hashlib
import logging

# ── make the package importable without pip install ──────────────────────────
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
# ─────────────────────────────────────────────────────────────────────────────

from sgcp.constants import Direction, MediaCodec
from sgcp.crypto.ecdh import X25519KeyPair, generate_nonce
from sgcp.crypto.kdf import (
    derive_root_secret_classic,
    derive_session_id,
    compute_context_binding,
)
from sgcp.message import SGCPMessage
from sgcp.packet.media import compute_file_hash
from sgcp.protocol.client import SGCPClient
from sgcp.protocol.server import SGCPServer
from sgcp.protocol.handshake import HandshakeResult
from sgcp.session.context import ContextTuple
from sgcp.media.transfer import (
    segment_file,
    reassemble_file,
    MediaFileTransferClient,
    MediaFileTransferServer,
)


# ─────────────────────────────────────────────────────────────────────────────
# Logging — show DEBUG so every internal step is visible
# ─────────────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.DEBUG,
    format="  [%(name)s] %(message)s",
)
log = logging.getLogger("demo")


def separator(title: str = "") -> None:
    width = 70
    if title:
        pad = (width - len(title) - 2) // 2
        print(f"\n{'═' * pad} {title} {'═' * pad}")
    else:
        print("─" * width)


def print_msg(label: str, msg: SGCPMessage) -> None:
    kind = "DATA" if msg.is_data else f"MEDIA seg {msg.media_segment.segment_index}"
    print(f"  ✓ {label}: seq={msg.sequence} epoch={msg.epoch} type={kind}")
    if msg.is_data:
        preview = msg.plaintext[:60].decode("utf-8", errors="replace")
        if len(msg.plaintext) > 60:
            preview += "…"
        print(f"    Content: \"{preview}\"")
    else:
        seg = msg.media_segment
        print(f"    Segment {seg.segment_index + 1}/{seg.total_segments} "
              f"({len(seg.segment_data)} bytes, codec=0x{seg.codec:02X})")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 0 — Session setup (simulates completed handshake)
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 0 — Session Setup (Simulated Handshake)")

# In production: HandshakeClient / HandshakeServer drive this.
# Here we construct the same Root Secret on both sides (as they would
# after a real handshake) to skip needing X.509 cert files.

print("\n  [Step 0.1]  ECDH key exchange (both sides)")
client_dh = X25519KeyPair()
server_dh = X25519KeyPair()
dh_secret_c = client_dh.exchange(server_dh.public_bytes)  # Client's view
dh_secret_s = server_dh.exchange(client_dh.public_bytes)  # Server's view
assert dh_secret_c == dh_secret_s, "DH shared secrets must match!"
print(f"  ✓ DH shared secret:   {dh_secret_c.hex()[:32]}…  (32 bytes)")

print("\n  [Step 0.2]  Derive Root Secret (§8.1)")
client_nonce = generate_nonce(32)
server_nonce = generate_nonce(32)
# In a real handshake, cert hashes come from SHA-256(DER cert)
client_cert_hash = hashlib.sha256(b"client-certificate-placeholder").digest()
server_cert_hash = hashlib.sha256(b"server-certificate-placeholder").digest()

root_secret = derive_root_secret_classic(
    dh_secret_c, client_nonce, server_nonce,
    client_cert_hash, server_cert_hash,
)
print(f"  ✓ Root Secret:        {root_secret.hex()[:32]}…  (32 bytes)")

print("\n  [Step 0.3]  Derive Session_ID (§5.5)")
session_id = derive_session_id(root_secret, client_nonce, server_nonce)
print(f"  ✓ Session_ID:         {session_id.hex()}  (16 bytes)")

print("\n  [Step 0.4]  Context Binding (§5.6) — Device-Port-Socket")
ctx_c = ContextTuple(
    device_id   = "client-device-001",
    protocol    = 6,           # TCP
    local_port  = 12345,
    remote_port = 443,
    socket_id   = b"socket-cookie-001",
    session_id  = session_id,
)
ctx_s = ContextTuple(
    device_id   = "server-device-001",
    protocol    = 6,
    local_port  = 443,
    remote_port = 12345,
    socket_id   = b"socket-cookie-001",
    session_id  = session_id,
)
ctx_binding = ctx_c.compute_binding()
print(f"  ✓ Context_Binding:    {ctx_binding.hex()[:32]}…  (32 bytes)")

print("\n  [Step 0.5]  Create SGCPClient and SGCPServer (both start at N0, Epoch 0)")
hs_result = HandshakeResult(
    root_secret      = root_secret,
    session_id       = session_id,
    client_nonce     = client_nonce,
    server_nonce     = server_nonce,
    client_cert_hash = client_cert_hash,
    server_cert_hash = server_cert_hash,
    selected_suite   = 0x0001,
)

client = SGCPClient(hs_result, ctx_c)
server = SGCPServer(hs_result, ctx_s)

print(f"  ✓ {client}")
print(f"  ✓ {server}")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 1 — Client sends a normal text message
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 1 — Client → Server: Normal Text Message")

print("\n  [Step 1.1]  Client calls send('Hello, Server!')")
print("              → Phase 8: derive keys → AEAD-encrypt → transform → wire packet")
wire1 = client.send("Hello, Server!  This is an SGCP secured message.")
print(f"  ✓ Wire bytes:         {len(wire1)} bytes  (header={48}B + encrypted payload)")
print(f"  ✓ Client send_seq now: {client.send_sequence}  (was 0)")

print("\n  [Step 1.2]  Server calls receive(wire1)")
print("              → Phase 9: parse header → replay check → Key_ID verify →")
print("                         untransform → AEAD-decrypt → advance state graph")
msg1 = server.receive(wire1)
print_msg("Server received", msg1)
print(f"  ✓ Server recv_seq now: {server.recv_sequence}  (was 0)")
assert msg1.is_data
assert msg1.text == "Hello, Server!  This is an SGCP secured message."
print("  ✓ Plaintext verified byte-for-byte ✓")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 2 — Server replies
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 2 — Server → Client: Normal Reply")

print("\n  [Step 2.1]  Server sends a reply")
reply_text = "Hello, Client!  SGCP session is active. Epoch=0, Seq=0 (S->C)."
wire2 = server.send(reply_text)
print(f"  ✓ Wire bytes:         {len(wire2)} bytes")

print("\n  [Step 2.2]  Client receives the reply")
msg2 = client.receive(wire2)
print_msg("Client received", msg2)
assert msg2.is_data and msg2.text == reply_text
print("  ✓ Reply verified ✓")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 3 — Interleaved full-duplex conversation
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 3 — Full-Duplex Conversation (3 exchanges)")

messages = [
    ("C→S", "What's the weather like?"),
    ("S→C", "Sunny and 28°C — data channel is perfectly symmetric!"),
    ("C→S", "Send me the MP3 file next."),
    ("S→C", "Acknowledged. Initiating media transfer."),
]

for label, text in messages:
    if label == "C→S":
        wire = client.send(text)
        msg  = server.receive(wire)
        print(f"  {label}  seq={msg.sequence}  \"{text[:50]}\"")
    else:
        wire = server.send(text)
        msg  = client.receive(wire)
        print(f"  {label}  seq={msg.sequence}  \"{text[:50]}\"")

print(f"\n  State after conversation:")
print(f"    Client → send_seq={client.send_sequence}  recv_seq={client.recv_sequence}")
print(f"    Server → send_seq={server.send_sequence}  recv_seq={server.recv_sequence}")
print(f"    Both sides independently maintain their state — no sync messages needed (§13) ✓")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 4 — Client sends an MP3 file as media segments
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 4 — Client → Server: MP3 Media Transfer (§14)")

# Simulate an MP3 file (128 KiB of random data for demo speed)
MP3_SIZE = 128 * 1024   # 128 KiB  (use 7*1024*1024 for §14.2 full example)
SEGMENT_SIZE = 8192     # 8 KiB per segment  (§14.2)
mp3_data = os.urandom(MP3_SIZE)
file_hash = compute_file_hash(mp3_data)
total_segs = -(-MP3_SIZE // SEGMENT_SIZE)   # ceil division

print(f"\n  File: {MP3_SIZE/1024:.0f} KiB  |  "
      f"Segment size: {SEGMENT_SIZE//1024} KiB  |  "
      f"Total segments: {total_segs}")
print(f"  File SHA-256: {file_hash.hex()[:32]}…")

print("\n  [Step 4.1]  Segment the file  →  MediaSegmentInner objects")
segments = list(segment_file(mp3_data, segment_size=SEGMENT_SIZE,
                              codec=MediaCodec.MP3))
print(f"  ✓ Created {len(segments)} segments")

print("\n  [Step 4.2]  Client sends each segment as MEDIA_SEGMENT packet (0x10)")
print(f"              Each packet gets its own unique Packet_Key (unique per seq)")

received_wire_packets = []
for seg in segments:
    wire = client.send_media_segment(seg)
    received_wire_packets.append(wire)

print(f"  ✓ Client sent {len(segments)} MEDIA_SEGMENT packets")
print(f"  ✓ Client send_seq now: {client.send_sequence}  (each segment consumed one seq)")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 5 — Server receives all segments via unified receive()
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 5 — Server Receives Media Segments via unified receive()")

print("\n  [Step 5.1]  Server calls receive() for each wire packet")
print("              receive() auto-detects packet type → returns SGCPMessage")
print("              msg.is_media == True  →  msg.media_segment contains the data")

receiver = MediaFileTransferServer(server, total_segments=len(segments))
for wire in received_wire_packets:
    seg = receiver.receive_segment(wire)   # internally calls server.receive()

print(f"\n  ✓ All {receiver._stats.segments_received} segments received")
print(f"  ✓ Total bytes received: {receiver._stats.bytes_received:,}")
print(f"  ✓ is_complete(): {receiver.is_complete()}")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 6 — File reassembly + integrity check
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 6 — File Reassembly + File_Hash Integrity Check (§6.3)")

print("\n  [Step 6.1]  Reassemble segments in order")
reassembled = receiver.reassemble()
print(f"  ✓ Reassembled:  {len(reassembled):,} bytes")

print("\n  [Step 6.2]  Verify SHA-256 File_Hash end-to-end")
actual_hash = compute_file_hash(reassembled)
print(f"  Original  SHA-256: {file_hash.hex()[:32]}…")
print(f"  Received  SHA-256: {actual_hash.hex()[:32]}…")
assert actual_hash == file_hash, "File_Hash mismatch! Data corruption detected."
print("  ✓ File_Hash matches — end-to-end integrity verified ✓")
assert reassembled == mp3_data
print("  ✓ Byte-for-byte identical to the original file ✓")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 7 — Epoch rotation demo
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 7 — Epoch Rotation (§10.2) — Forward Secrecy")

print(f"\n  Current epoch: {client.current_epoch}")
print("  [Step 7.1]  Client triggers epoch rotation (e.g. after 512 segments)")

new_epoch_c = client.rotate_epoch()
print(f"  ✓ Client new epoch: {new_epoch_c}")

new_epoch_s = server.rotate_epoch()
print(f"  ✓ Server new epoch: {new_epoch_s}")

print("\n  [Step 7.2]  Send a message in the new epoch")
wire_new = client.send("First message in the new epoch — old keys erased.")
msg_new  = server.receive(wire_new)
print_msg("Server received (new epoch)", msg_new)
assert msg_new.is_data
print(f"  ✓ Epoch in header: {msg_new.epoch}")


# ─────────────────────────────────────────────────────────────────────────────
# PHASE 8 — Session summary
# ─────────────────────────────────────────────────────────────────────────────
separator("PHASE 8 — Session Summary")

print(f"""
  Session ID     : {session_id.hex()}
  Cipher Suite   : X25519 + AES-256-GCM + SHA-256 (0x0001)
  Final Epoch    : {client.current_epoch}

  Client (C→S channel)
    Messages sent   : {client.send_sequence} packets  (each with a unique key)
    Messages recvd  : {client.recv_sequence} packets

  Server (S→C channel)
    Messages sent   : {server.send_sequence} packets
    Messages recvd  : {server.recv_sequence} packets

  Media Transfer
    File size       : {MP3_SIZE:,} bytes
    Segments        : {len(segments)}  ×  {SEGMENT_SIZE} bytes
    File_Hash       : {file_hash.hex()[:32]}…  ✓

  Security guarantees (per IETF draft):
    ✓  Unique Packet_Key per packet (no key reuse ever)
    ✓  AEAD authentication (AES-256-GCM, 128-bit tag)
    ✓  State-dependent XOR transform (wire-pattern obfuscation)
    ✓  Hash-chain integrity (N0→N1→N2… tamper-evident)
    ✓  Replay protection (sliding-window bitmap, W=64)
    ✓  Forward secrecy (old Epoch Keys erased on rotation)
    ✓  Context binding (Device-Port-Socket bound to all keys)
    ✓  Full-duplex independence (C→S ≠ S→C key streams)
    ✓  End-to-end file integrity (SHA-256 File_Hash)
""")

separator()
print("  Demo complete — all assertions passed. ✓")
separator()

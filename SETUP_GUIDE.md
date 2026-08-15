# SGCP Protocol — Setup & Communication Guide

> **State Graph Cryptographic Protocol** — `draft-sgcp-state-graph-cryptographic-protocol-00`
> 
> This guide shows how to configure a server on one machine and a client on another
> so they can communicate securely over a network.

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Installation](#2-installation)
3. [Generate Certificates](#3-generate-certificates)
4. [Share Certificates Between Machines](#4-share-certificates-between-machines)
5. [Start the Server](#5-start-the-server)
6. [Start the Client](#6-start-the-client)
7. [Send Messages and Files](#7-send-messages-and-files)
8. [What You'll See](#8-what-youll-see)
9. [How It Works — The Full Flow](#9-how-it-works--the-full-flow)
10. [Troubleshooting](#10-troubleshooting)
11. [Use in Your Own Code](#11-use-in-your-own-code)

---

## 1. Prerequisites

Both machines need:

| Requirement | Version |
|---|---|
| Python | 3.10 or later |
| pip | any recent version |
| Network | Both machines on same network (or internet with port forwarding) |

Check your Python version:
```bash
python --version
# or on Windows:
py --version
```

---

## 2. Installation

**On BOTH machines** — run these commands:

```bash
# Clone or copy the sgcp-protocol folder to your machine
# Then install the package:

cd sgcp-protocol

# Install dependencies + the package itself
pip install cryptography pycryptodome typing-extensions
pip install sgcp

# Verify it works
python -c "import sgcp; print('SGCP', sgcp.__version__, '— installed OK')"
```

> **Windows users:** Replace `pip` with `py -m pip` if needed.

---

## 3. Generate Certificates

> [!IMPORTANT]
> Do this **only on ONE machine** (e.g., the server machine), then copy the certificate files to the other machine.

```bash
# Run the certificate generator
python examples/generate_certs.py
```

This creates the `certs/` folder with:

```
certs/
├── ca.crt        ← Certificate Authority (trust anchor)
├── ca.key        ← CA private key       [KEEP PRIVATE — server machine only]
├── server.crt    ← Server identity certificate
├── server.key    ← Server private key   [KEEP PRIVATE — server machine only]
├── client.crt    ← Client identity certificate
└── client.key    ← Client private key   [KEEP PRIVATE — client machine only]
```

---

## 4. Share Certificates Between Machines

Copy these files from the **server machine → client machine**:

| File | Why |
|---|---|
| `certs/ca.crt` | So the client trusts the server's certificate |
| `certs/server.crt` | So the client can verify server identity |
| `certs/client.crt` | Server needs to verify client identity |

**Do NOT copy** `ca.key`, `server.key` — keep those on the server machine only.
**`client.key`** stays on the client machine only.

### Quick copy via SCP (Linux/Mac):
```bash
# From server machine, push to client machine:
scp certs/ca.crt     user@CLIENT_IP:/path/to/sgcp-protocol/certs/
scp certs/server.crt user@CLIENT_IP:/path/to/sgcp-protocol/certs/
scp certs/client.crt user@CLIENT_IP:/path/to/sgcp-protocol/certs/
```

### Quick copy via USB / shared folder (Windows):
Copy `ca.crt`, `server.crt`, `client.crt` into the `certs/` folder on the client machine.

### File layout after sharing:

```
SERVER MACHINE             CLIENT MACHINE
certs/                     certs/
  ca.crt      ✓              ca.crt      ✓  (copied from server)
  ca.key      ✓              server.crt  ✓  (copied from server)
  server.crt  ✓              client.crt  ✓  (copied from server)
  server.key  ✓              client.key  ✓  (generated locally OR copied)
  client.crt  ✓
```

---

## 5. Start the Server

**On the SERVER machine:**

```bash
# Listen on all interfaces, port 9443
python examples/run_server.py

# Or specify host and port explicitly:
python examples/run_server.py --host 0.0.0.0 --port 9443
```

Expected output:
```
09:00:00  SERVER  INFO     ╔══════════════════════════════════════════════╗
09:00:00  SERVER  INFO     ║  SGCP Server listening on 0.0.0.0:9443       ║
09:00:00  SERVER  INFO     ║  Waiting for client connection…             ║
09:00:00  SERVER  INFO     ╚══════════════════════════════════════════════╝
```

> **Firewall:** Make sure port 9443 (TCP) is open on the server machine.
> 
> **Windows:** Allow it in Windows Defender Firewall when prompted.
> 
> **Linux:** `sudo ufw allow 9443/tcp`

---

## 6. Start the Client

**On the CLIENT machine:**

```bash
# Connect to server (replace SERVER_IP with the server's actual IP address)
python examples/run_client.py --host SERVER_IP --port 9443

# Local test (both on same machine):
python examples/run_client.py --host 127.0.0.1 --port 9443
```

Find the server's IP address:
- **Windows:** `ipconfig` → look for IPv4 Address
- **Linux/Mac:** `ip addr` or `ifconfig`

Expected output after connecting:
```
09:00:05  CLIENT  INFO     Connecting to 192.168.1.10:9443…
09:00:05  CLIENT  INFO     TCP connected ✓
09:00:05  CLIENT  INFO     Starting SGCP handshake…
09:00:05  CLIENT  INFO       ✓ ClientHello sent (cert + DH key + nonce)
09:00:05  CLIENT  INFO       ✓ ServerHello received — server cert verified
09:00:05  CLIENT  INFO       ✓ ClientFinish sent — handshake complete!
09:00:05  CLIENT  INFO       Session-ID : a3f7b2c1d8e4f901...
09:00:05  CLIENT  INFO     SGCP session established ✓
```

---

## 7. Send Messages and Files

After connecting, the client enters **interactive mode**:

```
┌──────────────────────────────────────────────────────┐
│  SGCP Client — Interactive Mode                      │
│                                                      │
│  Commands:                                           │
│    msg <text>    Send a text message                 │
│    file <path>   Send a file (any type) as media     │
│    rotate        Rotate epoch key (forward secrecy)  │
│    quit          Disconnect                          │
└──────────────────────────────────────────────────────┘

>
```

### Send a text message:
```
> msg Hello from the client machine!
```
Server receives it, echoes it back:
```
  📨  Server  seq=0  epoch=0
      "[Server echo | seq=0]: Hello from the client machine!"
```

### Send a file (MP3, video, any binary):
```
> file /path/to/mysong.mp3
  Sending: mysong.mp3
  Size   : 7,340,032 bytes
  Segments: 896 × 8192 bytes
  [████████████████████] 100%  (896/896)
  ✓ Transfer complete — 7,340,032 bytes in 896 segments
```

On the **server**, the file is saved automatically:
```
09:01:20  SERVER  INFO     ✅  MEDIA complete!  7340032 bytes  SHA-256=a3f7b2c1…
09:01:20  SERVER  INFO     💾  Saved to: received_file_a3f7b2c1.bin
```

### Rotate the epoch key (forward secrecy):
```
> rotate
  ✓ Epoch rotated → 1  (old keys erased)
```

### Disconnect:
```
> quit
```

---

## 8. What You'll See

### Server terminal (while client sends messages):

```
09:01:00  SERVER  INFO     Handshake starting with 192.168.1.20:54321
09:01:00  SERVER  INFO       ✓ ClientHello received — client cert validated
09:01:00  SERVER  INFO       ✓ ServerHello sent
09:01:00  SERVER  INFO       ✓ ClientFinish received — handshake complete!
09:01:00  SERVER  INFO       Session-ID : a3f7b2c1d8e4f901a3f7b2c1d8e4f901
09:01:00  SERVER  INFO     === Session active — listening for messages ===
09:01:05  SERVER  INFO     📨  DATA  seq=0     epoch=0  "Hello from the client machine!"
09:01:05  SERVER  INFO     📤  Echoed back to client
09:01:10  SERVER  INFO     🎵  MEDIA transfer started — 896 segments expected
09:01:10  SERVER  INFO     🎵  MEDIA seg 1   /896  seq=1     epoch=0  [0%]
09:01:10  SERVER  INFO     🎵  MEDIA seg 2   /896  seq=2     epoch=0  [0%]
...
09:01:25  SERVER  INFO     ✅  MEDIA complete!  7340032 bytes  SHA-256=a3f7b2c1…
09:01:25  SERVER  INFO     💾  Saved to: received_file_a3f7b2c1.bin
```

### Client terminal (receiving echo):

```
> msg Hello from the client machine!
09:01:05  CLIENT  INFO     📤  Sent DATA  seq=0  epoch=0  "Hello from the client machine!"

  📨  Server  seq=0  epoch=0
      "[Server echo | seq=0]: Hello from the client machine!"

> 
```

---

## 9. How It Works — The Full Flow

```
CLIENT MACHINE                              SERVER MACHINE
      │                                           │
      │──────── TCP connect (port 9443) ─────────▶│
      │                                           │
      │  ① SGCP Handshake (3 messages)            │
      │──── ClientHello ─────────────────────────▶│
      │     [X.509 cert + DH public key + nonce]  │
      │                                           │  Verify client cert
      │◀─── ServerHello ──────────────────────────│
      │     [X.509 cert + DH key + challenge      │
      │      + signature]                         │
      │                                           │
      │  Both sides compute:                      │
      │    DH_Secret = X25519(priv, peer_pub)      │
      │    Root_Secret = HKDF(DH ‖ nonces ‖ certs)│
      │    Session_ID  = HKDF-Expand(root, 16B)   │
      │    Epoch_0_Key = HKDF-Expand(root, 32B)   │
      │                                           │
      │──── ClientFinish ────────────────────────▶│
      │     [challenge response + MAC]            │  Verify MAC
      │                                           │
      │  ② Session active — X.509 done            │
      │                                           │
      │  ③ Normal message (DATA packet, 0x04)     │
      │──── Encrypt(msg) ────────────────────────▶│
      │     AES-256-GCM + XOR transform           │  Decrypt + echo
      │◀─── Encrypt(echo) ────────────────────────│
      │                                           │
      │  ④ Media file (MEDIA_SEGMENT, 0x10)       │
      │──── seg[0] ──────────────────────────────▶│
      │──── seg[1] ──────────────────────────────▶│  Accumulate
      │──── seg[2] ──────────────────────────────▶│
      │     ⋮  (896 segments for 7 MB)            │
      │──── seg[895] ────────────────────────────▶│
      │                                           │  Reassemble
      │                                           │  Verify SHA-256
      │◀─── "MEDIA_COMPLETE:a3f7b2c1" ────────────│  Save to disk
      │                                           │
      │  ⑤ Epoch rotation (key refresh)           │
      │  New Epoch_Key derived, old one erased    │
      │  Sequence resets to 0 in new epoch        │
      │                                           │
      │──── Encrypted messages (epoch=1) ────────▶│
      │                                           │
```

### Security guarantees at each step:

| Step | Guarantee | Draft ref |
|---|---|---|
| Handshake | Mutual authentication via X.509 | §4, §5.3 |
| Root Secret | Bound to both cert hashes — cert substitution impossible | §8.1 |
| Every packet | Unique key — no key reuse ever | §8.3 |
| Every packet | AEAD integrity + confidentiality (128-bit tag) | §5.8 |
| Every packet | Wire-pattern obfuscation (XOR transform) | §9 |
| State graph | Tamper-evident hash chain N0→N1→N2… | §7 |
| Replay protection | Sliding window rejects duplicates | §5.11 |
| Epoch rotation | Old keys erased → forward secrecy | §10.2 |
| Media | End-to-end integrity via SHA-256 File_Hash | §6.3 |
| Context | All keys bound to Device-IP-Port-Socket | §5.6 |

---

## 10. Troubleshooting

### `Missing cert file: certs/ca.crt`
```bash
python examples/generate_certs.py
```
Then copy `ca.crt`, `server.crt`, `client.crt` to the client machine.

### `Connection refused` on client
- Is the server running? (`python examples/run_server.py`)
- Is the port 9443 open in the firewall?
- Did you use the correct server IP?

### `Certificate chain validation failed`
- Make sure `ca.crt` is in `certs/` on both machines.
- Make sure `server.crt` is in `certs/` on the client machine.

### `Authentication error: challenge response invalid`
- The `client.key` on the client machine must match the `client.crt` on the server machine.
- Regenerate certificates if unsure: `python examples/generate_certs.py` (then re-copy).

### Client sends but server shows nothing
- Check server logs — the server prints every received packet.
- Ensure both machines are on the same network or port 9443 is forwarded.

### Module not found: `sgcp`
```bash
cd sgcp-protocol
pip install -e .
```

---

## 11. Use in Your Own Code

Once you understand the flow, integrate SGCP directly into your app:

```python
import socket, struct, os
from sgcp.protocol.handshake import HandshakeClient, HandshakeServer
from sgcp.protocol.client    import SGCPClient
from sgcp.protocol.server    import SGCPServer
from sgcp.session.context    import ContextTuple
from sgcp.x509_integration   import CertificateCredential, load_certificate_file
from sgcp.media.transfer     import segment_file, reassemble_file

# ── SERVER SIDE ──────────────────────────────────────────────────────────────
credential = CertificateCredential.from_files("certs/server.crt", "certs/server.key")
ca_certs   = [load_certificate_file("certs/ca.crt")]

hs = HandshakeServer(credential, ca_certs)
# send/receive the 3 handshake messages via your transport...
result = hs.result   # HandshakeResult

context = ContextTuple("server-001", 6, 9443, remote_port, os.urandom(8),
                        session_id=result.session_id)
server = SGCPServer(result, context)

# Receive anything (text or media — unified receive):
msg = server.receive(wire_bytes)
if msg.is_data:
    print(msg.text)               # text message
elif msg.is_media:
    seg = msg.media_segment       # media segment

# Send a text reply:
wire = server.send("Hello from server!")

# ── CLIENT SIDE ──────────────────────────────────────────────────────────────
credential = CertificateCredential.from_files("certs/client.crt", "certs/client.key")
ca_certs   = [load_certificate_file("certs/ca.crt")]

hs = HandshakeClient(credential, ca_certs)
# exchange handshake messages...
result = hs.result

context = ContextTuple("client-001", 6, local_port, 9443, os.urandom(8),
                        session_id=result.session_id)
client = SGCPClient(result, context)

# Send a text message:
wire = client.send("Hello, Server!")

# Send a file:
with open("song.mp3", "rb") as f:
    data = f.read()
for seg in segment_file(data, segment_size=8192):
    wire = client.send_media_segment(seg)
    # send wire over your transport...

# Receive (auto-detects DATA vs MEDIA):
msg = client.receive(wire_bytes)
```

---

## Quick Reference — Commands

```
# Setup (once)
python examples/generate_certs.py

# Server
python examples/run_server.py --host 0.0.0.0 --port 9443

# Client
python examples/run_client.py --host <SERVER_IP> --port 9443

# Client interactive commands:
msg <text>          → send encrypted text message
file <path>         → send encrypted file (any type)
rotate              → rotate epoch key (forward secrecy)
quit                → disconnect
```

---

## Author

**Sripad Karthik** — sripadkarthik@gmail.com  
Draft: `draft-sgcp-state-graph-cryptographic-protocol-00`

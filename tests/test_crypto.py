"""
tests/test_crypto.py
====================
Tests for sgcp.crypto: KDF, AEAD, ECDH, Transform.
"""

import pytest
from sgcp.crypto.kdf import (
    derive_root_secret_classic,
    derive_session_id,
    derive_epoch_key,
    derive_packet_key,
    derive_transform_state,
    compute_key_id,
    compute_context_binding,
    compute_genesis_chain_hash,
    compute_chain_hash,
    compute_node_id,
)
from sgcp.crypto.aead import aead_encrypt, aead_decrypt, build_aead_nonce, build_aead_aad
from sgcp.crypto.ecdh import X25519KeyPair, generate_nonce
from sgcp.crypto.transform import transform, untransform
from sgcp.exceptions import DecryptionError
from sgcp.constants import Direction, KEY_LENGTH


# ============================================================
# KDF tests
# ============================================================

def test_root_secret_deterministic():
    dh = b"A" * 32
    cn = b"B" * 32
    sn = b"C" * 32
    ch = b"D" * 32
    sh = b"E" * 32

    r1 = derive_root_secret_classic(dh, cn, sn, ch, sh)
    r2 = derive_root_secret_classic(dh, cn, sn, ch, sh)
    assert r1 == r2
    assert len(r1) == 32


def test_root_secret_sensitivity():
    """Changing any input changes the root secret."""
    dh = b"A" * 32; cn = b"B" * 32; sn = b"C" * 32; ch = b"D" * 32; sh = b"E" * 32
    base = derive_root_secret_classic(dh, cn, sn, ch, sh)
    alt  = derive_root_secret_classic(dh, cn, sn, b"X" * 32, sh)
    assert base != alt


def test_session_id_length():
    rs = b"root" * 8
    cn = b"nonce1" * 5
    sn = b"nonce2" * 5
    sid = derive_session_id(rs, cn, sn)
    assert len(sid) == 16


def test_epoch_key_unique_per_epoch():
    rs  = derive_root_secret_classic(b"A"*32, b"B"*32, b"C"*32, b"D"*32, b"E"*32)
    ctx = b"context" * 4
    ek0 = derive_epoch_key(rs, 0, ctx)
    ek1 = derive_epoch_key(rs, 1, ctx)
    assert ek0 != ek1
    assert len(ek0) == KEY_LENGTH


def test_packet_key_unique_per_sequence():
    ek  = b"epochkey" * 4
    pk0 = derive_packet_key(ek, Direction.CLIENT_TO_SERVER, 0)
    pk1 = derive_packet_key(ek, Direction.CLIENT_TO_SERVER, 1)
    pkS = derive_packet_key(ek, Direction.SERVER_TO_CLIENT, 0)
    assert pk0 != pk1
    assert pk0 != pkS


def test_key_id_length():
    sid = b"session" * 2 + b"\x00" * 2
    kid = compute_key_id(sid, 0, Direction.CLIENT_TO_SERVER, 0)
    assert len(kid) == 8


def test_context_binding_changes_with_fields():
    ctx1 = compute_context_binding(1, "DEV-1", 6, 443, 12345, b"sock", b"sess"*2)
    ctx2 = compute_context_binding(1, "DEV-2", 6, 443, 12345, b"sock", b"sess"*2)
    assert ctx1 != ctx2


def test_chain_hash_links():
    sid   = b"\x01" * 16
    g     = compute_genesis_chain_hash(sid)
    n0_id = compute_node_id(sid, 0, 0)
    n1_ch = compute_chain_hash(g, n0_id, 1, 0)
    assert n1_ch != g
    assert len(n1_ch) == 32


# ============================================================
# AEAD tests
# ============================================================

def test_aead_round_trip():
    key  = b"K" * 32
    nonce = build_aead_nonce(0, 0, Direction.CLIENT_TO_SERVER)
    aad  = b"additional authenticated data"
    pt   = b"hello world"

    ct, tag = aead_encrypt(key, nonce, pt, aad)
    recovered = aead_decrypt(key, nonce, ct, tag, aad)
    assert recovered == pt


def test_aead_tag_mismatch():
    key   = b"K" * 32
    nonce = build_aead_nonce(0, 0, Direction.CLIENT_TO_SERVER)
    aad   = b"aad"
    ct, tag = aead_encrypt(key, nonce, b"data", aad)
    bad_tag = bytes(b ^ 0xFF for b in tag)  # flip all bits
    with pytest.raises(DecryptionError):
        aead_decrypt(key, nonce, ct, bad_tag, aad)


def test_aead_wrong_aad():
    key   = b"K" * 32
    nonce = build_aead_nonce(0, 0, Direction.CLIENT_TO_SERVER)
    ct, tag = aead_encrypt(key, nonce, b"data", b"good aad")
    with pytest.raises(DecryptionError):
        aead_decrypt(key, nonce, ct, tag, b"wrong aad")


# ============================================================
# ECDH tests
# ============================================================

def test_x25519_shared_secret():
    alice = X25519KeyPair()
    bob   = X25519KeyPair()
    s_ab  = alice.exchange(bob.public_bytes)
    s_ba  = bob.exchange(alice.public_bytes)
    assert s_ab == s_ba
    assert len(s_ab) == 32


def test_x25519_nonce_randomness():
    n1 = generate_nonce(32)
    n2 = generate_nonce(32)
    assert n1 != n2


# ============================================================
# Transform tests
# ============================================================

def test_transform_invertible():
    data  = b"plaintext AEAD ciphertext and tag"
    state = b"transformstate" * 3
    wire  = transform(data, state)
    recovered = untransform(wire, state)
    assert recovered == data


def test_transform_changes_bytes():
    data  = b"A" * 64
    state = b"\xFF" * 64
    wire  = transform(data, state)
    assert wire != data


def test_transform_cyclic():
    """Transform state cycles when shorter than data."""
    data  = b"hello world this is a longer message"
    state = b"short"   # 5 bytes, data is 36 bytes
    wire  = transform(data, state)
    recovered = untransform(wire, state)
    assert recovered == data

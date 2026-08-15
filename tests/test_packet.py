"""
tests/test_packet.py
====================
Tests for sgcp.packet: Header, DataPacket, MediaSegment.
"""

import pytest
from sgcp.packet.header import SGCPHeader, HEADER_SIZE
from sgcp.packet.data   import create_data_packet, receive_data_packet, DataPacket
from sgcp.packet.media  import (
    MediaSegmentInner, compute_file_hash,
    create_media_segment_packet, receive_media_segment_packet
)
from sgcp.constants     import Direction, PacketType, MediaType, MediaCodec
from sgcp.crypto.kdf    import derive_root_secret_classic, compute_context_binding
from sgcp.exceptions    import PacketChecksumError, DecryptionError


SESSION_ID  = b"\xCC" * 16
ROOT_SECRET = derive_root_secret_classic(
    b"A"*32, b"B"*32, b"C"*32, b"D"*32, b"E"*32
)
CONTEXT = compute_context_binding(1, "DEV-PKT", 6, 443, 9002, b"sock002", SESSION_ID)


# ============================================================
# Header tests
# ============================================================

def test_header_pack_unpack_roundtrip():
    hdr = SGCPHeader(
        packet_type    = PacketType.DATA,
        session_id     = SESSION_ID,
        epoch          = 3,
        sequence       = 42,
        direction      = Direction.CLIENT_TO_SERVER,
        key_id         = b"\xAB" * 8,
        payload_length = 512,
    )
    wire     = hdr.pack()
    assert len(wire) == HEADER_SIZE
    hdr2 = SGCPHeader.unpack(wire)
    assert hdr2.epoch          == 3
    assert hdr2.sequence       == 42
    assert hdr2.session_id     == SESSION_ID
    assert hdr2.payload_length == 512
    assert hdr2.packet_type    == PacketType.DATA


def test_header_checksum_error():
    hdr  = SGCPHeader(packet_type=PacketType.DATA)
    wire = bytearray(hdr.pack())
    # Corrupt last byte (checksum)
    wire[-1] ^= 0xFF
    with pytest.raises(PacketChecksumError):
        SGCPHeader.unpack(bytes(wire))


def test_header_too_short():
    from sgcp.exceptions import PacketParseError
    with pytest.raises(PacketParseError):
        SGCPHeader.unpack(b"\x01\x04" + b"\x00" * 10)


# ============================================================
# DataPacket tests
# ============================================================

def test_data_packet_round_trip():
    plaintext = b"Hello SGCP World!"

    pkt = create_data_packet(
        plaintext       = plaintext,
        session_id      = SESSION_ID,
        root_secret     = ROOT_SECRET,
        epoch           = 0,
        sequence        = 0,
        direction       = Direction.CLIENT_TO_SERVER,
        context_binding = CONTEXT,
    )

    wire   = pkt.to_wire()
    parsed = DataPacket.from_wire(wire)
    recovered, tag = receive_data_packet(
        parsed,
        session_id      = SESSION_ID,
        root_secret     = ROOT_SECRET,
        context_binding = CONTEXT,
    )
    assert recovered == plaintext
    assert len(tag)  == 16


def test_data_packet_different_sequences_give_different_wire():
    pt  = b"same plaintext"
    p0  = create_data_packet(pt, SESSION_ID, ROOT_SECRET, 0, 0,
                             Direction.CLIENT_TO_SERVER, CONTEXT)
    p1  = create_data_packet(pt, SESSION_ID, ROOT_SECRET, 0, 1,
                             Direction.CLIENT_TO_SERVER, CONTEXT)
    assert p0.wire_payload != p1.wire_payload


def test_data_packet_different_directions():
    pt  = b"test"
    p_cs = create_data_packet(pt, SESSION_ID, ROOT_SECRET, 0, 0,
                              Direction.CLIENT_TO_SERVER, CONTEXT)
    p_sc = create_data_packet(pt, SESSION_ID, ROOT_SECRET, 0, 0,
                              Direction.SERVER_TO_CLIENT, CONTEXT)
    assert p_cs.wire_payload != p_sc.wire_payload


def test_data_packet_wrong_root_fails():
    pt   = b"secure data"
    pkt  = create_data_packet(pt, SESSION_ID, ROOT_SECRET, 0, 0,
                              Direction.CLIENT_TO_SERVER, CONTEXT)
    wire = pkt.to_wire()
    bad_root = b"W" * 32

    parsed = DataPacket.from_wire(wire)
    with pytest.raises(Exception):  # DecryptionError or KeyIDMismatchError
        receive_data_packet(parsed, SESSION_ID, bad_root, CONTEXT)


# ============================================================
# Media Segment tests
# ============================================================

def test_media_segment_round_trip():
    file_data = b"MP3_HEADER" + b"\xFF\xFB" * 500   # mock MP3 data
    file_hash = compute_file_hash(file_data)

    seg = MediaSegmentInner(
        media_type          = MediaType.AUDIO,
        codec               = MediaCodec.MP3,
        segment_index       = 0,
        total_segments      = 1,
        byte_offset         = 0,
        segment_byte_length = len(file_data),
        file_hash           = file_hash,
        segment_data        = file_data,
    )

    wire = create_media_segment_packet(
        segment=seg, session_id=SESSION_ID, root_secret=ROOT_SECRET,
        epoch=0, sequence=7, direction=Direction.CLIENT_TO_SERVER,
        context_binding=CONTEXT,
    )

    recovered_seg, _ = receive_media_segment_packet(
        wire, SESSION_ID, ROOT_SECRET, CONTEXT
    )
    assert recovered_seg.segment_data == file_data
    assert recovered_seg.file_hash    == file_hash


def test_media_inner_serialize_deserialize():
    seg = MediaSegmentInner(
        segment_index       = 5,
        total_segments      = 100,
        byte_offset         = 40960,
        segment_byte_length = 8192,
        file_hash           = b"\xAB" * 32,
        segment_data        = b"data" * 2048,
    )
    raw       = seg.serialize()
    recovered = MediaSegmentInner.deserialize(raw)
    assert recovered.segment_index == 5
    assert recovered.total_segments == 100
    assert recovered.segment_data == seg.segment_data

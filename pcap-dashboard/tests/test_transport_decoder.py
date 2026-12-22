"""Tests for transport_decoder.py: decoding Assignment 3 packets and finding connections (V3)."""

from __future__ import annotations

import pandas as pd
import pytest

from transport_helpers import packet_bytes, packet_table

import transport_decoder  # noqa: E402
from transport_decoder import NotAProtocolPacket  # noqa: E402

ALL_TYPES = ["SYN", "SYN-ACK", "ACK", "DATA", "DATA-ACK", "FIN", "FIN-ACK"]


@pytest.mark.parametrize("message_type", ALL_TYPES)
def test_every_message_type_decodes_without_format_notes(message_type: str) -> None:
    payload = b"Hello" if message_type == "DATA" else b""
    packet_object, notes = transport_decoder.decode_protocol_payload(packet_bytes(message_type, payload=payload))
    assert packet_object["type"] == message_type
    assert notes == []


@pytest.mark.parametrize("raw", [
    b"\x01\x02\x03\x04",                                   # binary (e.g. DNS)
    b"[1, 2, 3]",                                           # JSON but not an object
    b'{"type":"DATA","seq":0}',                             # missing common fields
    b'{"type":"HELLO","seq":0,"ack":-1,"size":0,"payload":""}',  # unknown type
    b'{"type":"DATA","seq":"0","ack":-1,"size":0,"payload":""}', # seq is not an integer
    b'{"type":"DATA","seq":true,"ack":-1,"size":0,"payload":""}',# a boolean is not a number
])
def test_unrelated_udp_payloads_are_rejected(raw: bytes) -> None:
    with pytest.raises(NotAProtocolPacket):
        transport_decoder.decode_protocol_payload(raw)


def test_format_deviations_are_notes_not_rejections() -> None:
    raw = packet_bytes("DATA", seq=0, payload=b"abc", size=5, extra_field=1)
    packet_object, notes = transport_decoder.decode_protocol_payload(raw)
    assert packet_object["seq"] == 0
    assert any("unexpected field" in note for note in notes)
    assert any("size is 5" in note for note in notes)


def test_find_connections_uses_syn_sender_and_keeps_ack_minus_one() -> None:
    table = packet_table([
        (1.0, "client", packet_bytes("SYN")),
        (1.1, "server", packet_bytes("SYN-ACK")),
        (1.2, "client", packet_bytes("ACK")),
        (1.3, "client", packet_bytes("DATA", seq=1, payload=b"x")),
        (1.4, "server", packet_bytes("DATA-ACK", ack=-1)),
    ])
    [connection] = transport_decoder.find_connections(table)
    assert (connection.client_port, connection.server_port) == (50000, 9000)
    assert connection.client_rule == transport_decoder.CLIENT_RULE_PROTOCOL_SYN
    data, data_ack = connection.packets[3], connection.packets[4]
    assert (data.msg_type, data.seq, data.ack, data.payload_size) == ("DATA", 1, None, 1)
    assert (data_ack.msg_type, data_ack.ack, data_ack.seq) == ("DATA-ACK", -1, None)


def test_capture_without_syn_finds_client_from_data() -> None:
    # The capture starts in the middle of the transfer: the server speaks first.
    table = packet_table([
        (1.0, "server", packet_bytes("DATA-ACK", ack=3)),
        (1.1, "client", packet_bytes("DATA", seq=5, payload=b"x")),
    ])
    [connection] = transport_decoder.find_connections(table)
    assert connection.client_port == 50000
    assert connection.client_rule == transport_decoder.CLIENT_RULE_CLIENT_TYPES


def test_unrelated_stream_is_not_a_connection_and_bad_frames_are_reported() -> None:
    protocol = packet_table([
        (1.0, "client", packet_bytes("SYN")),
        (1.1, "client", b"not json at all"),
    ], udp_stream=0)
    dns = packet_table([(1.05, "client", b"\x12\x34\x01\x00")], udp_stream=1)
    dns["frame_number"] = 3
    [connection] = transport_decoder.find_connections(pd.concat([protocol, dns], ignore_index=True))
    assert connection.connection_id == "UDP-0"
    assert [frame.frame_number for frame in connection.undecodable] == [2]
    assert "not a JSON text" in connection.undecodable[0].problem

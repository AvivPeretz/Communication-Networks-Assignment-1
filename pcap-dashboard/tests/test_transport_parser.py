"""Tests for the two V3 columns of pcap_parser.py: udp_payload_len and udp_payload.

The test writes a tiny capture file itself (classic libpcap format, Ethernet + IPv4),
runs the real parser on it, and checks the two columns for a UDP datagram that carries
an Assignment 3 packet, an empty UDP datagram and a TCP segment. It is skipped when
tshark is not installed, like the other tests that run tshark.
"""

from __future__ import annotations

import socket
import struct

import pytest

from transport_helpers import packet_bytes

import pcap_parser  # noqa: E402
import transport_decoder  # noqa: E402

TSHARK_PATH = pcap_parser.find_tshark()
pytestmark = pytest.mark.skipif(TSHARK_PATH is None, reason="tshark is not installed")

PROTOCOL_UDP = 17
PROTOCOL_TCP = 6
LINKTYPE_ETHERNET = 1


def ip_checksum(header: bytes) -> int:
    """The IPv4 header checksum: the ones' complement of the 16-bit ones' complement sum."""
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet_ipv4(protocol: int, transport: bytes) -> bytes:
    """Wrap a UDP or TCP segment in IPv4 (127.0.0.1 -> 127.0.0.1) and Ethernet headers."""
    source = destination = socket.inet_aton("127.0.0.1")
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 0, 0, 64, protocol, 0, source, destination)
    header = header[:10] + struct.pack("!H", ip_checksum(header)) + header[12:]
    ethernet = b"\x00" * 12 + b"\x08\x00"  # destination and source MAC, then type IPv4
    return ethernet + header + transport


def udp(source_port: int, destination_port: int, payload: bytes) -> bytes:
    """A UDP datagram; checksum 0 means "not computed", which IPv4 allows."""
    return struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload


def tcp_syn(source_port: int, destination_port: int) -> bytes:
    """A 20-byte TCP header with only the SYN flag and no payload."""
    return struct.pack("!HHIIBBHHH", source_port, destination_port, 0, 0, 5 << 4, 0x02, 65535, 0, 0)


def write_pcap(path, frames: list[bytes]) -> None:
    """Write frames as a classic libpcap file, one frame per second from epoch 1700000000."""
    with open(path, "wb") as capture:
        capture.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for index, frame in enumerate(frames):
            capture.write(struct.pack("<IIII", 1_700_000_000 + index, 0, len(frame), len(frame)))
            capture.write(frame)


def test_udp_payload_columns_hold_the_protocol_packet(tmp_path) -> None:
    syn = packet_bytes("SYN", window=4)
    capture_path = tmp_path / "v3_columns.pcap"
    write_pcap(capture_path, [
        ethernet_ipv4(PROTOCOL_UDP, udp(50000, 47000, syn)),   # frame 1: an Assignment 3 SYN
        ethernet_ipv4(PROTOCOL_UDP, udp(50001, 47001, b"")),   # frame 2: an empty UDP datagram
        ethernet_ipv4(PROTOCOL_TCP, tcp_syn(40001, 40002)),    # frame 3: TCP, not UDP
    ])
    packets = pcap_parser.parse_capture(str(capture_path), capture_path.name, TSHARK_PATH).packets.set_index("frame_number")

    assert packets.loc[1, "udp_payload"] == syn
    assert packets.loc[1, "udp_payload_len"] == len(syn)
    assert packets.loc[2, "udp_payload"] == b""
    assert packets.loc[2, "udp_payload_len"] == 0
    assert packets.loc[3, "udp_payload"] == b""
    assert packets.loc[3, "udp_payload_len"] == 0

    # The decoder finds the protocol in these columns: one connection, from frame 1 only.
    [connection] = transport_decoder.find_connections(packets.reset_index())
    assert [packet.frame_number for packet in connection.packets] == [1]
    assert connection.packets[0].fields["window"] == 4

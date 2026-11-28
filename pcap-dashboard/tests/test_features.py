"""Tests for features.py (V2, Sections 12 and 13).

Small synthetic flows check each rule (padding, IAT, direction changes, end type);
the real Assignment 2 captures check the values against what Wireshark shows.
"""

from __future__ import annotations

import json
import os
import sys

import pandas as pd
import pytest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

import config  # noqa: E402
import features  # noqa: E402
import flows  # noqa: E402
import pcap_parser  # noqa: E402

TSHARK_PATH = pcap_parser.find_tshark()
SYN, ACK, FIN, RST, PSH = (
    config.TCP_FLAG_SYN, config.TCP_FLAG_ACK, config.TCP_FLAG_FIN, config.TCP_FLAG_RST, config.TCP_FLAG_PSH,
)


def make_flow(rows: list[tuple[float, int, int, int | None, bytes]]) -> pd.DataFrame:
    """Build a synthetic flow from (time_epoch, length, direction, tcp_flags, tcp_payload)."""
    return pd.DataFrame({
        "frame_number": range(1, len(rows) + 1),
        "time_epoch": [row[0] for row in rows],
        "length": [row[1] for row in rows],
        "direction": [row[2] for row in rows],
        "tcp_flags": pd.array([row[3] for row in rows], dtype="Int64"),
        "tcp_payload": [row[4] for row in rows],
    })


def json_line(message: dict) -> bytes:
    """Encode one protocol message: compact JSON followed by a newline."""
    return json.dumps(message).encode("utf-8") + b"\n"


def flow_from_capture(file_name: str, flow_id: str) -> pd.DataFrame:
    """Load one flow of a capture in captures/, or skip if tshark or the file is missing."""
    path = os.path.join(PROJECT_DIR, "captures", file_name)
    if TSHARK_PATH is None or not os.path.exists(path):
        pytest.skip(f"needs tshark and captures/{file_name}")
    packets = pcap_parser.parse_capture(path, file_name, TSHARK_PATH).packets
    return flows.get_flow_packets(packets, flow_id)


# --- Section 12 on synthetic flows -----------------------------------------------------------


def test_pad_to_length_pads_and_cuts() -> None:
    assert features.pad_to_length([56, 44], length=5) == [56, 44, 0, 0, 0]
    assert features.pad_to_length([1, 2, 3], length=2) == [1, 2]


def test_short_flow_is_padded_to_30() -> None:
    flow = make_flow([(10.0, 56, 1, SYN, b""), (10.5, 56, -1, SYN | ACK, b""), (12.0, 44, 1, ACK, b"")])
    result = features.basic_features(flow)
    assert result["window_packet_count"] == 3
    assert result["packet_sizes"] == [56, 56, 44] + [0] * 27
    assert result["packet_directions"] == [1, -1, 1] + [0] * 27
    assert result["inter_arrival_times"] == [0.0, 0.5, 1.5] + [0] * 27
    assert result["packets_per_direction"] == {"client_to_server": 2, "server_to_client": 1}
    assert result["bytes_per_direction"] == {"client_to_server": 100, "server_to_client": 56}
    assert result["duration_s"] == 2.0


def test_long_flow_uses_only_first_30_packets() -> None:
    flow = make_flow([(float(i), 100, 1, ACK, b"") for i in range(50)])
    result = features.basic_features(flow)
    assert result["window_packet_count"] == 30
    assert len(result["packet_sizes"]) == 30
    assert result["bytes_per_direction"]["client_to_server"] == 3000
    assert result["duration_s"] == 29.0


# --- Section 13 on synthetic flows -----------------------------------------------------------


def test_message_split_over_two_packets_is_one_message() -> None:
    request = json_line({"mode": "calc", "data": {"expr": "1+2"}})
    flow = make_flow([(0.0, 60, 1, PSH | ACK, request[:10]), (0.1, 80, 1, PSH | ACK, request[10:])])
    assert features.message_counts(flow) == {"client_to_server": 1, "server_to_client": 0}


def test_repeats_use_the_cache_key() -> None:
    # " 1+2" and "1+2" are the same key (stripped); options are not part of the key.
    flow = make_flow([
        (0.0, 90, 1, PSH | ACK, json_line({"mode": "calc", "data": {"expr": "1+2"}})),
        (1.0, 90, 1, PSH | ACK, json_line({"mode": "calc", "data": {"expr": " 1+2"}, "options": {"cache": False}})),
        (2.0, 90, 1, PSH | ACK, json_line({"mode": "gpt", "data": {"prompt": "1+2"}})),
    ])
    assert features.repeated_requests(flow) == 1


def test_direction_changes() -> None:
    flow = make_flow([(float(i), 44, d, ACK, b"") for i, d in enumerate([1, -1, 1, 1, -1])])
    assert features.direction_changes(flow) == 3


@pytest.mark.parametrize(("flag_sequence", "expected"), [
    ([SYN, RST | ACK], features.END_REFUSED),
    ([SYN, SYN | ACK, ACK, RST | ACK], features.END_RESET),
    ([SYN, SYN | ACK, ACK, FIN | ACK, ACK, FIN | ACK, ACK], features.END_CLOSED),
    ([ACK, PSH | ACK], features.END_OPEN),
    ([None, None], features.END_NOT_TCP),
])
def test_connection_end(flag_sequence: list[int | None], expected: str) -> None:
    flow = make_flow([(float(i), 44, 1, flags, b"") for i, flags in enumerate(flag_sequence)])
    assert features.connection_end(flow) == expected


def test_non_json_payload_gives_no_messages() -> None:
    flow = make_flow([(0.0, 100, 1, PSH | ACK, b"\x17\x03\x03 encrypted \n bytes \n")])
    assert features.message_counts(flow) == {"client_to_server": 0, "server_to_client": 0}


# --- Real captures --------------------------------------------------------------------------------


def test_scenario2_client_to_proxy() -> None:
    flow = flow_from_capture("scenario2_server_proxy.pcapng", "TCP-6")
    basic = features.basic_features(flow)
    assert basic["window_packet_count"] == 19
    assert basic["packet_sizes"][:6] == [56, 56, 44, 91, 44, 140]
    assert basic["packets_per_direction"] == {"client_to_server": 10, "server_to_client": 9}
    assert basic["bytes_per_direction"] == {"client_to_server": 588, "server_to_client": 693}

    extra = features.extra_features(flow)
    assert extra["message_counts"] == {"client_to_server": 3, "server_to_client": 3}
    assert extra["repeated_requests"] == 1
    assert extra["cache_hits"] == {"proxy_cache_hits": 1, "server_cache_hits": 0}
    assert extra["error_responses"]["error_count"] == 0
    assert extra["connection_end"] == features.END_CLOSED


def test_scenario1_server_cache_hit() -> None:
    flow = flow_from_capture("scenario1_server_only.pcapng", "TCP-8")
    assert features.cache_hits(flow) == {"proxy_cache_hits": 0, "server_cache_hits": 1}


def test_scenario3_error_and_refused() -> None:
    client_flow = flow_from_capture("scenario3_server_down.pcapng", "TCP-10")
    assert features.error_responses(client_flow) == {
        "error_count": 1, "error_codes": {"SERVER_UNAVAILABLE": 1},
    }
    refused_flow = flow_from_capture("scenario3_server_down.pcapng", "TCP-14")
    assert features.connection_end(refused_flow) == features.END_REFUSED

"""Tests for flows.py: flow table, client detection and packet direction (V2, Section 11).

The expected numbers were checked by hand against Wireshark / tshark on the
Assignment 2 captures. Tests that need a capture are skipped if it or tshark is missing.
"""

from __future__ import annotations

import os
import sys

import pandas as pd
import pytest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

import config  # noqa: E402
import flows  # noqa: E402
import pcap_parser  # noqa: E402

TSHARK_PATH = pcap_parser.find_tshark()


def load_packets(file_name: str) -> pd.DataFrame:
    """Parse one capture from captures/, or skip the test if it cannot be parsed here."""
    path = os.path.join(PROJECT_DIR, "captures", file_name)
    if TSHARK_PATH is None or not os.path.exists(path):
        pytest.skip(f"needs tshark and captures/{file_name}")
    return pcap_parser.parse_capture(path, file_name, TSHARK_PATH).packets


@pytest.fixture(scope="module")
def scenario2_packets() -> pd.DataFrame:
    return load_packets("scenario2_server_proxy.pcapng")


@pytest.fixture(scope="module")
def scenario3_packets() -> pd.DataFrame:
    return load_packets("scenario3_server_down.pcapng")


def make_flow(rows: list[tuple[str, int, str, int, int | None]]) -> pd.DataFrame:
    """Build a tiny synthetic flow from (src_addr, src_port, dst_addr, dst_port, tcp_flags)."""
    return pd.DataFrame({
        "src_addr": [row[0] for row in rows],
        "src_port": [row[1] for row in rows],
        "dst_addr": [row[2] for row in rows],
        "dst_port": [row[3] for row in rows],
        "tcp_flags": pd.array([row[4] for row in rows], dtype="Int64"),
    })


# --- Client detection rules (no capture needed) -----------------------------------------


def test_syn_sender_is_client_even_if_server_speaks_first_in_capture() -> None:
    # The SYN-ACK appears first (e.g. capture started mid-handshake), then a SYN retry.
    flow = make_flow([
        ("10.0.0.2", 80, "10.0.0.1", 40000, config.TCP_FLAG_SYN | config.TCP_FLAG_ACK),
        ("10.0.0.1", 40000, "10.0.0.2", 80, config.TCP_FLAG_SYN),
    ])
    roles = flows.detect_client(flow)
    assert roles.client == flows.Endpoint("10.0.0.1", 40000)
    assert roles.rule == flows.CLIENT_RULE_SYN


def test_without_handshake_the_lower_port_is_the_server() -> None:
    flow = make_flow([("10.0.0.2", 53, "10.0.0.1", 51000, None)])  # a DNS reply seen first
    roles = flows.detect_client(flow)
    assert roles.server == flows.Endpoint("10.0.0.2", 53)
    assert roles.client == flows.Endpoint("10.0.0.1", 51000)
    assert roles.rule == flows.CLIENT_RULE_PORTS


def test_equal_ports_fall_back_to_first_sender() -> None:
    flow = make_flow([("10.0.0.5", 5353, "224.0.0.251", 5353, None)])  # mDNS multicast
    roles = flows.detect_client(flow)
    assert roles.client == flows.Endpoint("10.0.0.5", 5353)
    assert roles.rule == flows.CLIENT_RULE_FIRST_SENDER


# --- Real captures --------------------------------------------------------------------


def test_scenario2_system_flows(scenario2_packets: pd.DataFrame) -> None:
    table = flows.build_flow_table(scenario2_packets)
    system = table[table["is_system_flow"]].set_index("flow_id")
    # One client->proxy connection and two proxy->server connections (the two misses).
    assert list(system.index) == ["TCP-6", "TCP-7", "TCP-8"]
    client_to_proxy = system.loc["TCP-6"]
    assert (client_to_proxy["client_port"], client_to_proxy["server_port"]) == (65120, 5554)
    assert client_to_proxy["packet_count"] == 19
    assert client_to_proxy["client_rule"] == flows.CLIENT_RULE_SYN
    assert list(system.loc[["TCP-7", "TCP-8"], "server_port"]) == [5555, 5555]


def test_scenario2_directions(scenario2_packets: pd.DataFrame) -> None:
    flow = flows.get_flow_packets(scenario2_packets, "TCP-6")
    # Handshake: SYN (client), SYN-ACK (server), ACK (client).
    assert flow["direction"].head(3).tolist() == [1, -1, 1]
    per_direction = flow.groupby("direction")["length"].agg(["size", "sum"])
    assert per_direction.loc[1].tolist() == [10, 588]    # client -> proxy
    assert per_direction.loc[-1].tolist() == [9, 693]    # proxy -> client


def test_scenario3_refused_connections_are_separate_flows(scenario3_packets: pd.DataFrame) -> None:
    table = flows.build_flow_table(scenario3_packets)
    refused = table[(table["server_port"] == 5555) & (table["packet_count"] == 2)]
    # Five SYN -> RST attempts that all reuse client port 49688: five flows, not one.
    assert len(refused) == 5
    assert set(refused["client_port"]) == {49688}


def test_unknown_flow_id_raises(scenario2_packets: pd.DataFrame) -> None:
    with pytest.raises(KeyError):
        flows.get_flow_packets(scenario2_packets, "TCP-99999")

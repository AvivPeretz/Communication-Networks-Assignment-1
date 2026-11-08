"""Unit tests for the Capture report (report.py), using small synthetic captures.

Four kinds of capture are covered: HTTP only, TLS only, empty, and no HTTP. The tests
check that every factual item carries evidence, and that the timeline bursts and the
notable-finding rules behave as specified.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import report  # noqa: E402
from pcap_parser import ParsedCapture  # noqa: E402

BASE_EPOCH = 1_793_711_400.0
CLIENT, SERVER = "10.0.0.5", "54.1.2.3"


# --- Builders for synthetic ParsedCapture data ----------------------------------------


def packet(frame: int, offset_s: float, protocol: str, *, src: str = CLIENT, dst: str = SERVER,
           sport: int | None = 51000, dport: int | None = 80, stream: int | None = 0, length: int = 100) -> dict:
    """One row of ParsedCapture.packets."""
    return {
        "frame_number": frame, "time_epoch": BASE_EPOCH + offset_s, "time_relative": offset_s,
        "timestamp": pd.Timestamp(BASE_EPOCH + offset_s, unit="s", tz="UTC"),
        "length": length, "frame_protocols": "eth:ethertype:ip:tcp", "protocol": protocol,
        "src_addr": src, "dst_addr": dst, "src_port": sport, "dst_port": dport,
        "tcp_stream": stream, "udp_stream": None,
    }


def packets_frame(rows: list[dict]) -> pd.DataFrame:
    """Packets DataFrame with the nullable integer types the parser produces."""
    columns = list(packet(1, 0.0, "TCP").keys())
    frame = pd.DataFrame(rows, columns=columns)
    for column in ("frame_number", "length", "src_port", "dst_port", "tcp_stream", "udp_stream"):
        frame[column] = frame[column].astype("Int64")
    frame["time_epoch"] = frame["time_epoch"].astype("float64")
    frame["time_relative"] = frame["time_relative"].astype("float64")
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    return frame


def http_message(frame: int, offset_s: float, *, request: bool, method: str = "GET", uri: str = "/",
                 status: int | None = None, response_in: int | None = None, request_in: int | None = None,
                 form: dict[str, str] | None = None, segments: list[int] | None = None,
                 stream: int = 0) -> dict:
    """One row of ParsedCapture.http_packets."""
    form = form or {}
    return {
        "frame_number": frame, "time_epoch": BASE_EPOCH + offset_s, "time_relative": offset_s,
        "timestamp": pd.Timestamp(BASE_EPOCH + offset_s, unit="s", tz="UTC"),
        "src_addr": CLIENT if request else SERVER, "dst_addr": SERVER if request else CLIENT,
        "src_port": 51000 if request else 80, "dst_port": 80 if request else 51000,
        "tcp_stream": stream, "tcp_segments": segments or [],
        "tcp_segment_count": len(segments) if segments else None,
        "is_request": request, "is_response": not request,
        "method": method if request else "", "uri": uri if request else "",
        "full_uri": "", "request_version": "HTTP/1.1" if request else "",
        "host": "httpbin.org" if request else "", "user_agent": "TestAgent/1.0" if request else "",
        "header_lines": [], "status_code": status,
        "status_phrase": "OK" if status == 200 else ("Not Found" if status == 404 else ""),
        "response_version": "" if request else "HTTP/1.1", "server": "",
        "content_type": "" if request else "text/html",
        "content_length": None if request else 1397, "wireshark_http_time": None,
        "wireshark_response_in": response_in, "wireshark_request_in": request_in,
        "form_keys": list(form.keys()), "form_values": list(form.values()),
        "body_preview": "" if request else "<html>", "body_truncated": False,
        "body_size": 0 if request else 1397,
    }


def http_frame(rows: list[dict]) -> pd.DataFrame:
    """HTTP DataFrame with the parser's types (an empty list gives the right columns)."""
    columns = list(http_message(1, 0.0, request=True).keys())
    frame = pd.DataFrame(rows, columns=columns)
    for column in ("frame_number", "src_port", "dst_port", "tcp_stream", "tcp_segment_count", "status_code",
                   "content_length", "wireshark_response_in", "wireshark_request_in", "body_size"):
        frame[column] = frame[column].astype("Int64")
    frame["is_request"] = frame["is_request"].astype(bool)
    frame["is_response"] = frame["is_response"].astype(bool)
    return frame


def tls_record(frame: int, offset_s: float, *, handshake: list[int] | None = None, sni: str = "",
               versions: list[int] | None = None, content_types: list[int] | None = None) -> dict:
    """One row of ParsedCapture.tls_packets."""
    return {
        "frame_number": frame, "time_epoch": BASE_EPOCH + offset_s,
        "timestamp": pd.Timestamp(BASE_EPOCH + offset_s, unit="s", tz="UTC"), "length": 200,
        "src_addr": CLIENT, "dst_addr": SERVER, "src_port": 51000, "dst_port": 443, "tcp_stream": 0,
        "handshake_types": handshake or [], "server_name": sni, "handshake_versions": [],
        "supported_versions": versions or [], "record_content_types": content_types or [], "record_lengths": [],
    }


def tls_frame(rows: list[dict]) -> pd.DataFrame:
    """TLS DataFrame with the parser's types (an empty list gives the right columns)."""
    columns = list(tls_record(1, 0.0).keys())
    frame = pd.DataFrame(rows, columns=columns)
    for column in ("frame_number", "length", "src_port", "dst_port", "tcp_stream"):
        frame[column] = frame[column].astype("Int64")
    return frame


def http_only_capture() -> ParsedCapture:
    """A GET (answered 200, reassembled) and a form POST (answered 404) over plain HTTP."""
    packets = packets_frame([
        packet(1, 0.000, "TCP"), packet(2, 0.010, "TCP", src=SERVER, dst=CLIENT, sport=80, dport=51000),
        packet(3, 0.011, "TCP"), packet(4, 0.020, "HTTP"),
        packet(5, 0.200, "TCP", src=SERVER, dst=CLIENT, sport=80, dport=51000, length=1000),
        packet(6, 0.209, "HTTP", src=SERVER, dst=CLIENT, sport=80, dport=51000),
        packet(7, 0.300, "HTTP"), packet(8, 0.350, "HTTP", src=SERVER, dst=CLIENT, sport=80, dport=51000),
    ])
    http = http_frame([
        http_message(4, 0.020, request=True, uri="/forms/post", response_in=6),
        http_message(6, 0.209, request=False, status=200, request_in=4, segments=[5, 6]),
        http_message(7, 0.300, request=True, method="POST", uri="/post", response_in=8,
                     form={"custname": "Aviv", "size": "medium"}),
        http_message(8, 0.350, request=False, status=404, request_in=7),
    ])
    return ParsedCapture("http_only.pcapng", packets, http, tls_frame([]))


def tls_only_capture() -> ParsedCapture:
    """A TLS 1.3 handshake with SNI, then encrypted application data, on port 443."""
    to_server = {"dport": 443}
    to_client = {"src": SERVER, "dst": CLIENT, "sport": 443, "dport": 51000}
    packets = packets_frame([
        packet(1, 0.000, "TCP", **to_server), packet(2, 0.010, "TLSv1.3", **to_server),
        packet(3, 0.050, "TLSv1.3", **to_client),
        packet(4, 0.100, "TLSv1.3", **to_server), packet(5, 0.150, "TLSv1.3", **to_client),
    ])
    tls = tls_frame([
        tls_record(2, 0.010, handshake=[1], sni="example.com", content_types=[22]),
        tls_record(3, 0.050, handshake=[2], versions=[0x0304], content_types=[22]),
        tls_record(4, 0.100, content_types=[23]),
        tls_record(5, 0.150, content_types=[23, 23]),
    ])
    return ParsedCapture("tls_only.pcapng", packets, http_frame([]), tls)


def no_http_capture() -> ParsedCapture:
    """Local-network chatter only: DNS and ARP, no web traffic."""
    packets = packets_frame([
        packet(1, 0.0, "DNS", sport=53000, dport=53, stream=None),
        packet(2, 0.1, "DNS", src="10.0.0.1", dst=CLIENT, sport=53, dport=53000, stream=None),
        packet(3, 0.2, "ARP", src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff", sport=None, dport=None, stream=None),
    ])
    return ParsedCapture("no_http.pcapng", packets, http_frame([]), tls_frame([]))


def empty_capture() -> ParsedCapture:
    """A valid capture file with zero packets."""
    return ParsedCapture("empty.pcapng", packets_frame([]), http_frame([]), tls_frame([]))


# --- Helpers ----------------------------------------------------------------------------


def factual_items(facts: dict[str, Any]) -> list[dict[str, Any]]:
    """Every dict in the facts that represents a factual statement (has an 'evidence' key)."""
    found: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        """Visit every nested dict and list."""
        if isinstance(node, dict):
            if "evidence" in node:
                found.append(node)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(facts)
    return found


def finding_rules(facts: dict[str, Any]) -> set[str]:
    """The rule identifiers of the notable findings."""
    return {finding["rule"] for finding in facts["findings"]["items"]}


# --- Tests ------------------------------------------------------------------------------


def test_every_factual_item_has_evidence_for_all_capture_kinds() -> None:
    for capture in (http_only_capture(), tls_only_capture(), no_http_capture()):
        items = factual_items(report.build_report_facts(capture))
        assert items, capture.file_name
        for item in items:
            assert item["evidence"], (capture.file_name, item)
            for evidence in item["evidence"]:
                assert set(evidence) == {"frame", "timestamp", "relative_time_s", "detail"}


def test_facts_are_json_serializable() -> None:
    for capture in (http_only_capture(), tls_only_capture(), no_http_capture(), empty_capture()):
        json.dumps(report.build_report_facts(capture))


def test_http_only_capture_describes_each_transaction_and_parameters() -> None:
    facts = report.build_report_facts(http_only_capture())
    transactions = facts["http"]["transactions"]
    assert [t["method"] for t in transactions] == ["GET", "POST"]
    assert transactions[0]["response_time_ms"] == 189.0
    assert transactions[0]["reassembly"] == "Reassembled from 2 TCP segments (frames: 5, 6)"
    assert [p["Name"] for p in transactions[1]["parameters"]] == ["custname", "size"]
    text = report.render_report_markdown(facts)
    assert "GET request for /forms/post to httpbin.org (frame 4)" in text
    assert "request body" in text
    assert facts["encrypted"]["has_https"] is False


def test_notable_findings_rules_on_http_capture() -> None:
    rules = finding_rules(report.build_report_facts(http_only_capture()))
    assert rules == {"slowest_transaction", "http_errors", "reassembled_responses", "plaintext_form_data"}


def test_notable_findings_report_unanswered_orphan_and_mismatch() -> None:
    capture = http_only_capture()
    # Drop the last response (frame 8): the POST is left without a response, and
    # Wireshark (which said frame 8) no longer agrees. Add an orphan response on stream 1.
    http = capture.http_packets[capture.http_packets["frame_number"] != 8]
    orphan = http_frame([http_message(9, 0.5, request=False, status=200, stream=1)])
    combined = pd.concat([http, orphan], ignore_index=True)
    capture = ParsedCapture(capture.file_name, capture.packets, combined, capture.tls_packets)
    rules = finding_rules(report.build_report_facts(capture))
    assert {"requests_without_response", "orphan_responses", "wireshark_mismatch"} <= rules


def test_tls_only_capture_reports_sni_version_and_hidden_content() -> None:
    facts = report.build_report_facts(tls_only_capture())
    encrypted = facts["encrypted"]
    assert encrypted["has_https"] is True
    visible = {item["item"]: item["text"] for item in encrypted["visible"]}
    assert "example.com" in visible["Server name"]
    assert "TLS 1.3" in visible["TLS version"]
    hidden_texts = " ".join(item["text"] for item in encrypted["hidden"])
    assert "3 TLS Application Data records" in hidden_texts
    assert facts["http"]["transactions"] == []
    assert "No HTTP activity was found." in report.render_report_markdown(facts)
    protocols = {row["protocol"]: row["description"] for row in facts["protocols"]["items"]}
    assert protocols["TLSv1.3"] == report.PROTOCOL_GLOSSARY["TLS"]


def test_no_http_capture_has_no_findings_and_unknown_protocols_are_not_invented() -> None:
    facts = report.build_report_facts(no_http_capture())
    assert facts["findings"]["items"] == []
    assert "No notable issues were detected." in report.render_report_markdown(facts)
    assert report.describe_protocol("BROWSER") == report.NO_DESCRIPTION
    assert report.describe_protocol("DNS") == report.PROTOCOL_GLOSSARY["DNS"]


def test_empty_capture_renders_without_errors() -> None:
    facts = report.build_report_facts(empty_capture())
    text = report.render_report_markdown(facts)
    assert facts["at_a_glance"]["packet_count"] == 0
    assert "contains no packets" in text
    assert factual_items(facts) == []


def test_local_host_inference_prefers_most_conversations_and_ignores_broadcast() -> None:
    packets = packets_frame([
        packet(1, 0.0, "TCP", src="192.168.1.20", dst="1.1.1.1"),
        packet(2, 0.1, "TCP", src="192.168.1.20", dst="8.8.8.8"),
        packet(3, 0.2, "TCP", src="192.168.1.20", dst="9.9.9.9"),
        # Many devices talk to a broadcast address; it must not be chosen as "your device".
        packet(4, 0.3, "UDP", src="192.168.1.30", dst="255.255.255.255"),
        packet(5, 0.4, "UDP", src="192.168.1.31", dst="255.255.255.255"),
        packet(6, 0.5, "UDP", src="192.168.1.32", dst="255.255.255.255"),
        packet(7, 0.6, "UDP", src="192.168.1.33", dst="255.255.255.255"),
    ])
    capture = ParsedCapture("lan.pcapng", packets, http_frame([]), tls_frame([]))
    local_host = report.build_report_facts(capture)["communication"]["local_host"]
    assert local_host["address"] == "192.168.1.20"
    assert local_host["conversation_count"] == 3


def test_timeline_bursts_merge_interleaved_packets_and_split_on_gaps() -> None:
    # DNS and TCP interleave within 1 s (two bursts); TCP pauses for 5 s, then resumes.
    packets = packets_frame([
        packet(1, 0.0, "DNS"), packet(2, 0.1, "TCP"), packet(3, 0.2, "DNS"), packet(4, 0.3, "TCP"),
        packet(5, 5.3, "TCP"), packet(6, 5.4, "TCP"),
    ])
    capture = ParsedCapture("bursts.pcapng", packets, http_frame([]), tls_frame([]))
    phases = report.build_report_facts(capture)["timeline"]["phases"]
    summary = [(p["phase"], p["first_frame"], p["last_frame"], p["packets"]) for p in phases]
    assert summary == [
        ("Name lookups", 1, 3, 2),
        ("TCP connection traffic", 2, 4, 2),
        ("TCP connection traffic", 5, 6, 2),
    ]


def test_timeline_keeps_fifteen_largest_bursts_and_summarizes_the_rest() -> None:
    # 20 separate TCP bursts (2 s apart); burst k has k+1 packets so sizes differ.
    rows, frame = [], 1
    for burst in range(20):
        for packet_index in range(burst + 1):
            rows.append(packet(frame, burst * 2.0 + packet_index * 0.01, "TCP"))
            frame += 1
    capture = ParsedCapture("many.pcapng", packets_frame(rows), http_frame([]), tls_frame([]))
    timeline = report.build_report_facts(capture)["timeline"]
    assert len(timeline["phases"]) == report.MAX_TIMELINE_PHASES
    starts = [p["start_s"] for p in timeline["phases"]]
    assert starts == sorted(starts)
    assert min(p["packets"] for p in timeline["phases"]) == 6  # bursts of 1..5 packets are "Other"
    other = timeline["other_activity"]
    assert (other["bursts"], other["packets"]) == (5, 1 + 2 + 3 + 4 + 5)
    assert other["evidence"]


def test_local_host_tie_is_described_honestly() -> None:
    # Client and server are each in exactly one conversation: a tie, broken by the
    # private-address rule. The text must not claim "more than any other address".
    text = report.render_report_markdown(report.build_report_facts(http_only_capture()))
    assert "most likely your device: it shares the highest number of conversations" in text
    assert "more than any other single address" not in text


def test_items_not_observed_name_the_searched_range_instead_of_a_citation() -> None:
    # Encrypted data only: no Client Hello (no SNI) and no Server Hello (no TLS version).
    capture = tls_only_capture()
    tls = capture.tls_packets[capture.tls_packets["handshake_types"].map(len) == 0].reset_index(drop=True)
    capture = ParsedCapture(capture.file_name, capture.packets, capture.http_packets, tls)
    text = report.render_report_markdown(report.build_report_facts(capture))
    assert "No SNI observed (no TLS Client Hello in this capture) (searched the whole capture, frames 1 to 5)" in text


def test_model_input_lists_at_most_twenty_transactions() -> None:
    import ai_assistant
    facts = report.build_report_facts(http_only_capture())
    facts["http"]["transactions"] = facts["http"]["transactions"] * 15  # 30 items
    facts["http"]["total_transactions"] = 30
    model_facts = ai_assistant.facts_for_model(facts)
    assert len(model_facts["http"]["transactions"]) == ai_assistant.MAX_TRANSACTIONS_FOR_MODEL
    assert "of 30 transactions" in model_facts["http"]["note"]
    assert "glossary" not in model_facts
    assert set(model_facts["at_a_glance"]["evidence"][0]) == {"frame", "detail"}

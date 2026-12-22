"""Tests for transport_log.py: reading the Assignment 3 JSON Lines logs (V3)."""

from __future__ import annotations

import json

import transport_helpers  # noqa: F401  (puts the project folder on sys.path)

import transport_log  # noqa: E402
from transport_model import KIND_CONFIG, KIND_OTHER, KIND_SENT  # noqa: E402


def line(**fields: object) -> str:
    return json.dumps(fields)


def test_sent_events_and_numbers_follow_the_protocol_rules() -> None:
    text = "\n".join([
        line(ts=1.0, role="client", event="CLIENT_START", server="127.0.0.1:9000"),
        line(ts=1.1, role="client", event="HANDSHAKE_SYN_SENT", attempt=1),
        line(ts=1.1, role="client", event="SYN_SENT", attempt=1, type="SYN", seq=-1, ack=-1, size=0),
        line(ts=1.2, role="server", event="DATA-ACK_SENT", type="DATA-ACK", seq=-1, ack=-1, size=0),
        line(ts=1.3, role="client", event="DATA_SENT", seq=4, attempt=2, size=20, reason="timeout",
             in_flight=3, allowed_window=4),
    ])
    events, problems = transport_log.parse_log_text(text, "run.jsonl")
    assert problems == []
    assert [event.kind for event in events] == [KIND_CONFIG, KIND_OTHER, KIND_SENT, KIND_SENT, KIND_SENT]
    syn, data_ack, data = events[2], events[3], events[4]
    assert (syn.msg_type, syn.seq, syn.ack, syn.attempt) == ("SYN", None, None, 1)
    assert (data_ack.side, data_ack.ack) == ("server", -1)  # -1 is a real ACK value
    # DATA_SENT has no "type" field: the type comes from the event name.
    assert (data.msg_type, data.seq, data.attempt, data.line_number) == ("DATA", 4, 2, 5)
    assert (data.in_flight, data.allowed_window, data.reason) == (3, 4, "timeout")
    assert data.reference == "run.jsonl line 5 (DATA_SENT)"


def test_malformed_lines_are_reported_and_skipped() -> None:
    text = "\n".join([
        line(ts=1.0, role="client", event="CLIENT_START"),
        "{not json",
        "",
        line(role="client", event="X"),
        line(ts=2.0, role="proxy", event="X"),
        line(ts=3.0, role="server"),
        "[1, 2]",
        line(ts=4.0, role="server", event="SERVER_STOP"),
    ])
    events, problems = transport_log.parse_log_text(text, "bad.jsonl")
    assert [event.line_number for event in events] == [1, 8]
    assert problems == [
        "bad.jsonl line 2: not valid JSON",
        "bad.jsonl line 4: 'ts' is missing or not a number",
        "bad.jsonl line 5: 'role' is not 'client' or 'server'",
        "bad.jsonl line 6: 'event' is missing",
        "bad.jsonl line 7: not a JSON object",
    ]


def test_read_logs_merges_files_in_time_order_and_reports_bad_files() -> None:
    client = (line(ts=1.0, role="client", event="A") + "\n" + line(ts=3.0, role="client", event="C")).encode()
    server = line(ts=2.0, role="server", event="B").encode()
    reading = transport_log.read_logs([("c.jsonl", client), ("s.jsonl", server), ("x.bin", b"\xff\xfe"), ("e.jsonl", b"")])
    assert [event.event for event in reading.events] == ["A", "B", "C"]
    assert reading.sides == ["client", "server"]
    assert reading.problems == ["x.bin: not a UTF-8 text file, so it was not read", "e.jsonl: the file is empty"]

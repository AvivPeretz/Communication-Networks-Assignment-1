"""Unit tests for HTTP request/response matching, using small synthetic DataFrames.

No capture files or tshark are needed: each test builds the exact rows that
pcap_parser would produce and checks the FIFO matching rules of Section 6.4.
"""

from __future__ import annotations

import os
import sys

import pandas as pd
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analysis  # noqa: E402


def http_row(
    frame: int, epoch: float, stream: int, *, request: bool,
    method: str = "GET", uri: str = "/", status: int | None = None,
    response_in: int | None = None, request_in: int | None = None,
) -> dict:
    """Build one HTTP row with the same columns as ParsedCapture.http_packets."""
    return {
        "frame_number": frame, "time_epoch": epoch, "time_relative": epoch - 1000.0,
        "timestamp": pd.Timestamp(epoch, unit="s", tz="UTC"),
        "src_addr": "10.0.0.1" if request else "93.184.216.34",
        "dst_addr": "93.184.216.34" if request else "10.0.0.1",
        "src_port": 50000 + stream if request else 80,
        "dst_port": 80 if request else 50000 + stream,
        "tcp_stream": stream, "tcp_segments": [], "tcp_segment_count": None,
        "is_request": request, "is_response": not request,
        "method": method if request else "", "uri": uri if request else "",
        "full_uri": "", "request_version": "HTTP/1.1" if request else "",
        "host": "example.com" if request else "", "user_agent": "",
        "header_lines": [], "status_code": status,
        "status_phrase": "OK" if status else "", "response_version": "HTTP/1.1" if not request else "",
        "server": "", "content_type": "", "content_length": None,
        "wireshark_http_time": None, "wireshark_response_in": response_in,
        "wireshark_request_in": request_in, "form_keys": [], "form_values": [],
        "body_preview": "", "body_truncated": False, "body_size": 0,
    }


def make_http_frame(rows: list[dict]) -> pd.DataFrame:
    """Turn rows into a DataFrame with the nullable integer types the parser uses."""
    frame = pd.DataFrame(rows)
    for column in ("frame_number", "tcp_stream", "status_code", "wireshark_response_in",
                   "wireshark_request_in", "src_port", "dst_port"):
        frame[column] = frame[column].astype("Int64")
    return frame


def test_single_request_and_response() -> None:
    http = make_http_frame([
        http_row(1, 1000.0, 0, request=True, response_in=3),
        http_row(3, 1000.2, 0, request=False, status=200, request_in=1),
    ])
    transactions = analysis.match_transactions(http)
    assert len(transactions) == 1
    only = transactions.iloc[0]
    assert (only["request_frame"], only["response_frame"], only["status_code"]) == (1, 3, 200)
    assert only["matches_wireshark"] == "Yes"
    assert only["label"] == ""


def test_pipelined_requests_are_matched_in_fifo_order() -> None:
    # Two requests are sent before either response arrives (HTTP/1.1 pipelining).
    http = make_http_frame([
        http_row(1, 1000.0, 0, request=True, uri="/a", response_in=3),
        http_row(2, 1000.1, 0, request=True, uri="/b", response_in=4),
        http_row(3, 1000.5, 0, request=False, status=200, request_in=1),
        http_row(4, 1000.6, 0, request=False, status=404, request_in=2),
    ])
    transactions = analysis.match_transactions(http)
    pairs = list(zip(transactions["uri"], transactions["response_frame"], transactions["status_code"]))
    assert pairs == [("/a", 3, 200), ("/b", 4, 404)]
    assert (transactions["matches_wireshark"] == "Yes").all()


def test_requests_on_two_streams_are_not_mixed() -> None:
    # The response on stream 1 arrives first; it must not be paired with stream 0's request.
    http = make_http_frame([
        http_row(1, 1000.0, 0, request=True, uri="/slow", response_in=4),
        http_row(2, 1000.1, 1, request=True, uri="/fast", response_in=3),
        http_row(3, 1000.2, 1, request=False, status=200, request_in=2),
        http_row(4, 1000.9, 0, request=False, status=200, request_in=1),
    ])
    transactions = analysis.match_transactions(http).set_index("uri")
    assert transactions.loc["/slow", "response_frame"] == 4
    assert transactions.loc["/fast", "response_frame"] == 3
    assert list(transactions["transaction_id"]) == [1, 2]


def test_request_without_response() -> None:
    http = make_http_frame([http_row(1, 1000.0, 0, request=True)])
    transactions = analysis.match_transactions(http)
    only = transactions.iloc[0]
    assert pd.isna(only["status_code"])
    assert pd.isna(only["response_frame"])
    assert only["label"] == "No response captured"


def test_orphan_response() -> None:
    http = make_http_frame([http_row(5, 1000.0, 0, request=False, status=200)])
    transactions = analysis.match_transactions(http)
    only = transactions.iloc[0]
    assert pd.isna(only["request_frame"])
    assert only["response_frame"] == 5
    assert only["label"] == "Response without captured request"


def test_response_time_is_response_minus_request() -> None:
    http = make_http_frame([
        http_row(1, 1000.000100, 0, request=True, response_in=3),
        http_row(3, 1000.209524, 0, request=False, status=200, request_in=1),
    ])
    transactions = analysis.match_transactions(http)
    assert transactions.iloc[0]["response_time_s"] == pytest.approx(0.209424, abs=1e-6)
    table = analysis.build_transaction_table(transactions)
    assert table.iloc[0]["Response time (ms)"] == pytest.approx(209.424, abs=1e-3)


def test_disagreement_with_wireshark_is_reported() -> None:
    # Wireshark says the request's response is frame 9, but our FIFO pairs it with 3.
    http = make_http_frame([
        http_row(1, 1000.0, 0, request=True, response_in=9),
        http_row(3, 1000.2, 0, request=False, status=200, request_in=1),
    ])
    assert analysis.match_transactions(http).iloc[0]["matches_wireshark"] == "No"


def test_empty_input_gives_empty_table_with_columns() -> None:
    transactions = analysis.match_transactions(make_http_frame([http_row(1, 1.0, 0, request=True)]).iloc[0:0])
    table = analysis.build_transaction_table(transactions)
    assert table.empty
    assert list(table.columns) == analysis.TRANSACTION_TABLE_COLUMNS


def test_details_of_orphan_response_next_to_a_normal_transaction() -> None:
    # Regression: mixing an orphan with a matched pair turned the missing request
    # index into NaN (not None), and building the orphan's details crashed.
    http = make_http_frame([
        http_row(1, 1000.0, 0, request=True, response_in=3),
        http_row(3, 1000.2, 0, request=False, status=200, request_in=1),
        http_row(5, 1000.4, 1, request=False, status=200),
    ])
    transactions = analysis.match_transactions(http)
    packets = pd.DataFrame({
        "frame_number": pd.array([1, 3, 5], dtype="Int64"),
        "timestamp": http["timestamp"], "time_relative": http["time_relative"],
    })
    capture = analysis.ParsedCapture("t.pcapng", packets, http, pd.DataFrame())
    orphan = transactions[transactions["label"] == analysis.ORPHAN_RESPONSE_LABEL].iloc[0]
    details = analysis.build_transaction_details(capture, orphan)
    assert details["request"] is None
    assert details["response"]["frame"] == 5

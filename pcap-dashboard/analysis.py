"""Deterministic analytics over a ParsedCapture: summaries, tables, matching and queries.

Every function here is pure: it reads DataFrames and returns new values, with no
file access, no tshark calls and no Streamlit calls. That makes the logic easy to
unit-test and guarantees the UI and the AI assistant see exactly the same numbers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl

import pandas as pd

import config
from pcap_parser import ParsedCapture

# --- Shared helpers -------------------------------------------------------------------


def format_timestamp(timestamp: pd.Timestamp | None) -> str:
    """Format a local timestamp as "YYYY-MM-DD HH:MM:SS.ffffff" (Wireshark style).

    How it works: strftime() writes a date-time as text in the given format. A missing time
    becomes "".
    """
    if timestamp is None or pd.isna(timestamp):
        return ""
    return timestamp.strftime(config.TIMESTAMP_DISPLAY_FORMAT)


def make_evidence(frame: int, timestamp: pd.Timestamp, relative_time_s: float, detail: str) -> dict[str, Any]:
    """Build one evidence item in the shape required by Section 6.7.

    In plain English: every evidence item in the project has these 4 keys: frame, timestamp,
    relative_time_s and detail. The values are converted to plain Python numbers so the item
    can be sent as JSON.
    """
    return {
        "frame": int(frame),
        "timestamp": format_timestamp(timestamp),
        "relative_time_s": round(float(relative_time_s), 6),
        "detail": detail,
    }


def _packet_evidence(packets: pd.DataFrame, frame_number: int, detail: str) -> dict[str, Any]:
    """Build an evidence item for a frame, looking up its time in the packets table.

    How it works: packets.loc[packets["frame_number"] == frame_number] finds the row of that
    frame, .iloc[0] takes it, and its times are copied into the evidence item.
    """
    row = packets.loc[packets["frame_number"] == frame_number].iloc[0]
    return make_evidence(frame_number, row["timestamp"], row["time_relative"], detail)


# --- Capture summary (R24) ------------------------------------------------------------


@dataclass
class CaptureSummary:
    """The headline numbers shown in the Overview metrics row (Section 6.1).

    In plain English: a record holding the numbers of the Overview metrics row.
    """

    file_name: str
    packet_count: int
    start_time: pd.Timestamp | None
    end_time: pd.Timestamp | None
    duration_s: float
    total_bytes: int
    first_frame: int | None
    last_frame: int | None


def compute_capture_summary(capture: ParsedCapture) -> CaptureSummary:
    """Compute packet count, start/end time, duration and total bytes.

    Wireshark's Capture File Properties uses the earliest and latest packet
    timestamps, so we use min/max. For a normally ordered capture these are simply
    the first and last frames.

    How it works:
    1. idxmin() / idxmax() return the row label of the smallest / largest time.
    2. packets.at[row, column] reads one single cell.
    3. Duration = latest time - earliest time, rounded to milliseconds. Total bytes = the
       sum of all frame lengths.
    """
    packets = capture.packets
    if packets.empty:
        return CaptureSummary(capture.file_name, 0, None, None, 0.0, 0, None, None)

    earliest_index = packets["time_epoch"].idxmin()
    latest_index = packets["time_epoch"].idxmax()
    duration_s = packets.at[latest_index, "time_epoch"] - packets.at[earliest_index, "time_epoch"]
    return CaptureSummary(
        file_name=capture.file_name,
        packet_count=len(packets),
        start_time=packets.at[earliest_index, "timestamp"],
        end_time=packets.at[latest_index, "timestamp"],
        duration_s=round(float(duration_s), 3),
        total_bytes=int(packets["length"].sum()),
        first_frame=int(packets.at[earliest_index, "frame_number"]),
        last_frame=int(packets.at[latest_index, "frame_number"]),
    )


# --- Endpoints, conversations and protocols (R25) -------------------------------------


def compute_top_endpoints(packets: pd.DataFrame, limit: int = config.TOP_N_ENDPOINTS) -> pd.DataFrame:
    """Return the busiest addresses, counting a packet for both its source and destination.

    How it works:
    1. groupby("src_addr"): for every source address, count its packets ("size") and add up
       its bytes ("sum"). These are the packets it SENT.
    2. The same with dst_addr gives the packets it RECEIVED.
    3. join(how="outer") puts both side by side and keeps addresses that only sent or only
       received; fillna(0) puts 0 where one side is missing.
    4. Total = sent + received. Sort by packets (most first), with the address as a
       tie-breaker, and keep the top 10.
    """
    columns = ["Address", "Packets", "Bytes", "Packets sent", "Packets received"]
    if packets.empty:
        return pd.DataFrame(columns=columns)

    sent = packets.groupby("src_addr").agg(sent=("frame_number", "size"), sent_bytes=("length", "sum"))
    received = packets.groupby("dst_addr").agg(received=("frame_number", "size"), received_bytes=("length", "sum"))
    endpoints = sent.join(received, how="outer").fillna(0)
    endpoints = pd.DataFrame({
        "Address": endpoints.index,
        "Packets": (endpoints["sent"] + endpoints["received"]).astype(int),
        "Bytes": (endpoints["sent_bytes"] + endpoints["received_bytes"]).astype(int),
        "Packets sent": endpoints["sent"].astype(int),
        "Packets received": endpoints["received"].astype(int),
    })
    # Sorting by address as a tie-breaker keeps the table stable between reruns.
    endpoints = endpoints.sort_values(["Packets", "Address"], ascending=[False, True])
    return endpoints.head(limit).reset_index(drop=True)


def compute_top_conversations(packets: pd.DataFrame, limit: int = config.TOP_N_CONVERSATIONS) -> pd.DataFrame:
    """Return the busiest address pairs, ignoring direction (A->B and B->A are one pair).

    How it works:
    1. sorted(pair) puts the two addresses in a fixed order, so A->B and B->A become the
       same pair.
    2. groupby the pair: count the packets and add up the bytes.
    3. Sort (most packets first) and keep the top 10.
    """
    columns = ["Address A", "Address B", "Packets", "Bytes"]
    if packets.empty:
        return pd.DataFrame(columns=columns)

    # Sort each pair so that the two directions produce the same key.
    ordered_pairs = [sorted(pair) for pair in zip(packets["src_addr"], packets["dst_addr"])]
    pairs = pd.DataFrame({
        "Address A": [pair[0] for pair in ordered_pairs],
        "Address B": [pair[1] for pair in ordered_pairs],
        "length": packets["length"].to_numpy(),
    })
    conversations = (
        pairs.groupby(["Address A", "Address B"])
        .agg(Packets=("length", "size"), Bytes=("length", "sum"))
        .reset_index()
        .sort_values(["Packets", "Address A", "Address B"], ascending=[False, True, True])
    )
    conversations["Bytes"] = conversations["Bytes"].astype(int)
    return conversations.head(limit).reset_index(drop=True)[columns]


def compute_protocol_counts(packets: pd.DataFrame) -> pd.DataFrame:
    """Return packets, bytes and share of packets per Wireshark "Protocol" column value.

    How it works: groupby("protocol") counts packets and adds up bytes per protocol; the
    share is packets / all packets * 100, rounded to 1 decimal.
    """
    columns = ["Protocol", "Packets", "Bytes", "% of packets"]
    if packets.empty:
        return pd.DataFrame(columns=columns)

    protocols = (
        packets.groupby("protocol")
        .agg(Packets=("frame_number", "size"), Bytes=("length", "sum"))
        .reset_index()
        .rename(columns={"protocol": "Protocol"})
        .sort_values(["Packets", "Protocol"], ascending=[False, True])
    )
    protocols["Bytes"] = protocols["Bytes"].astype(int)
    protocols["% of packets"] = (protocols["Packets"] / len(packets) * 100).round(1)
    return protocols.reset_index(drop=True)[columns]


# --- Visualizations (R26) -------------------------------------------------------------


def choose_bucket_size(duration_s: float) -> float:
    """Pick a time-bucket width so short and long captures both chart readably (Section 6.3).

    In plain English: a capture of at most 10 s uses 0.1 s buckets, up to 5 minutes uses 1
    s, and longer captures use 10 s, so the chart is never too crowded or too empty.
    """
    if duration_s <= 10:
        return 0.1
    if duration_s <= 300:
        return 1.0
    return 10.0


def compute_traffic_over_time(packets: pd.DataFrame) -> tuple[pd.DataFrame, float]:
    """Return bytes per time bucket and protocol, ready for a stacked area chart.

    Only the five protocols with the most bytes keep their own series; the rest are
    combined as "Other" so the chart stays legible. Empty buckets are filled with 0 so
    the stacked areas do not interpolate across gaps in the traffic.

    Returns:
        (long-format DataFrame with columns Time, Protocol, Bytes; bucket size in seconds)

    How it works:
    1. Choose the bucket size.
    2. Find the 5 protocols with the most bytes; every other protocol is renamed "Other".
       .where(condition, "Other") keeps the name where the condition is True.
    3. Bucket number = time // bucket size (whole-number division), so each packet lands in
       one time slot.
    4. groupby bucket and protocol, and add up the bytes.
    5. MultiIndex.from_product makes every (bucket, protocol) combination, and reindex(...,
       fill_value=0) adds the missing ones as 0, so the chart drops to 0 instead of drawing
       a line across gaps.
    6. Time = capture start + bucket number * bucket size.
    """
    if packets.empty:
        return pd.DataFrame(columns=["Time", "Protocol", "Bytes"]), 0.1

    duration_s = float(packets["time_relative"].max())
    bucket_size = choose_bucket_size(duration_s)

    bytes_per_protocol = packets.groupby("protocol")["length"].sum().sort_values(ascending=False)
    top_protocols = list(bytes_per_protocol.index[: config.TOP_N_PROTOCOLS_IN_TIMELINE])
    series_name = packets["protocol"].where(packets["protocol"].isin(top_protocols), "Other")

    # Integer bucket numbers avoid floating-point keys such as 0.30000000000000004.
    bucket_number = (packets["time_relative"] // bucket_size).astype(int)
    grouped = (
        pd.DataFrame({"bucket": bucket_number, "Protocol": series_name, "Bytes": packets["length"]})
        .groupby(["bucket", "Protocol"])["Bytes"].sum()
    )
    series_order = top_protocols + (["Other"] if (series_name == "Other").any() else [])
    full_grid = pd.MultiIndex.from_product(
        [range(int(bucket_number.max()) + 1), series_order], names=["bucket", "Protocol"],
    )
    traffic = grouped.reindex(full_grid, fill_value=0).reset_index()

    # Show real clock time on the x axis, as Wireshark's I/O graph can.
    capture_start = packets["timestamp"].min()
    traffic["Time"] = capture_start + pd.to_timedelta(traffic["bucket"] * bucket_size, unit="s")
    traffic["Bytes"] = traffic["Bytes"].astype(int)
    return traffic[["Time", "Protocol", "Bytes"]], bucket_size


# --- HTTP transaction matching (R27) --------------------------------------------------

NO_RESPONSE_LABEL = "No response captured"
ORPHAN_RESPONSE_LABEL = "Response without captured request"

TRANSACTION_TABLE_COLUMNS: list[str] = [
    "ID", "Stream", "Method", "Host", "URI", "Source", "Src port", "Destination",
    "Dst port", "Status", "Response time (ms)", "Request frame", "Response frame",
    "Matches Wireshark",
]


def _values_equal(wireshark_value: Any, our_value: Any) -> bool:
    """Compare two possibly-missing frame numbers; two missing values count as equal.

    In plain English: both missing -> equal; only one missing -> not equal; otherwise
    compare the two numbers.
    """
    if pd.isna(wireshark_value) and pd.isna(our_value):
        return True
    if pd.isna(wireshark_value) or pd.isna(our_value):
        return False
    return int(wireshark_value) == int(our_value)


def _transaction_record(request: pd.Series | None, response: pd.Series | None) -> dict[str, Any]:
    """Combine a request row and/or a response row into one transaction record.

    Addresses are always oriented client -> server, so for an orphan response the
    response's destination is shown as the source.

    How it works:
    1. Client and server come from the request (source = client). With no request, they come
       from the response, reversed.
    2. Response time = response time - request time, in seconds.
    3. Cross-check: our response frame must equal Wireshark's http.response_in, and our
       request frame Wireshark's http.request_in. If both agree, "Matches Wireshark" is
       "Yes".
    4. The label says when one side is missing.
    It returns one dict, which becomes one row of the transactions table.
    """
    if request is not None:
        client_addr, client_port = request["src_addr"], request["src_port"]
        server_addr, server_port = request["dst_addr"], request["dst_port"]
    else:
        assert response is not None
        client_addr, client_port = response["dst_addr"], response["dst_port"]
        server_addr, server_port = response["src_addr"], response["src_port"]

    request_frame = request["frame_number"] if request is not None else pd.NA
    response_frame = response["frame_number"] if response is not None else pd.NA

    response_time_s: float | None = None
    if request is not None and response is not None:
        response_time_s = round(float(response["time_epoch"] - request["time_epoch"]), 6)

    # Cross-check against Wireshark's own pairing (filled in by tshark's -2 pass).
    # Our pairing agrees when both directions point at the same frames; for an
    # unmatched message it agrees when Wireshark also found no partner.
    agrees_on_request = request is None or _values_equal(request["wireshark_response_in"], response_frame)
    agrees_on_response = response is None or _values_equal(response["wireshark_request_in"], request_frame)

    if request is None:
        label = ORPHAN_RESPONSE_LABEL
    elif response is None:
        label = NO_RESPONSE_LABEL
    else:
        label = ""

    return {
        "tcp_stream": (request if request is not None else response)["tcp_stream"],
        "method": request["method"] if request is not None else "",
        "host": request["host"] if request is not None else "",
        "uri": request["uri"] if request is not None else "",
        "src_addr": client_addr, "src_port": client_port,
        "dst_addr": server_addr, "dst_port": server_port,
        "status_code": response["status_code"] if response is not None else pd.NA,
        "status_phrase": response["status_phrase"] if response is not None else "",
        "response_time_s": response_time_s,
        "request_frame": request_frame,
        "response_frame": response_frame,
        "request_index": request.name if request is not None else None,
        "response_index": response.name if response is not None else None,
        "matches_wireshark": "Yes" if agrees_on_request and agrees_on_response else "No",
        "label": label,
    }


def match_transactions(http_packets: pd.DataFrame) -> pd.DataFrame:
    """Pair HTTP requests with responses using this project's own FIFO logic.

    HTTP/1.1 requires a server to answer requests on one connection in the order they
    were received (even when the client pipelines several requests). So, within each
    TCP stream, the first response always belongs to the oldest unanswered request.
    Wireshark's own pairing (`http.response_in`) is deliberately NOT used to pair;
    it is used only afterwards, to fill the "Matches Wireshark" cross-check column.

    Returns:
        One row per transaction, ordered and numbered by request frame (an orphan
        response is placed by its own frame). `request_index`/`response_index` point
        back to the rows of `http_packets`, for the details view.

    How it works:
    1. Sort the HTTP messages by frame and split them per TCP stream (groupby).
    2. In each stream keep a queue (a list) of requests that have no answer yet.
    3. A request is added to the end of the queue. A response takes the OLDEST waiting
       request, pop(0): first in, first out (FIFO).
    4. Requests still in the queue when the stream ends get "No response captured".
    5. Build the table, give the number columns the Int64 type (which allows missing
       values), sort by request frame and number the transactions from 1.
    Quiz tip: FIFO is correct because HTTP/1.1 requires a server to answer the requests of
    one connection in the order it received them. Wireshark's pairing is NOT used to pair,
    only to check our result.
    """
    records: list[dict[str, Any]] = []
    ordered = http_packets.sort_values("frame_number")
    for _, stream_rows in ordered.groupby("tcp_stream", sort=True):
        waiting_requests: list[pd.Series] = []  # FIFO queue, oldest first
        for _, row in stream_rows.iterrows():
            if row["is_request"]:
                waiting_requests.append(row)
            elif row["is_response"]:
                oldest_request = waiting_requests.pop(0) if waiting_requests else None
                records.append(_transaction_record(oldest_request, row))
        # Anything still queued when the stream ends never received a response.
        records.extend(_transaction_record(request, None) for request in waiting_requests)

    transactions = pd.DataFrame(records, columns=[
        "tcp_stream", "method", "host", "uri", "src_addr", "src_port", "dst_addr", "dst_port",
        "status_code", "status_phrase", "response_time_s", "request_frame", "response_frame",
        "request_index", "response_index", "matches_wireshark", "label",
    ])
    for column in ("tcp_stream", "src_port", "dst_port", "status_code", "request_frame", "response_frame"):
        transactions[column] = transactions[column].astype("Int64")
    transactions["response_time_s"] = transactions["response_time_s"].astype("float64")

    sort_key = transactions["request_frame"].fillna(transactions["response_frame"])
    transactions = transactions.assign(sort_key=sort_key).sort_values("sort_key").drop(columns="sort_key")
    transactions.insert(0, "transaction_id", range(1, len(transactions) + 1))
    return transactions.reset_index(drop=True)


def count_transaction_outcomes(transactions: pd.DataFrame) -> dict[str, int]:
    """Count complete transactions, requests without a response, and orphan responses.

    How it works: (column == value) gives True/False per row, and .sum() counts the Trues.
    """
    return {
        "transactions": len(transactions),
        "without_response": int((transactions["label"] == NO_RESPONSE_LABEL).sum()),
        "orphan_responses": int((transactions["label"] == ORPHAN_RESPONSE_LABEL).sum()),
        "wireshark_mismatches": int((transactions["matches_wireshark"] == "No").sum()),
    }


# --- Transaction table (R28) ----------------------------------------------------------


def build_transaction_table(transactions: pd.DataFrame) -> pd.DataFrame:
    """Return the display table with the exact columns and order of Section 6.5.

    The table has no separate "note" column, so the two special labels are shown
    where the missing information would be: "No response captured" in Status, and
    "Response without captured request" in Method.

    How it works: builds the table shown in the HTTP transactions tab, with the exact column
    names and order. A missing response shows its label in Status; an orphan response shows
    its label in Method. Response time is converted from seconds to milliseconds (* 1000).
    """
    status_text = [
        NO_RESPONSE_LABEL if label == NO_RESPONSE_LABEL else ("" if pd.isna(code) else str(int(code)))
        for code, label in zip(transactions["status_code"], transactions["label"])
    ]
    method_text = [
        ORPHAN_RESPONSE_LABEL if label == ORPHAN_RESPONSE_LABEL else method
        for method, label in zip(transactions["method"], transactions["label"])
    ]
    table = pd.DataFrame({
        "ID": transactions["transaction_id"],
        "Stream": transactions["tcp_stream"],
        "Method": method_text,
        "Host": transactions["host"],
        "URI": transactions["uri"],
        "Source": transactions["src_addr"],
        "Src port": transactions["src_port"],
        "Destination": transactions["dst_addr"],
        "Dst port": transactions["dst_port"],
        "Status": status_text,
        "Response time (ms)": (transactions["response_time_s"] * 1000).round(3),
        "Request frame": transactions["request_frame"],
        "Response frame": transactions["response_frame"],
        "Matches Wireshark": transactions["matches_wireshark"],
    })
    return table[TRANSACTION_TABLE_COLUMNS]


# --- Transaction details (R29) --------------------------------------------------------

QUERY_STRING_LOCATION = "Query string (URI)"
FORM_BODY_LOCATION = "Request body (application/x-www-form-urlencoded)"


def extract_parameters(request: pd.Series) -> list[dict[str, str]]:
    """List every parameter the client sent, and where in the request it was sent.

    A GET form puts its fields in the URI after "?"; a POST form puts them in the
    body. Showing the location makes this difference visible (Part B, POST question).

    How it works:
    1. .partition("?") takes the part of the URI after "?" (the query string).
    2. parse_qsl() splits "a=1&b=2" into [("a", "1"), ("b", "2")] and decodes values such as
       %20.
    3. Form-body fields come from tshark's urlencoded-form fields.
    4. Each parameter is tagged with where it was found.
    Quiz tip: this shows the GET vs POST difference: GET sends form fields in the URI, POST
    in the body. Both are readable in plain HTTP.
    """
    parameters: list[dict[str, str]] = []
    _, _, query_string = str(request["uri"]).partition("?")
    for name, value in parse_qsl(query_string, keep_blank_values=True):
        parameters.append({"Name": name, "Value": value, "Location": QUERY_STRING_LOCATION})
    for name, value in zip(request["form_keys"], request["form_values"]):
        parameters.append({"Name": name, "Value": value, "Location": FORM_BODY_LOCATION})
    return parameters


def describe_reassembly(response: pd.Series) -> str:
    """Explain whether the response arrived in one TCP segment or was reassembled.

    How it works: tshark lists the frames a reassembled message was built from. An empty
    list means it fitted in one TCP segment; otherwise the frames are listed.
    """
    segment_frames = list(response["tcp_segments"])
    if not segment_frames:
        return "Single TCP segment"
    segment_count = response["tcp_segment_count"]
    count = int(segment_count) if not pd.isna(segment_count) else len(segment_frames)
    frame_list = ", ".join(str(frame) for frame in segment_frames)
    return f"Reassembled from {count} TCP segments (frames: {frame_list})"


def _optional_int(value: Any) -> int | None:
    """Return an int, or None for a missing value, so the result is JSON-serializable.

    Why: a missing value becomes None, which JSON writes as null; anything else becomes a
    plain int.
    """
    return None if pd.isna(value) else int(value)


def build_transaction_details(capture: ParsedCapture, transaction: pd.Series) -> dict[str, Any]:
    """Collect everything Section 6.6 shows for one transaction, plus its evidence.

    The result contains only plain Python types, so the same dictionary feeds the UI
    and is returned unchanged to the AI by the `get_transaction_details` tool.

    How it works:
    1. request_index and response_index point back to the original rows in http_packets;
       .loc[label] fetches each row.
    2. Fill the dict: the request (line, frame, time, addresses, headers), the parameters,
       the response (status, server, content type and length, headers), the reassembly and
       the body preview.
    3. The evidence is the request frame, the response frame and every TCP segment frame of
       the response.
    The same dict feeds the details panel AND the AI tool get_transaction_details, so both
    always agree.
    """
    http_packets = capture.http_packets
    # pandas stores a missing index as NaN (not None) when the column also holds numbers,
    # so pd.isna is the reliable test for "this side was not captured".
    request_index, response_index = transaction["request_index"], transaction["response_index"]
    request = None if pd.isna(request_index) else http_packets.loc[int(request_index)]
    response = None if pd.isna(response_index) else http_packets.loc[int(response_index)]
    evidence: list[dict[str, Any]] = []
    details: dict[str, Any] = {
        "transaction_id": int(transaction["transaction_id"]),
        "tcp_stream": _optional_int(transaction["tcp_stream"]),
        "label": transaction["label"],
        "matches_wireshark": transaction["matches_wireshark"],
        "response_time_ms": (
            None if pd.isna(transaction["response_time_s"])
            else round(float(transaction["response_time_s"]) * 1000, 3)
        ),
        "request": None, "parameters": [], "response": None,
        "tcp_reassembly": None, "body_preview": None,
    }

    if request is not None:
        request_line = f"{request['method']} {request['uri']} {request['request_version']}".strip()
        details["request"] = {
            "request_line": request_line,
            "frame": int(request["frame_number"]),
            "timestamp": format_timestamp(request["timestamp"]),
            "relative_time_s": round(float(request["time_relative"]), 6),
            "source": f"{request['src_addr']}:{_optional_int(request['src_port'])}",
            "destination": f"{request['dst_addr']}:{_optional_int(request['dst_port'])}",
            "host": request["host"],
            "full_uri": request["full_uri"],
            "user_agent": request["user_agent"],
            "header_lines": list(request["header_lines"]),
        }
        details["parameters"] = extract_parameters(request)
        evidence.append(make_evidence(
            request["frame_number"], request["timestamp"], request["time_relative"],
            f"HTTP request: {request_line}",
        ))

    if response is not None:
        status_code = _optional_int(response["status_code"])
        status_line = f"{response['response_version']} {status_code} {response['status_phrase']}".strip()
        content_length = _optional_int(response["content_length"])
        details["response"] = {
            "status_line": status_line,
            "frame": int(response["frame_number"]),
            "timestamp": format_timestamp(response["timestamp"]),
            "relative_time_s": round(float(response["time_relative"]), 6),
            "server": response["server"] or "Not present",
            "content_type": response["content_type"] or "Not present",
            "content_length": content_length if content_length is not None else "Not present",
            "header_lines": list(response["header_lines"]),
        }
        details["tcp_reassembly"] = describe_reassembly(response)
        details["body_preview"] = {
            "text": response["body_preview"],
            "truncated": bool(response["body_truncated"]),
            "size_bytes": int(response["body_size"]),
        }
        evidence.append(make_evidence(
            response["frame_number"], response["timestamp"], response["time_relative"],
            f"HTTP response: {status_line}",
        ))
        # Each TCP segment of a reassembled response is evidence for the segment count.
        for segment_frame in response["tcp_segments"]:
            if segment_frame != int(response["frame_number"]):
                evidence.append(_packet_evidence(
                    capture.packets, segment_frame, "TCP segment of the reassembled response",
                ))

    details["evidence"] = evidence
    return details


# --- Query functions used by the AI tools (R31) ---------------------------------------
# Each returns {"result": ..., "evidence": [...]}. The evidence lists the frames the
# result was derived from, so every AI answer can be traced back to the capture.

NO_HTTP_MESSAGE = (
    "No HTTP traffic was found in this capture. "
    "HTTP is detected on standard ports by Wireshark's dissectors."
)

# Long lists are capped so a tool result stays small enough for the model's context.
MAX_TRANSACTIONS_PER_RESULT = 50


def _transaction_summary(transaction: pd.Series) -> dict[str, Any]:
    """Return the R28 fields of one transaction as plain JSON-friendly values.

    In plain English: one row of the transactions table as a JSON-friendly dict for the AI
    (missing values become None, seconds become milliseconds).
    """
    response_time_s = transaction["response_time_s"]
    return {
        "transaction_id": int(transaction["transaction_id"]),
        "tcp_stream": _optional_int(transaction["tcp_stream"]),
        "method": transaction["method"],
        "host": transaction["host"],
        "uri": transaction["uri"],
        "source": transaction["src_addr"],
        "src_port": _optional_int(transaction["src_port"]),
        "destination": transaction["dst_addr"],
        "dst_port": _optional_int(transaction["dst_port"]),
        "status_code": _optional_int(transaction["status_code"]),
        "status_phrase": transaction["status_phrase"],
        "response_time_ms": None if pd.isna(response_time_s) else round(float(response_time_s) * 1000, 3),
        "request_frame": _optional_int(transaction["request_frame"]),
        "response_frame": _optional_int(transaction["response_frame"]),
        "matches_wireshark": transaction["matches_wireshark"],
        "note": transaction["label"],
    }


def _transaction_evidence(capture: ParsedCapture, transaction: pd.Series) -> list[dict[str, Any]]:
    """Evidence for one transaction: its request frame and its response frame.

    In plain English: two evidence items for one transaction, its request frame and its
    response frame, each with a short description.
    """
    evidence: list[dict[str, Any]] = []
    request_line = f"{transaction['method']} {transaction['host']}{transaction['uri']}".strip()
    if not pd.isna(transaction["request_frame"]):
        evidence.append(_packet_evidence(
            capture.packets, int(transaction["request_frame"]),
            f"Transaction {transaction['transaction_id']} request: {request_line}",
        ))
    if not pd.isna(transaction["response_frame"]):
        status = "" if pd.isna(transaction["status_code"]) else int(transaction["status_code"])
        timing = (
            "" if pd.isna(transaction["response_time_s"])
            else f", response time {transaction['response_time_s'] * 1000:.3f} ms"
        )
        evidence.append(_packet_evidence(
            capture.packets, int(transaction["response_frame"]),
            f"Transaction {transaction['transaction_id']} response: status {status}{timing}",
        ))
    return evidence


def _many_transactions_result(capture: ParsedCapture, selected: pd.DataFrame) -> dict[str, Any]:
    """Package a set of transactions with their evidence, capped for the model's context.

    How it works: keep at most 50 transactions, build a summary and evidence for each, and
    add a note when some were left out.
    """
    shown = selected.head(MAX_TRANSACTIONS_PER_RESULT)
    evidence = [item for _, row in shown.iterrows() for item in _transaction_evidence(capture, row)]
    result: dict[str, Any] = {
        "total_matching": len(selected),
        "transactions": [_transaction_summary(row) for _, row in shown.iterrows()],
    }
    if len(selected) > len(shown):
        result["note"] = f"Only the first {len(shown)} of {len(selected)} transactions are listed."
    return {"result": result, "evidence": evidence}


def _no_http_result() -> dict[str, Any]:
    """The empty answer every HTTP query returns for a capture without HTTP.

    In plain English: the standard answer when the capture has no HTTP, so the AI says so
    instead of guessing.
    """
    return {"result": {"total_matching": 0, "note": NO_HTTP_MESSAGE}, "evidence": []}


def normalize_host(host: str) -> str:
    """Lower-case a Host value and strip any port ("HttpBin.org:80" -> "httpbin.org").

    Examples: "HttpBin.org:80" -> "httpbin.org"; "[::1]:8080" -> "::1". A bare IPv6 address
    has many colons, so it is left as it is.
    """
    host = host.strip().lower()
    if host.startswith("["):  # IPv6 literal such as "[::1]:8080"
        return host[1:].split("]", 1)[0]
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host


def query_capture_summary(capture: ParsedCapture) -> dict[str, Any]:
    """R24 values plus the top protocols and endpoints; evidence is the first and last frame.

    How it works: compute the summary and the top 5 protocols and endpoints.
    .to_dict(orient="records") turns a table into a list of row dicts, which can be sent as
    JSON. The evidence is the first and last frame.
    """
    summary = compute_capture_summary(capture)
    if summary.packet_count == 0:
        return {"result": {"packet_count": 0, "note": "The capture contains no packets."}, "evidence": []}
    protocols = compute_protocol_counts(capture.packets).head(5)
    endpoints = compute_top_endpoints(capture.packets, limit=5)
    result = {
        "file_name": summary.file_name,
        "packet_count": summary.packet_count,
        "start_time": format_timestamp(summary.start_time),
        "end_time": format_timestamp(summary.end_time),
        "duration_s": summary.duration_s,
        "total_bytes": summary.total_bytes,
        "top_protocols": protocols.to_dict(orient="records"),
        "top_endpoints": endpoints.to_dict(orient="records"),
    }
    evidence = [
        _packet_evidence(capture.packets, summary.first_frame, "First packet of the capture"),
        _packet_evidence(capture.packets, summary.last_frame, "Last packet of the capture"),
    ]
    return {"result": result, "evidence": evidence}


def query_list_transactions(
    capture: ParsedCapture, transactions: pd.DataFrame,
    host: str | None = None, method: str | None = None, status_code: int | None = None,
) -> dict[str, Any]:
    """Transactions filtered by host (case-insensitive, port ignored), method and status.

    How it works: start with all transactions and apply each filter that was given: host
    (both sides normalized, so case and port do not matter), method (upper case) and status
    code.
    """
    if transactions.empty:
        return _no_http_result()
    selected = transactions
    if host:
        selected = selected[selected["host"].map(normalize_host) == normalize_host(host)]
    if method:
        selected = selected[selected["method"].str.upper() == method.strip().upper()]
    if status_code is not None:
        selected = selected[selected["status_code"] == int(status_code)]
    return _many_transactions_result(capture, selected)


def query_slowest_transactions(capture: ParsedCapture, transactions: pd.DataFrame, limit: int = 1) -> dict[str, Any]:
    """Transactions with a response, sorted by response time, slowest first.

    How it works: dropna(subset=[...]) removes transactions without a response time,
    sort_values(ascending=False) puts the slowest first, and head(limit) keeps the top ones.
    """
    if transactions.empty:
        return _no_http_result()
    answered = transactions.dropna(subset=["response_time_s"])
    slowest = answered.sort_values("response_time_s", ascending=False).head(max(1, int(limit)))
    return _many_transactions_result(capture, slowest)


def query_status_code_counts(capture: ParsedCapture, transactions: pd.DataFrame) -> dict[str, Any]:
    """How many transactions returned each status code, and which ones.

    How it works: groupby("status_code") makes one group per code; each group gives its
    count and its transaction IDs. Requests without a response are counted separately.
    """
    if transactions.empty:
        return _no_http_result()
    answered = transactions.dropna(subset=["status_code"])
    counts = []
    evidence: list[dict[str, Any]] = []
    for status_code, group in answered.groupby("status_code"):
        counts.append({
            "status_code": int(status_code),
            "status_phrase": group["status_phrase"].iloc[0],
            "count": len(group),
            "transaction_ids": [int(value) for value in group["transaction_id"]],
        })
        for _, row in group.head(MAX_TRANSACTIONS_PER_RESULT).iterrows():
            evidence.extend(_transaction_evidence(capture, row))
    unanswered = int(transactions["status_code"].isna().sum())
    return {"result": {"status_codes": counts, "requests_without_response": unanswered}, "evidence": evidence}


def query_count_requests_by_host(
    capture: ParsedCapture, transactions: pd.DataFrame, host: str | None = None,
) -> dict[str, Any]:
    """Count requests per Host header, or for one host (case-insensitive, port ignored).

    How it works:
    1. Keep transactions that have a request (an orphan response is not a request).
    2. Normalize every host, and filter to one host if asked.
    3. value_counts() counts how often each host appears; rename_axis/reset_index turn the
       result into a host / request_count table.
    """
    if transactions.empty:
        return _no_http_result()
    requests = transactions.dropna(subset=["request_frame"])
    normalized_hosts = requests["host"].map(normalize_host)
    if host:
        requests = requests[normalized_hosts == normalize_host(host)]
        normalized_hosts = normalized_hosts[requests.index]
    counts = (
        normalized_hosts.value_counts().rename_axis("host").reset_index(name="request_count")
        .to_dict(orient="records")
    )
    evidence = [
        item for _, row in requests.head(MAX_TRANSACTIONS_PER_RESULT).iterrows()
        for item in _transaction_evidence(capture, row)[:1]  # the request frame proves the count
    ]
    result: dict[str, Any] = {"counts": counts, "total_requests": len(requests)}
    if host and not len(requests):
        result["note"] = f"No request with Host '{host}' was found."
    return {"result": result, "evidence": evidence}


def query_transaction_details(
    capture: ParsedCapture, transactions: pd.DataFrame, transaction_id: int,
) -> dict[str, Any]:
    """Everything shown in the details panel for one transaction (without Follow stream).

    How it works: find the row with this ID, build its details, and move (.pop) the evidence
    list out of the details into the separate "evidence" key.
    """
    if transactions.empty:
        return _no_http_result()
    matching = transactions[transactions["transaction_id"] == int(transaction_id)]
    if matching.empty:
        return {
            "result": {"note": f"There is no transaction {transaction_id}. Valid IDs are 1 to {len(transactions)}."},
            "evidence": [],
        }
    details = build_transaction_details(capture, matching.iloc[0])
    evidence = details.pop("evidence")
    return {"result": details, "evidence": evidence}


def query_stream_summary(capture: ParsedCapture, transactions: pd.DataFrame, stream_id: int) -> dict[str, Any]:
    """What happened in one TCP stream: its packets, timing, bytes and HTTP transactions.

    How it works: keep the packets of this TCP stream, read the first and last packet, add
    up the bytes, and list the stream's transactions. The evidence is the first and last
    packet plus every transaction frame.
    """
    stream_packets = capture.packets[capture.packets["tcp_stream"] == int(stream_id)]
    if stream_packets.empty:
        return {"result": {"note": f"TCP stream {stream_id} does not exist in this capture."}, "evidence": []}
    first = stream_packets.iloc[0]
    last = stream_packets.iloc[-1]
    stream_transactions = transactions[transactions["tcp_stream"] == int(stream_id)] if not transactions.empty else transactions
    result = {
        "tcp_stream": int(stream_id),
        "endpoints": f"{first['src_addr']}:{_optional_int(first['src_port'])} <-> {first['dst_addr']}:{_optional_int(first['dst_port'])}",
        "packet_count": len(stream_packets),
        "first_frame": int(first["frame_number"]),
        "last_frame": int(last["frame_number"]),
        "duration_s": round(float(last["time_epoch"] - first["time_epoch"]), 6),
        "total_bytes": int(stream_packets["length"].sum()),
        "transactions": [_transaction_summary(row) for _, row in stream_transactions.iterrows()],
    }
    evidence = [
        make_evidence(first["frame_number"], first["timestamp"], first["time_relative"], f"First packet of TCP stream {stream_id}"),
        make_evidence(last["frame_number"], last["timestamp"], last["time_relative"], f"Last packet of TCP stream {stream_id}"),
    ]
    for _, row in stream_transactions.iterrows():
        evidence.extend(_transaction_evidence(capture, row))
    return {"result": result, "evidence": evidence}


# --- HTTP vs HTTPS visibility report (R35) --------------------------------------------

VISIBILITY_ITEMS: list[str] = [
    "IP addresses and ports",
    "Packet sizes and timings",
    "Server name",
    "TLS version",
    "HTTP method, URI, headers",
    "Form parameters and body",
]
ENCRYPTION_EXPLANATION = (
    "Encryption hides the content of the request and response, but addresses, ports, sizes, "
    "timing and the server name (SNI) remain observable and can reveal the nature of the activity."
)
TLS_VERSION_NAMES: dict[int, str] = {
    0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}
# Enough frames to verify each statement without flooding the table.
MAX_EVIDENCE_FRAMES_PER_CELL = 5


@dataclass
class VisibilityCell:
    """One cell of the visibility report: what is (or is not) visible, and the proof.

    In plain English: one statement ("Visible: ..." or "Not visible: ...") and the frame
    numbers that prove it.
    """

    text: str
    frames: list[int]


def _https_packets(capture: ParsedCapture) -> pd.DataFrame:
    """Packets classed as HTTPS: TCP port 443, or any frame carrying TLS records (Section 7.4).

    How it works: a packet counts as HTTPS when it is on TCP port 443 OR its frame is also
    in the TLS table (.isin() checks membership). fillna(False) treats packets without a
    port as "not on port 443".
    """
    packets = capture.packets
    on_https_port = packets["tcp_stream"].notna() & (
        (packets["src_port"] == config.HTTPS_PORT) | (packets["dst_port"] == config.HTTPS_PORT)
    )
    carries_tls = packets["frame_number"].isin(capture.tls_packets["frame_number"])
    return packets[on_https_port.fillna(False) | carries_tls]


def _http_packets_in_streams(capture: ParsedCapture) -> pd.DataFrame:
    """All packets of the TCP streams in which the HTTP dissector recognized HTTP.

    How it works: find the TCP streams that carry HTTP, then keep every packet of those
    streams, including handshake and ACK packets.
    """
    http_streams = capture.http_packets["tcp_stream"].dropna().unique()
    return capture.packets[capture.packets["tcp_stream"].isin(http_streams)]


def _first_frames(frames: pd.Series | list[int]) -> list[int]:
    """The first few frame numbers, as plain ints, for an evidence cell.

    In plain English: the first 5 frame numbers as plain ints, enough to prove a statement
    without a huge list.
    """
    return [int(frame) for frame in list(frames)[:MAX_EVIDENCE_FRAMES_PER_CELL]]


def _describe_connections(traffic: pd.DataFrame) -> VisibilityCell:
    """Summarize the client/server addresses and ports seen in some traffic.

    How it works: groupby("tcp_stream").first() takes the first packet of every stream. The
    number of rows is the number of connections, and the first one is shown as an example.
    """
    by_stream = traffic.dropna(subset=["tcp_stream"]).groupby("tcp_stream").first()
    if by_stream.empty:
        return VisibilityCell("No TCP connections", [])
    example = by_stream.iloc[0]
    example_text = f"{example['src_addr']}:{example['src_port']} → {example['dst_addr']}:{example['dst_port']}"
    return VisibilityCell(
        f"Visible: {len(by_stream)} connection(s), e.g. {example_text}",
        _first_frames(by_stream["frame_number"]),
    )


def _describe_sizes_and_timing(traffic: pd.DataFrame) -> VisibilityCell:
    """Packet count, bytes and time span of some traffic: never hidden by encryption.

    How it works: the number of packets, the sum of their sizes, and the latest time minus
    the earliest. Encryption never hides these.
    """
    duration = float(traffic["time_epoch"].max() - traffic["time_epoch"].min())
    return VisibilityCell(
        f"Visible: {len(traffic)} packets, {int(traffic['length'].sum()):,} bytes over {duration:.3f} s",
        [int(traffic["frame_number"].iloc[0]), int(traffic["frame_number"].iloc[-1])],
    )


def _negotiated_tls_versions(tls_packets: pd.DataFrame) -> pd.DataFrame:
    """The TLS version chosen in each Server Hello, with its frame number.

    TLS 1.3 servers still write 1.2 in the legacy version field and announce 1.3 in
    the supported_versions extension, so the extension takes priority.

    How it works: go over the TLS frames, keep only Server Hello messages (handshake type
    2), take the version (from supported_versions first) and turn the number into a name:
    0x0304 -> "TLS 1.3".
    """
    rows = []
    for _, packet in tls_packets.iterrows():
        if config.TLS_HANDSHAKE_TYPE_SERVER_HELLO not in packet["handshake_types"]:
            continue
        versions = packet["supported_versions"] or packet["handshake_versions"]
        if versions:
            rows.append({"frame": int(packet["frame_number"]),
                         "version": TLS_VERSION_NAMES.get(versions[0], hex(versions[0]))})
    return pd.DataFrame(rows, columns=["frame", "version"])


def _https_cells(capture: ParsedCapture) -> dict[str, VisibilityCell]:
    """The visibility report from the point of view of encrypted (HTTPS) traffic.

    How it works: builds every report item for the encrypted traffic:
    - connections, and sizes and timing (always visible);
    - the server name from the TLS SNI field (dict.fromkeys removes repeats but keeps the
      order);
    - the TLS version per handshake;
    - the HTTP content and form data, which are hidden inside TLS Application Data records
      (content type 23), so they are "Not visible".
    """
    traffic = _https_packets(capture)
    tls = capture.tls_packets
    cells = {
        "IP addresses and ports": _describe_connections(traffic),
        "Packet sizes and timings": _describe_sizes_and_timing(traffic),
    }

    with_sni = tls[tls["server_name"] != ""]
    if with_sni.empty:
        cells["Server name"] = VisibilityCell("No SNI observed (no TLS Client Hello in this capture)", [])
    else:
        names = list(dict.fromkeys(with_sni["server_name"]))  # unique, in order of appearance
        shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
        cells["Server name"] = VisibilityCell(f"Visible in TLS SNI: {shown}", _first_frames(with_sni["frame_number"]))

    versions = _negotiated_tls_versions(tls)
    if versions.empty:
        cells["TLS version"] = VisibilityCell("Not observed (no TLS Server Hello in this capture)", [])
    else:
        counts = versions["version"].value_counts()
        summary = ", ".join(f"{version} ({count} handshake{'s' if count > 1 else ''})" for version, count in counts.items())
        cells["TLS version"] = VisibilityCell(f"Visible: {summary}", _first_frames(versions["frame"]))

    application_data = tls[tls["record_content_types"].map(
        lambda types: config.TLS_CONTENT_TYPE_APPLICATION_DATA in types
    )]
    record_count = int(application_data["record_content_types"].map(
        lambda types: types.count(config.TLS_CONTENT_TYPE_APPLICATION_DATA)
    ).sum())
    hidden_frames = _first_frames(application_data["frame_number"])
    cells["HTTP method, URI, headers"] = VisibilityCell(
        f"Not visible (encrypted): {record_count} TLS Application Data records", hidden_frames,
    )
    cells["Form parameters and body"] = VisibilityCell("Not visible (encrypted)", hidden_frames)
    return cells


def _http_cells(capture: ParsedCapture) -> dict[str, VisibilityCell]:
    """The visibility report from the point of view of plain-text HTTP traffic.

    How it works: the same report items for plain HTTP. Here the server name comes from the
    Host header, and the method, URI, headers and parameters are all readable.
    requests.apply(function, axis=1) runs a function on every row.
    """
    http = capture.http_packets
    requests = http[http["is_request"]]
    traffic = _http_packets_in_streams(capture)
    cells = {
        "IP addresses and ports": _describe_connections(traffic),
        "Packet sizes and timings": _describe_sizes_and_timing(traffic),
        "TLS version": VisibilityCell("n/a (no TLS)", []),
    }

    with_host = requests[requests["host"] != ""]
    hosts = ", ".join(dict.fromkeys(with_host["host"])) or "no Host header"
    cells["Server name"] = VisibilityCell(f"Visible in Host header: {hosts}", _first_frames(with_host["frame_number"]))

    if requests.empty:
        cells["HTTP method, URI, headers"] = VisibilityCell("Only responses were captured", _first_frames(http["frame_number"]))
    else:
        example = requests.iloc[0]
        cells["HTTP method, URI, headers"] = VisibilityCell(
            f"Visible: {len(requests)} request(s), e.g. {example['method']} {example['uri']} "
            f"with {len(example['header_lines'])} header lines",
            [int(example["frame_number"])],
        )

    with_parameters = requests[requests.apply(lambda row: bool(extract_parameters(row)), axis=1)] if not requests.empty else requests
    with_body = http[http["body_size"] > 0]
    if not with_parameters.empty:
        example = with_parameters.iloc[0]
        first_parameter = extract_parameters(example)[0]
        cells["Form parameters and body"] = VisibilityCell(
            f"Visible: e.g. {first_parameter['Name']}={first_parameter['Value']} "
            f"({first_parameter['Location']})",
            [int(example["frame_number"])],
        )
    elif not with_body.empty:
        example = with_body.iloc[0]
        cells["Form parameters and body"] = VisibilityCell(
            f"Visible: no parameters were sent; the body ({int(example['body_size']):,} bytes, "
            f"{example['content_type'] or 'unknown type'}) is readable",
            [int(example["frame_number"])],
        )
    else:
        cells["Form parameters and body"] = VisibilityCell("No parameters or body in this capture", [])
    return cells


def build_visibility_report(capture: ParsedCapture) -> dict[str, VisibilityCell]:
    """What an observer of this capture can and cannot see, one cell per report item.

    Traffic recognized by the HTTP dissector is HTTP; traffic on TCP 443 or with TLS
    records is HTTPS. A capture with both shows both, labeled.

    In plain English: decide which kind of traffic the capture has (none, HTTP, HTTPS, or
    both) and build the matching cells. With both, each cell joins the HTTP and HTTPS
    statements and their frames.
    """
    has_http = not capture.http_packets.empty
    has_https = not _https_packets(capture).empty
    if not has_http and not has_https:
        return {item: VisibilityCell("No HTTP or HTTPS traffic in this capture", []) for item in VISIBILITY_ITEMS}
    if has_http and not has_https:
        return _http_cells(capture)
    if has_https and not has_http:
        return _https_cells(capture)

    http_cells, https_cells = _http_cells(capture), _https_cells(capture)
    return {
        item: VisibilityCell(
            f"HTTP: {http_cells[item].text}. HTTPS: {https_cells[item].text}",
            http_cells[item].frames + https_cells[item].frames,
        )
        for item in VISIBILITY_ITEMS
    }


def classify_capture(capture: ParsedCapture) -> str:
    """A one-word label for a capture's web traffic: HTTP, HTTPS, HTTP and HTTPS, or none.

    In plain English: the short label shown next to each capture's file name in the HTTP vs
    HTTPS tab.
    """
    has_http = not capture.http_packets.empty
    has_https = not _https_packets(capture).empty
    if has_http and has_https:
        return "HTTP and HTTPS"
    return "HTTP" if has_http else ("HTTPS" if has_https else "No HTTP or HTTPS")


def build_visibility_table(captures: list[ParsedCapture]) -> pd.DataFrame:
    """The comparison table: Item, Capture 1, [Capture 2], Evidence frames (Section 7.4).

    How it works: one row per report item and one column per capture, plus an "Evidence
    frames" column. With two captures every frame list says which capture it belongs to,
    because frame numbers restart at 1 in every file.
    """
    reports = [build_visibility_report(capture) for capture in captures]
    rows = []
    for item in VISIBILITY_ITEMS:
        row: dict[str, str] = {"Item": item}
        evidence_parts = []
        for position, report in enumerate(reports, start=1):
            cell = report[item]
            row[f"Capture {position}"] = cell.text
            if cell.frames:
                frames = ", ".join(str(frame) for frame in cell.frames)
                # Frame numbers restart in every file, so say which capture they belong to.
                evidence_parts.append(f"Capture {position}: {frames}" if len(reports) > 1 else frames)
        row["Evidence frames"] = "; ".join(evidence_parts) or "–"
        rows.append(row)
    return pd.DataFrame(rows)


def query_http_vs_https_visibility(
    capture: ParsedCapture, comparison_capture: ParsedCapture | None = None,
) -> dict[str, Any]:
    """The visibility report for the loaded capture(s), with evidence (AI tool).

    In plain English: the AI tool version of the HTTP vs HTTPS tab: the same table, the
    explanation, and an evidence item for every frame the table cites.
    """
    captures = [capture] + ([comparison_capture] if comparison_capture is not None else [])
    result: dict[str, Any] = {
        "captures": [
            {"label": f"Capture {position}", "file_name": item.file_name, "traffic": classify_capture(item)}
            for position, item in enumerate(captures, start=1)
        ],
        "report": build_visibility_table(captures).to_dict(orient="records"),
        "explanation": ENCRYPTION_EXPLANATION,
    }
    evidence = []
    for position, item in enumerate(captures, start=1):
        for report_item, cell in build_visibility_report(item).items():
            for frame in cell.frames:
                evidence.append(_packet_evidence(
                    item.packets, frame, f"Capture {position} ({item.file_name}): {report_item}",
                ))
    return {"result": result, "evidence": evidence}


# --- Public helpers reused by the Capture report (report.py) ---------------------------


def packet_evidence(packets: pd.DataFrame, frame_number: int, detail: str) -> dict[str, Any]:
    """Build an evidence item for any frame, with its timestamp from the packets table.

    Why public: report.py needs this helper too; a name without "_" marks it as meant for
    other modules.
    """
    return _packet_evidence(packets, frame_number, detail)


def build_https_visibility(capture: ParsedCapture) -> dict[str, VisibilityCell] | None:
    """The HTTPS side of the visibility report, or None when the capture has no HTTPS.

    This is the same logic the HTTP vs HTTPS tab uses, exposed so the Capture report
    can describe encrypted traffic without duplicating it.

    In plain English: lets the Capture report reuse the HTTPS part of the visibility logic
    instead of copying it.
    """
    if _https_packets(capture).empty:
        return None
    return _https_cells(capture)

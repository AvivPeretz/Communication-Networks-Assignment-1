"""Feature extraction for one flow (V2, Sections 12 and 13 of Assignment 2).

Input of every function: the packets of ONE flow, as returned by
`flows.get_flow_packets(packets, flow_id)`: a DataFrame sorted by time, one row per
packet. The columns used here are:
    frame_number    - Wireshark frame number
    time_epoch      - capture time in seconds (float)
    length          - frame size in bytes (the whole frame, headers included)
    direction       - +1 client -> server, -1 server -> client
    tcp_flags       - TCP flag bits (see config.TCP_FLAG_*), <NA> for UDP
    tcp_payload     - the application bytes of the packet (b"" if none)

Section 12 decisions (basic features):
    * Only the first 30 packets are used (config.FEATURE_WINDOW_PACKETS).
    * If a flow has fewer than 30 packets, the per-packet vectors (sizes, directions,
      IATs) are padded with 0 (config.PADDING_VALUE) up to length 30. 0 can never be
      a real direction (+1/-1) or a real frame size, so padding is easy to recognize.
      The real number of packets in the window is returned too ("window_packet_count").
    * Packet size = frame length (`length`).
    * The IAT of the first packet is 0 (there is no previous packet).
    * Counts, byte totals and the duration are computed on the same 30-packet window.

Section 13 decisions (extra features):
    * They are computed on the WHOLE flow, because they describe the conversation as a
      whole: how many requests it had, whether one was repeated, how it ended. Looking
      only at 30 packets would miss the end of a long connection.
    * The application features read our protocol: one JSON object per message, each
      message ending with "\\n" (see protocol.md of the Assignment 2 system). Our
      traffic is not encrypted, so the JSON is visible in the capture. For any other
      traffic (encrypted or a different protocol) no line parses as a JSON object, so
      those features are simply 0.

All functions return plain Python numbers, lists and dicts (not numpy types), so the
results can be shown in the UI and sent to the AI assistant as JSON.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

import pandas as pd

import config

# Dictionary keys used for "per direction" results.
CLIENT_TO_SERVER = "client_to_server"
SERVER_TO_CLIENT = "server_to_client"

# Number of decimals kept for times. The capture clock has microsecond precision;
# rounding removes meaningless float noise such as 0.00010013580322265625.
TIME_DECIMALS = 6

# Labels of the "connection end" feature (Section 13, feature 6).
END_REFUSED = "refused"
END_RESET = "reset"
END_CLOSED = "closed (FIN)"
END_OPEN = "open (no FIN/RST in capture)"
END_NOT_TCP = "not TCP"

# Short "what it describes / why it helps classification" text for each Section 13
# feature, shown in the Flows tab and given to the AI assistant.
EXTRA_FEATURE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "message_counts": (
        "Application messages",
        "JSON requests and responses each side sent (data-less packets are not counted). "
        "Separates one-shot connections from long interactive sessions.",
    ),
    "repeated_requests": (
        "Repeated requests",
        "Requests identical to an earlier one (same mode and expression/prompt). "
        "Repetitive traffic is typical of automated clients and benefits from caching.",
    ),
    "cache_hits": (
        "Cache hits",
        "Responses answered from the proxy's or the server's cache. "
        "Shows whether a proxy saved a trip to the server.",
    ),
    "error_responses": (
        "Error responses",
        "Responses with \"ok\": false and their error codes. "
        "Separates healthy flows from failing ones and shows the cause.",
    ),
    "direction_changes": (
        "Direction changes",
        "How often the sender switches between client and server. "
        "Request/response traffic switches often; downloads and streaming rarely. Works on encrypted traffic too.",
    ),
    "connection_end": (
        "Connection end",
        "How the connection ended: normal close (FIN), reset (RST), refused, or still open. "
        "Refused connections reveal a server that is down.",
    ),
}


# =========================================================================================
# Section 12: basic features
# =========================================================================================

# --- Helpers ------------------------------------------------------------------------------


def first_n_packets(flow_packets: pd.DataFrame, n: int = config.FEATURE_WINDOW_PACKETS) -> pd.DataFrame:
    """Return the first `n` packets of the flow (all of them if the flow is shorter).

    Example: a flow with 19 packets -> 19 rows; a flow with 50 packets -> 30 rows.

    Why: Section 12 says the basic features look only at the first 30 packets. This
    30-packet slice is called the "window" in the functions below.
    """
    # head(n) returns the first n rows, or every row when there are fewer than n.
    return flow_packets.head(n)


def pad_to_length(
    values: list, length: int = config.FEATURE_WINDOW_PACKETS, pad_value: int = config.PADDING_VALUE,
) -> list:
    """Return `values` extended with `pad_value` until it has exactly `length` items.

    Longer lists are cut to `length`, so the result always has the same size.
    Example: pad_to_length([56, 44], length=5) -> [56, 44, 0, 0, 0]

    How it works:
    1. missing = how many values are needed to reach 30 (negative if the list is longer).
    2. values[:length] keeps at most the first 30 values.
    3. [pad_value] * missing builds a list of that many zeros, and + glues the two lists
       together.
    Quiz tip: we pad with 0 because a real packet can never have size 0 or direction 0 (it
    is always +1 or -1), so padding is easy to tell apart from real data.
    """
    missing = length - len(values)
    # [0] * 3 == [0, 0, 0]; a negative count gives [], so nothing is added.
    return list(values[:length]) + [pad_value] * missing


def _split_by_direction(window: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """Return the window's packets split into the two directions.

    `window[condition]` keeps only the rows where the condition is True.

    In plain English: returns two smaller tables in a dict: the packets the client sent
    (direction == +1) and the packets the server sent (direction == -1). The per-direction
    totals use it.
    """
    return {
        CLIENT_TO_SERVER: window[window["direction"] == config.DIRECTION_CLIENT_TO_SERVER],
        SERVER_TO_CLIENT: window[window["direction"] == config.DIRECTION_SERVER_TO_CLIENT],
    }


# --- Per-packet vectors (length 30, padded) -------------------------------------------------


def packet_sizes(window: pd.DataFrame) -> list[int]:
    """Size in bytes of each packet in the window, padded to 30.

    Example (scenario 2, client <-> proxy): [56, 56, 44, 91, 44, 140, ...]

    How it works: take the `length` column of the window (the whole frame size, headers
    included, the same number as Wireshark's "Length" column), turn each value into a plain
    int, and pad the list to 30.
    """
    # window["length"] is one column; .tolist() turns it into a plain Python list.
    return pad_to_length([int(size) for size in window["length"].tolist()])


def packet_directions(window: pd.DataFrame) -> list[int]:
    """Direction of each packet in the window (+1 / -1), padded to 30 with 0.

    Example (scenario 2, client <-> proxy): [1, -1, 1, 1, -1, -1, ...]

    How it works: take the `direction` column of the window (+1 client -> server, -1 server
    -> client) as a list of ints and pad it to 30 with 0.
    """
    return pad_to_length([int(direction) for direction in window["direction"].tolist()])


def inter_arrival_times(window: pd.DataFrame) -> list[float]:
    """Seconds between each packet and the previous one (first packet = 0), padded to 30.

    Example: times [10.0, 10.5, 12.0] -> [0.0, 0.5, 1.5, 0, 0, ...]

    Each gap is rounded to 6 decimals (microseconds, the precision of the capture clock) and
    the list is padded to 30.
    Quiz tip: IAT means inter-arrival time. Small IATs mean a fast machine exchange; long
    gaps usually mean a human was typing the next request.
    """
    # .diff() subtracts the previous row from each row: [10.0, 10.5, 12.0] -> [NaN, 0.5, 1.5].
    # The first packet has no previous one, so its NaN becomes 0 with .fillna(0).
    gaps = window["time_epoch"].diff().fillna(0)
    return pad_to_length([round(float(gap), TIME_DECIMALS) for gap in gaps.tolist()])


# --- Totals -----------------------------------------------------------------------------------


def packets_per_direction(window: pd.DataFrame) -> dict[str, int]:
    """Number of packets in each direction.

    Returns: {"client_to_server": ..., "server_to_client": ...}

    How it works: split the window by direction; len(table) is the number of rows, which is
    the number of packets on that side.
    """
    return {direction: len(packets) for direction, packets in _split_by_direction(window).items()}


def bytes_per_direction(window: pd.DataFrame) -> dict[str, int]:
    """Total bytes (sum of frame lengths) in each direction.

    Returns: {"client_to_server": ..., "server_to_client": ...}

    How it works: split the window by direction and add up the `length` column of each part.
    """
    # .sum() returns a numpy number; int(...) makes it a plain Python int.
    return {
        direction: int(packets["length"].sum())
        for direction, packets in _split_by_direction(window).items()
    }


def flow_duration(window: pd.DataFrame) -> float:
    """Seconds from the first to the last packet of the window (0.0 for a single packet).

    How it works: the time of the last packet in the window minus the time of the first one.
    With only one packet, both are the same packet, so the result is 0.
    """
    # .iloc[0] / .iloc[-1] take the first / last value by position.
    times = window["time_epoch"]
    return round(float(times.iloc[-1] - times.iloc[0]), TIME_DECIMALS)


# --- Everything together ------------------------------------------------------------------------


def basic_features(flow_packets: pd.DataFrame) -> dict[str, Any]:
    """Compute all Section 12 features of one flow, on its first 30 packets.

    How it works:
    1. Cut the window (the first 30 packets) once.
    2. Call every Section 12 function on that same window and put the results in one dict.
    3. window_packet_count is the number of REAL packets (for example 19), so the reader
       knows that positions 20-30 are padding.
    This dict is what the Flows tab shows and what the AI tool get_flow_features returns.
    """
    window = first_n_packets(flow_packets)
    return {
        "window_packet_count": len(window),
        "packet_sizes": packet_sizes(window),
        "packet_directions": packet_directions(window),
        "inter_arrival_times": inter_arrival_times(window),
        "packets_per_direction": packets_per_direction(window),
        "bytes_per_direction": bytes_per_direction(window),
        "duration_s": flow_duration(window),
    }


# =========================================================================================
# Section 13: extra features (computed on the whole flow)
# =========================================================================================

# --- Reading the application messages --------------------------------------------------------


def application_messages(flow_packets: pd.DataFrame, direction: int) -> list[dict[str, Any]]:
    """Return the JSON messages one side sent, in order, as Python dicts.

    How: join the payload bytes of every packet in this direction (TCP is a byte
    stream, so one message could be split over several packets), split the bytes at
    "\\n", and parse every complete line as JSON. A line that is not a JSON object is
    skipped, so non-JSON traffic gives an empty list. The part after the last "\\n" is
    an incomplete message (the capture ended mid-message) and is ignored.

    Example: if one packet carries two JSON lines, both are found. If one JSON message is
    split over two packets, joining the bytes first puts it back together.
    json.loads() is inside try/except, because background traffic is not JSON: those lines
    are skipped instead of crashing the program.
    """
    sent = flow_packets[flow_packets["direction"] == direction]
    stream = b"".join(sent["tcp_payload"].tolist())
    complete_lines = stream.split(b"\n")[:-1]

    messages: list[dict[str, Any]] = []
    for line in complete_lines:
        try:
            message = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(message, dict):
            messages.append(message)
    return messages


def _requests(flow_packets: pd.DataFrame) -> list[dict[str, Any]]:
    """The client's messages (requests).

    In plain English: requests are the JSON messages sent in the +1 direction (client ->
    server).
    """
    return application_messages(flow_packets, config.DIRECTION_CLIENT_TO_SERVER)


def _responses(flow_packets: pd.DataFrame) -> list[dict[str, Any]]:
    """The server's messages (responses).

    In plain English: responses are the JSON messages sent in the -1 direction (server ->
    client).
    """
    return application_messages(flow_packets, config.DIRECTION_SERVER_TO_CLIENT)


# --- Feature 1: number of application messages per direction -------------------------------------


def message_counts(flow_packets: pd.DataFrame) -> dict[str, int]:
    """Number of JSON messages each side sent (requests and responses).

    Unlike packet counts, this ignores handshake, ACK and FIN packets that carry no data.

    How it works: len() of the list of requests and of the list of responses.
    Example (scenario 2): the client <-> proxy flow has 3 requests; each proxy <-> server
    flow has exactly 1.
    """
    return {
        CLIENT_TO_SERVER: len(_requests(flow_packets)),
        SERVER_TO_CLIENT: len(_responses(flow_packets)),
    }


# --- Feature 2: repeated identical requests ---------------------------------------------------------


def request_key(request: dict[str, Any]) -> tuple[str, str]:
    """The identity of a request, the same way the proxy's cache defines it.

    Key = (mode, stripped expression or prompt). Options are not part of the key.

    How it works:
    1. Take the mode ("calc" or "gpt").
    2. If the data part has "expr" or "prompt", take that text and .strip() the spaces at
       both ends, so " 2+2 " and "2+2" count as the same request.
    3. Otherwise, json.dumps(..., sort_keys=True) turns the whole data dict into text with
       the keys in a fixed order, so two equal dicts always give the same text.
    The result is a tuple such as ("calc", "sqrt(16)"). Tuples can be dict keys, which
    repeated_requests() needs.
    """
    mode = str(request.get("mode", ""))
    data = request.get("data", {})
    if isinstance(data, dict) and ("expr" in data or "prompt" in data):
        text = str(data.get("expr", data.get("prompt", ""))).strip()
    else:
        # Unknown request shape: compare the whole data part.
        text = json.dumps(data, sort_keys=True)
    return mode, text


def repeated_requests(flow_packets: pd.DataFrame) -> int:
    """How many requests were exact repeats of an earlier request in the same flow.

    Example: sqrt(16), sqrt(16), 2*5 -> 1 repeat.

    Worked example: keys {(calc, sqrt(16)): 2, (calc, 2*5): 1} -> (2 - 1) + (1 - 1) = 1
    repeat.
    """
    # Counter counts how many times each key appears: {key_a: 2, key_b: 1}.
    key_counts = Counter(request_key(request) for request in _requests(flow_packets))
    # Every appearance after the first one is a repeat.
    return sum(count - 1 for count in key_counts.values())


# --- Feature 3: cache hits ---------------------------------------------------------------------------


def cache_hits(flow_packets: pd.DataFrame) -> dict[str, int]:
    """How many responses were answered from a cache, per cache.

    proxy_cache_hits:  responses with meta.proxy_cache == true (the proxy answered).
    server_cache_hits: responses with meta.from_cache == true (the server answered
                       from its own cache).

    How it works:
    1. Go over every response and read its "meta" part (a dict inside the JSON).
    2. meta.proxy_cache is true: the proxy answered from its cache, so add 1 to proxy_hits.
    3. meta.from_cache is true: the server answered from its own cache, so add 1 to
       server_hits.
    "is True" accepts only a real JSON true, not the text "true". The isinstance() check
    skips a broken "meta" instead of crashing.
    """
    proxy_hits = 0
    server_hits = 0
    for response in _responses(flow_packets):
        meta = response.get("meta", {})
        if not isinstance(meta, dict):
            continue
        if meta.get("proxy_cache") is True:
            proxy_hits += 1
        if meta.get("from_cache") is True:
            server_hits += 1
    return {"proxy_cache_hits": proxy_hits, "server_cache_hits": server_hits}


# --- Feature 4: error responses -------------------------------------------------------------------


def error_responses(flow_packets: pd.DataFrame) -> dict[str, Any]:
    """How many responses were errors ("ok": false), and how often each error code appeared.

    Example (scenario 3): {"error_count": 1, "error_codes": {"SERVER_UNAVAILABLE": 1}}

    How it works:
    1. Go over every response. "ok": false means it is an error.
    2. Read its error code (or "UNKNOWN" if there is none) and count it. Counter() is a dict
       that counts: codes["X"] += 1 adds one to X's count.
    3. error_count is the total of all the counts.
    """
    codes: Counter[str] = Counter()
    for response in _responses(flow_packets):
        if response.get("ok") is False:
            error = response.get("error", {})
            code = error.get("code", "UNKNOWN") if isinstance(error, dict) else "UNKNOWN"
            codes[str(code)] += 1
    return {"error_count": sum(codes.values()), "error_codes": dict(codes)}


# --- Feature 5: direction changes ---------------------------------------------------------------------


def direction_changes(flow_packets: pd.DataFrame) -> int:
    """How many times the sender switches between client and server, packet by packet.

    Example: directions [1, -1, 1, 1, -1] -> 3 changes.

    Worked example: directions [1, -1, 1, 1, -1], previous [NaN, 1, -1, 1, 1], changed [F,
    T, T, F, T], so 3 changes.
    """
    directions = flow_packets["direction"]
    # .shift() moves the column down one row, so each row is compared with the previous
    # one. The first row has no previous packet (NaN) and is not counted as a change.
    previous = directions.shift()
    changed = (directions != previous) & previous.notna()
    return int(changed.sum())  # True counts as 1, False as 0


# --- Feature 6: how the connection ended -----------------------------------------------------------


def connection_end(flow_packets: pd.DataFrame) -> str:
    """Describe how the connection ended, from the TCP flags of the whole flow.

    refused - the client's SYN was answered with RST and no SYN-ACK (nobody listening)
    reset   - the connection was set up but ended with RST
    closed (FIN) - a normal close with FIN
    open    - no FIN or RST in the capture (still open when the recording stopped)
    not TCP - UDP flows have no connection to end

    How it works:
    1. If no packet has TCP flags (all missing), it is a UDP flow, so "not TCP".
    2. Build True/False columns for SYN, ACK, RST and FIN. .any() means "at least one packet
       has it".
    3. Check in this order: refused (an RST, a SYN, but never a SYN-ACK, so the server never
       accepted), then reset (any other RST), then closed (a FIN), else open.
    Quiz tip: the order matters. A refused connection also has an RST, so "refused" must be
    tested before "reset".
    """
    if flow_packets["tcp_flags"].isna().all():
        return END_NOT_TCP

    flags = flow_packets["tcp_flags"].fillna(0).astype(int)
    # (flags & BIT) != 0 is True for packets that have that flag set.
    has_syn = (flags & config.TCP_FLAG_SYN) != 0
    has_ack = (flags & config.TCP_FLAG_ACK) != 0
    has_rst = ((flags & config.TCP_FLAG_RST) != 0).any()
    has_fin = ((flags & config.TCP_FLAG_FIN) != 0).any()
    has_syn_ack = (has_syn & has_ack).any()

    if has_rst and has_syn.any() and not has_syn_ack:
        return END_REFUSED
    if has_rst:
        return END_RESET
    if has_fin:
        return END_CLOSED
    return END_OPEN


# --- Everything together ------------------------------------------------------------------------------


def extra_features(flow_packets: pd.DataFrame) -> dict[str, Any]:
    """Compute all Section 13 features of one flow, on the whole flow.

    How it works: call the six Section 13 functions on the WHOLE flow (not the 30-packet
    window) and return them in one dict.
    Why the whole flow: these features describe the full conversation; for example, the end
    of a long connection is never inside its first 30 packets.
    """
    return {
        "message_counts": message_counts(flow_packets),
        "repeated_requests": repeated_requests(flow_packets),
        "cache_hits": cache_hits(flow_packets),
        "error_responses": error_responses(flow_packets),
        "direction_changes": direction_changes(flow_packets),
        "connection_end": connection_end(flow_packets),
    }


# --- Try it yourself ----------------------------------------------------------------------------------
# Run from pcap-dashboard/:  .venv/bin/python features.py
# It prints the features of the client <-> proxy flow of scenario 2.

if __name__ == "__main__":
    import flows
    import pcap_parser

    capture = pcap_parser.parse_capture("captures/scenario2_server_proxy.pcapng", "scenario2")
    flow = flows.get_flow_packets(capture.packets, "TCP-6")
    print(flow[["frame_number", "time_epoch", "length", "direction"]].to_string())
    print()
    for name, value in {**basic_features(flow), **extra_features(flow)}.items():
        print(f"{name}: {value}")

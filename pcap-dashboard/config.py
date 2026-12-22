"""Project-wide constants: tshark locations and fields, display limits, and AI settings.

Keeping these values in one place means the parser, the analysis code and the UI
cannot drift apart (for example, two modules using different truncation limits).
"""

from __future__ import annotations

# --- tshark discovery (Section 3.1) -------------------------------------------------

# Environment variable the user can set when tshark is installed somewhere unusual.
TSHARK_ENV_VAR = "TSHARK_PATH"

# Fallback locations checked after TSHARK_PATH and the shell PATH, in this order.
TSHARK_FALLBACK_PATHS: tuple[str, ...] = (
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/opt/homebrew/bin/tshark",
    "/usr/local/bin/tshark",
)

# Every tshark call is bounded so that a huge or malformed file cannot hang the UI.
TSHARK_TIMEOUT_SECONDS = 120

# These are Wireshark's defaults; we pass them explicitly so the frame in which
# HTTP is reassembled is guaranteed to be the same frame Wireshark shows.
TSHARK_REASSEMBLY_PREFS: list[str] = [
    "-o", "tcp.desegment_tcp_streams:TRUE",
    "-o", "http.desegment_headers:TRUE",
    "-o", "http.desegment_body:TRUE",
]

# --- Field lists for the three tshark passes (Section 5) -----------------------------
# All names below were checked against `tshark -G fields` on TShark 4.6.9.

PACKET_FIELDS: list[str] = [
    "frame.number", "frame.time_epoch", "frame.time_relative", "frame.len",
    "frame.protocols", "_ws.col.protocol",
    "eth.src", "eth.dst",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.stream", "udp.stream",
    # V2 (flow analysis): TCP flags show the handshake (SYN) and the teardown
    # (FIN / RST); tcp.len and tcp.payload give the application data that the
    # segment carries, without the link, IP and TCP headers.
    "tcp.flags", "tcp.len", "tcp.payload",
    # V3 (transport protocol): the Assignment 3 protocol runs over UDP, so the UDP
    # payload carries its packets. udp.length is the UDP header (8 bytes) plus the
    # payload, as declared in the header.
    "udp.length", "udp.payload",
]

# --- V2: TCP flag bits (values of the `tcp.flags` field) -------------------------------
# A packet has a flag when (tcp_flags & FLAG) != 0. For example 0x0012 = SYN + ACK.

TCP_FLAG_FIN = 0x01
TCP_FLAG_SYN = 0x02
TCP_FLAG_RST = 0x04
TCP_FLAG_PSH = 0x08
TCP_FLAG_ACK = 0x10

# --- V2: flow analysis -----------------------------------------------------------------

# Ports of our Assignment 2 system: the proxy listens on 5554 and the server on 5555.
# The Flows tab uses them to hide the unrelated traffic that loopback captures contain.
SYSTEM_PORTS: frozenset[int] = frozenset({5554, 5555})

# Direction labels for the per-packet direction feature (Section 12 of Assignment 2).
DIRECTION_CLIENT_TO_SERVER = 1
DIRECTION_SERVER_TO_CLIENT = -1

# Section 12: features look at the first N packets of a flow. Shorter flows are padded
# with PADDING_VALUE so every flow gives vectors of the same length.
FEATURE_WINDOW_PACKETS = 30
PADDING_VALUE = 0

# --- V3: transport protocol (Assignment 3, Part 2) ---------------------------------------

# Size of the UDP header. udp.length counts the header too, so the payload is
# udp.length - 8 bytes.
UDP_HEADER_BYTES = 8

# Packet format of the Assignment 3 protocol, from its protocol.md (section 1) and
# rdt/packet.py: every packet is one JSON object in one UDP datagram.
PROTOCOL_TYPE_SYN = "SYN"            # client -> server, handshake step 1
PROTOCOL_TYPE_SYN_ACK = "SYN-ACK"    # server -> client, handshake step 2
PROTOCOL_TYPE_ACK = "ACK"            # client -> server, handshake step 3 (not a data ACK)
PROTOCOL_TYPE_DATA = "DATA"          # client -> server, one segment of the file
PROTOCOL_TYPE_DATA_ACK = "DATA-ACK"  # server -> client, cumulative acknowledgement of DATA
PROTOCOL_TYPE_FIN = "FIN"            # client -> server, end of transfer
PROTOCOL_TYPE_FIN_ACK = "FIN-ACK"    # server -> client, file saved

# The fields every packet carries, and the extra fields of each type (protocol.md 1.1, 1.2).
PROTOCOL_COMMON_FIELDS: tuple[str, ...] = ("type", "seq", "ack", "size", "payload")
PROTOCOL_EXTRA_FIELDS: dict[str, frozenset[str]] = {
    PROTOCOL_TYPE_SYN: frozenset({"window", "timeout", "file_name"}),
    PROTOCOL_TYPE_SYN_ACK: frozenset({"max_msg_size", "limit_from_seq", "rwnd", "dynamic"}),
    PROTOCOL_TYPE_ACK: frozenset(),
    PROTOCOL_TYPE_DATA: frozenset(),
    PROTOCOL_TYPE_DATA_ACK: frozenset({"max_msg_size", "limit_from_seq", "rwnd"}),
    PROTOCOL_TYPE_FIN: frozenset({"total_segments", "total_bytes", "sha256"}),
    PROTOCOL_TYPE_FIN_ACK: frozenset({"ok", "received_bytes"}),
}

# Types only the client sends. Used to find the client when the capture misses the SYN.
PROTOCOL_CLIENT_TYPES: frozenset[str] = frozenset({
    PROTOCOL_TYPE_SYN, PROTOCOL_TYPE_ACK, PROTOCOL_TYPE_DATA, PROTOCOL_TYPE_FIN,
})

# "No number": the value of seq / ack when a type has none, and the ACK value before
# segment 0 has arrived (protocol.md, D-03). Segments are numbered from 0.
PROTOCOL_NO_NUMBER = -1
PROTOCOL_FIRST_SEQ = 0

# Log format of the Assignment 3 programs (its protocol.md, section 4, and rdt/logger.py):
# JSON Lines, every line starts with "ts" (epoch seconds), "role" and "event".
LOG_FIELD_TIME = "ts"
LOG_FIELD_ROLE = "role"
LOG_FIELD_EVENT = "event"
# Packet fields that "<TYPE>_SENT" events copy from the packet header (rdt/packet.describe).
LOG_FIELD_TYPE = "type"
LOG_FIELD_SEQ = "seq"
LOG_FIELD_ACK = "ack"
LOG_FIELD_ATTEMPT = "attempt"
LOG_FIELD_REASON = "reason"
# Words in a logged retransmission reason that mean "fast retransmit after three
# duplicate ACKs" (the client logs reason "fast_retransmit"). Such a retransmission does
# not answer a timeout (transport_checks.py, check C).
LOG_FAST_RETRANSMIT_REASON_WORDS: tuple[str, ...] = ("fast", "dup")
# The client event that ends its run when it gives up (a retry limit was reached).
LOG_EVENT_TRANSFER_FAILED = "TRANSFER_FAILED"
# Logged by the client with every DATA transmission (Assignment 3 client.py, _transmit):
# the segments in flight, counted AFTER this segment was added, and the window allowed
# at that moment, min(window_size, rwnd, congestion window).
LOG_FIELD_IN_FLIGHT = "in_flight"
LOG_FIELD_ALLOWED_WINDOW = "allowed_window"
# Every transmitted packet is logged as "<TYPE>_SENT", e.g. "DATA_SENT", "DATA-ACK_SENT".
# Control packets also copy the packet's "type" field; DATA_SENT does not, so the type is
# read from the event name.
LOG_SENT_SUFFIX = "_SENT"

# Marks shown in the message table (Section 14 of Assignment 3). The UI filters by them.
MARK_RETRANSMISSION = "retransmission"        # the client sent this sequence number again
MARK_DUPLICATE = "duplicate message"          # the server received a number it already had
MARK_DUPLICATE_ACK = "duplicate ACK"          # repeats the current highest ACK number
MARK_OLD_ACK = "old ACK"                      # lower than the highest ACK number already sent
MARK_GAP_OPENED = "gap opened"                # arrived while earlier numbers were missing
MARK_GAP_CLOSED = "gap closed"                # delivered the last missing number of a gap
MARK_DROPPED = "dropped by emulation"         # log only: never sent, so no frame
MARK_TIMEOUT = "timeout"                      # log only: the retransmission timer expired
MARK_NOT_CAPTURED = "sent in log, not in capture"
MARK_NO_LOG_EVENT = "no sent event in log"
MARK_UNDECODABLE = "undecodable"

# A log "sent" event and its frame are written within microseconds of each other on
# the same machine. A link whose times differ by more than this is reported as
# "time does not confirm the match".
LOG_MATCH_TOLERANCE_S = 0.5
# Log events more than this far outside a connection's first and last frame are not
# considered part of that connection (a log from another run, or another connection).
LOG_CONNECTION_MARGIN_S = 30.0

HTTP_FIELDS: list[str] = [
    "frame.number", "frame.time_epoch", "frame.time_relative",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream",
    "tcp.segment", "tcp.segment.count",
    "http.request", "http.response",
    "http.request.method", "http.request.uri", "http.request.full_uri", "http.request.version",
    "http.host", "http.user_agent", "http.request.line",
    "http.response.code", "http.response.phrase", "http.response.version", "http.response.line",
    "http.server", "http.content_type", "http.content_length_header",
    "http.time", "http.response_in", "http.request_in",
    "urlencoded-form.key", "urlencoded-form.value",
    "http.file_data",
]

# HTTP fields that can legitimately occur several times in one frame, so they are
# kept as lists instead of being reduced to their first value (Section 5.2).
HTTP_MULTI_VALUE_FIELDS: frozenset[str] = frozenset({
    "http.request.line", "http.response.line", "tcp.segment",
    "urlencoded-form.key", "urlencoded-form.value",
})

TLS_FIELDS: list[str] = [
    "frame.number", "frame.time_epoch", "frame.len",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "tcp.stream",
    "tls.handshake.type", "tls.handshake.extensions_server_name",
    "tls.handshake.version", "tls.handshake.extensions.supported_version",
    "tls.record.content_type", "tls.record.length",
]

# TLS fields that repeat when one frame carries several TLS records or handshakes.
TLS_MULTI_VALUE_FIELDS: frozenset[str] = frozenset({
    "tls.handshake.type", "tls.handshake.version",
    "tls.handshake.extensions.supported_version",
    "tls.record.content_type", "tls.record.length",
})

# Payload-like tokens skipped when `_ws.col.protocol` is unavailable and the protocol
# has to be derived from the last token of `frame.protocols` (Section 5.1).
IGNORED_PROTOCOL_TOKENS: frozenset[str] = frozenset({
    "data", "media", "urlencoded-form", "data-text-lines", "xml", "json",
})
IGNORED_PROTOCOL_PREFIXES: tuple[str, ...] = ("image-",)

# --- Display limits -------------------------------------------------------------------

BODY_PREVIEW_MAX_CHARS = 4096
TOP_N_ENDPOINTS = 10
TOP_N_CONVERSATIONS = 10
TOP_N_PROTOCOLS_IN_BAR_CHART = 10
TOP_N_PROTOCOLS_IN_TIMELINE = 5
TIMESTAMP_DISPLAY_FORMAT = "%Y-%m-%d %H:%M:%S.%f"

# --- Charts (Section 9.2): one restrained categorical palette for every chart ---------

PLOTLY_TEMPLATE = "simple_white"
CHART_PALETTE: list[str] = [
    "#1F4E79",  # deep blue
    "#2E8B57",  # sea green
    "#C0504D",  # muted red
    "#E1A33B",  # ochre
    "#7A5C99",  # muted purple
    "#8C8C8C",  # gray, reserved for "Other"
]

# --- HTTP vs HTTPS (Section 7.4) ------------------------------------------------------

HTTPS_PORT = 443
TLS_CONTENT_TYPE_APPLICATION_DATA = 23
TLS_HANDSHAKE_TYPE_CLIENT_HELLO = 1
TLS_HANDSHAKE_TYPE_SERVER_HELLO = 2

# --- AI assistant (Section 8) ---------------------------------------------------------

GROQ_API_KEY_ENV_VAR = "GROQ_API_KEY"
GROQ_MODEL_ENV_VAR = "GROQ_MODEL"
DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
FALLBACK_GROQ_MODEL = "llama-3.3-70b-versatile"
MAX_TOOL_ROUNDS = 5

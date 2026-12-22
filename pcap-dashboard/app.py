"""Streamlit entry point for the PCAP Dashboard (UI only, no parsing logic).

This module only arranges widgets. Parsing lives in pcap_parser.py, every number
comes from analysis.py (V2 flow numbers: flows.py and features.py; V3 transport
protocol: transport_decoder.py, transport_log.py, transport_flow.py and
transport_checks.py), and the AI lives in ai_assistant.py.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
from datetime import datetime

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import ai_assistant
import analysis
import config
import features
import flows
import pcap_parser
import report
import transport_checks
import transport_decoder
import transport_flow
import transport_log
from pcap_parser import CaptureParseError, ParsedCapture
from transport_model import CheckResult, Connection, Evidence, LogEvent, MessageRow
from streamlit.runtime.uploaded_file_manager import UploadedFile

logger = logging.getLogger("pcap_dashboard")
logging.basicConfig(level=logging.INFO)

CAPTURE_FILE_TYPES = ["pcap", "pcapng", "cap"]

# The single custom CSS block allowed by Section 9.2: hide the Streamlit footer and
# tighten the top padding. Nothing else is restyled.
PAGE_CSS = """
<style>
footer {visibility: hidden;}
.block-container {padding-top: 2.5rem; padding-bottom: 3rem;}
</style>
"""


# --- Startup and loading ----------------------------------------------------------------


@st.cache_resource
def detect_parser() -> tuple[str | None, str | None]:
    """Find tshark and its version once per server process, and log the result.

    Background: Streamlit re-runs this whole file from the top every time the user clicks
    something.
    @st.cache_resource makes this function run only ONCE per server process, so tshark is
    not searched for again on every click.
    """
    tshark_path = pcap_parser.find_tshark()
    if tshark_path is None:
        logger.warning("tshark was not found.")
        return None, None
    version_label = pcap_parser.get_tshark_version(tshark_path)
    logger.info("Using %s at %s", version_label, tshark_path)
    return tshark_path, version_label


def store_upload(uploaded_file: UploadedFile) -> tuple[str, str]:
    """Write an uploaded file to a temporary file once and return (path, sha256).

    tshark needs a real file on disk. The path is remembered per SHA-256 so that
    Streamlit's frequent reruns do not keep writing new temporary files.

    How it works:
    1. Read the uploaded bytes and compute their SHA-256 hash, a fingerprint of the content.
    2. st.session_state is memory that survives the re-runs. It remembers the temporary file
       written for each fingerprint.
    3. Only if there is no file yet for this fingerprint, write one with
       tempfile.NamedTemporaryFile.
    """
    file_bytes = uploaded_file.getvalue()
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    saved_paths: dict[str, str] = st.session_state.setdefault("saved_capture_paths", {})
    if sha256 not in saved_paths or not os.path.exists(saved_paths[sha256]):
        suffix = os.path.splitext(uploaded_file.name)[1] or ".pcapng"
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as temporary_file:
            temporary_file.write(file_bytes)
            saved_paths[sha256] = temporary_file.name
    return saved_paths[sha256], sha256


@st.cache_data(show_spinner=False, max_entries=8)
def load_capture(sha256: str, file_name: str, _file_path: str, _tshark_path: str) -> ParsedCapture:
    """Parse a capture once per file content (the cache key is its SHA-256).

    Arguments starting with "_" are excluded from Streamlit's cache key: the temporary
    path changes between sessions, but the content (and therefore the result) does not.

    How it works: @st.cache_data remembers the result for each set of arguments. The same
    file content (same SHA-256) is parsed by tshark only once, even across re-runs.
    """
    return pcap_parser.parse_capture(_file_path, file_name, _tshark_path)


def show_notice(message: str) -> None:
    """Show a plain-text notice (no colored alert boxes, per the visual constraints).

    In plain English: messages are shown as normal text, without colored boxes.
    """
    st.markdown(message)


def reset_state_for_new_file(sha256: str) -> None:
    """Clear the AI conversation and selections when a different file is loaded.

    How it works: when the SHA-256 differs from the active file's, a new file was uploaded,
    so the chat history is emptied.
    """
    if st.session_state.get("active_sha256") != sha256:
        st.session_state["active_sha256"] = sha256
        st.session_state["chat_history"] = []


# --- Overview tab (R24-R26) -------------------------------------------------------------


def build_traffic_chart(traffic: pd.DataFrame) -> go.Figure:
    """Stacked area chart of bytes over time, one series per protocol plus "Other".

    How it works: give each protocol a color from the palette, in order, with gray for
    "Other". px.area draws a stacked area chart: Time on the x axis, Bytes on the y axis,
    one color per protocol.
    """
    protocol_names = [name for name in traffic["Protocol"].unique() if name != "Other"]
    color_map = {name: config.CHART_PALETTE[index] for index, name in enumerate(protocol_names)}
    color_map["Other"] = config.CHART_PALETTE[-1]
    figure = px.area(
        traffic, x="Time", y="Bytes", color="Protocol",
        color_discrete_map=color_map, template=config.PLOTLY_TEMPLATE,
    )
    figure.update_layout(margin={"l": 0, "r": 0, "t": 10, "b": 0}, legend_title_text="Protocol")
    return figure


def build_protocol_chart(protocols: pd.DataFrame) -> go.Figure:
    """Horizontal bar chart of packet counts for the ten most common protocols.

    How it works: px.bar with orientation="h" draws horizontal bars. categoryorder="total
    ascending" puts the biggest bar at the top.
    """
    top_protocols = protocols.head(config.TOP_N_PROTOCOLS_IN_BAR_CHART)
    figure = px.bar(
        top_protocols, x="Packets", y="Protocol", orientation="h",
        template=config.PLOTLY_TEMPLATE, color_discrete_sequence=config.CHART_PALETTE,
    )
    # Largest bar on top, as people read a ranking from the top down.
    figure.update_yaxes(categoryorder="total ascending")
    figure.update_layout(margin={"l": 0, "r": 0, "t": 10, "b": 0})
    return figure


def render_overview_tab(capture: ParsedCapture) -> None:
    """Metrics, endpoint/protocol/conversation tables and the two charts.

    How it works: st.columns() puts the metric cards side by side; then the endpoints and
    protocols tables, the conversations table, and the two charts. Every number comes from
    analysis.py.
    """
    summary = analysis.compute_capture_summary(capture)
    if summary.packet_count == 0:
        show_notice("This capture is valid but contains no packets.")

    # A full "YYYY-MM-DD HH:MM:SS.ffffff" value is too wide for a metric card, so the
    # card shows the clock time with the date in its label, and the caption below
    # repeats both timestamps in full.
    start_text = analysis.format_timestamp(summary.start_time)
    end_text = analysis.format_timestamp(summary.end_time)
    metric_columns = st.columns([1, 2, 2, 1])
    metric_columns[0].metric("Packets", f"{summary.packet_count:,}")
    metric_columns[1].metric(f"Start time, {start_text[:10]}" if start_text else "Start time", start_text[11:] or "–")
    metric_columns[2].metric(f"End time, {end_text[:10]}" if end_text else "End time", end_text[11:] or "–")
    metric_columns[3].metric("Duration", f"{summary.duration_s:.3f} s")
    if start_text:
        st.caption(
            f"From {start_text} to {end_text} (this computer's local time) · "
            f"{summary.total_bytes:,} bytes in total."
        )

    endpoints_column, protocols_column = st.columns(2)
    with endpoints_column:
        st.subheader("Top endpoints")
        st.dataframe(analysis.compute_top_endpoints(capture.packets), hide_index=True, width="stretch")
    protocols = analysis.compute_protocol_counts(capture.packets)
    with protocols_column:
        st.subheader("Protocols")
        st.dataframe(
            protocols, hide_index=True, width="stretch",
            column_config={"% of packets": st.column_config.NumberColumn(format="%.1f%%")},
        )

    st.subheader("Top conversations")
    st.dataframe(analysis.compute_top_conversations(capture.packets), hide_index=True, width="stretch")

    if summary.packet_count == 0:
        return
    traffic, bucket_size = analysis.compute_traffic_over_time(capture.packets)
    st.subheader("Traffic over time")
    st.caption(f"Bytes per {bucket_size:g} s interval, by protocol.")
    st.plotly_chart(build_traffic_chart(traffic), width="stretch", theme=None)

    st.subheader("Protocol distribution")
    st.caption("Packets per protocol, ten most common.")
    st.plotly_chart(build_protocol_chart(protocols), width="stretch", theme=None)


# --- HTTP transactions tab (R27-R29) ----------------------------------------------------

def render_transactions_tab(
    capture: ParsedCapture, transactions: pd.DataFrame, file_path: str, tshark_path: str, sha256: str,
) -> None:
    """Summary line, selectable transaction table, and details of the selected row.

    How it works:
    1. Show the counts line, and a notice if any pairing differs from Wireshark.
    2. st.dataframe(..., on_select="rerun", selection_mode="single-row") makes the rows
       clickable. A click re-runs the script, and selection_event.selection.rows gives the
       clicked row's position.
    3. Show the details of that row.
    """
    if transactions.empty:
        st.markdown(analysis.NO_HTTP_MESSAGE)
        return

    outcome_counts = analysis.count_transaction_outcomes(transactions)
    st.markdown(
        f"{outcome_counts['transactions']} transactions · "
        f"{outcome_counts['without_response']} requests without response · "
        f"{outcome_counts['orphan_responses']} orphan responses"
    )
    if outcome_counts["wireshark_mismatches"]:
        # Section 6.4: a disagreement with Wireshark must be visible, never hidden.
        show_notice(
            f"**{outcome_counts['wireshark_mismatches']} transaction(s) pair differently from "
            "Wireshark** (\"Matches Wireshark\" is \"No\"). Check those rows before relying on them."
        )
    else:
        # The table is wide, so the cross-check result is also stated here in words.
        st.caption("Matches Wireshark: every transaction is paired exactly as Wireshark pairs it.")

    selection_event = st.dataframe(
        analysis.build_transaction_table(transactions),
        hide_index=True, width="stretch",
        on_select="rerun", selection_mode="single-row",
        # Keying by file means a newly uploaded capture starts with no selection.
        key=f"transaction_table_{sha256}",
        # Narrow numeric columns so all 14 columns, including "Matches Wireshark",
        # fit without horizontal scrolling.
        column_config={
            "ID": st.column_config.NumberColumn(width="small"),
            "Stream": st.column_config.NumberColumn(width="small"),
            "Method": st.column_config.TextColumn(width="small"),
            "Src port": st.column_config.NumberColumn(format="%d", width="small"),
            "Dst port": st.column_config.NumberColumn(format="%d", width="small"),
            "Status": st.column_config.TextColumn(width="small"),
            "Response time (ms)": st.column_config.NumberColumn(format="%.3f", width="small"),
            "Request frame": st.column_config.NumberColumn(width="small"),
            "Response frame": st.column_config.NumberColumn(width="small"),
            "Matches Wireshark": st.column_config.TextColumn(width="small"),
        },
    )
    selected_rows = selection_event.selection.rows
    if not selected_rows:
        st.caption("Select a transaction to view its details.")
        return
    render_transaction_details(capture, transactions.iloc[selected_rows[0]], file_path, tshark_path, sha256)


@st.cache_data(show_spinner=False, max_entries=64)
def load_followed_stream(sha256: str, stream_id: int, _file_path: str, _tshark_path: str) -> str:
    """Run tshark's Follow HTTP Stream once per file and stream (cached).

    In plain English: tshark's Follow HTTP Stream is slow, so it runs once per file and
    stream and is then remembered (@st.cache_data).
    """
    return pcap_parser.follow_http_stream(_file_path, stream_id, _tshark_path)


def show_key_values(rows: list[tuple[str, object]]) -> None:
    """Show label/value pairs as a compact two-column table.

    In plain English: a two-column Field / Value table. st.table wraps long values instead
    of cutting them.
    """
    table = pd.DataFrame(
        [(label, "" if value is None else str(value)) for label, value in rows],
        columns=["Field", "Value"],
    )
    # A static table sizes the label column to its content and wraps long values
    # such as the User-Agent, so nothing is cut off.
    st.table(table.set_index("Field"))


def show_header_lines(header_lines: list[str]) -> None:
    """Show HTTP header lines exactly as they appeared on the wire.

    In plain English: st.code shows the header lines in a fixed-width box, exactly as they
    were sent.
    """
    st.code("\n".join(header_lines) if header_lines else "(no header lines)", language=None, wrap_lines=True)


def render_transaction_details(
    capture: ParsedCapture, transaction: pd.Series, file_path: str, tshark_path: str, sha256: str,
) -> None:
    """Request, parameters, response, reassembly, body and Follow HTTP stream (Section 6.6).

    In plain English: the Request, Parameters, Response, TCP reassembly, Body preview and
    Follow HTTP stream sections of one transaction. All values come from
    analysis.build_transaction_details().
    """
    details = analysis.build_transaction_details(capture, transaction)
    st.subheader(f"Transaction {details['transaction_id']}")
    if details["label"]:
        st.markdown(details["label"] + ".")

    st.markdown("#### Request")
    request = details["request"]
    if request is None:
        st.caption("No request was captured for this response.")
    else:
        show_key_values([
            ("Request line", request["request_line"]),
            ("Frame", request["frame"]),
            ("Timestamp", request["timestamp"]),
            ("Relative time (s)", f"{request['relative_time_s']:.6f}"),
            ("Source", request["source"]),
            ("Destination", request["destination"]),
            ("TCP stream", details["tcp_stream"]),
            ("Host", request["host"]),
            ("User-Agent", request["user_agent"]),
        ])
        st.caption("Request header lines")
        show_header_lines(request["header_lines"])

    st.markdown("#### Parameters")
    if details["parameters"]:
        st.dataframe(pd.DataFrame(details["parameters"]), hide_index=True, width="stretch")
    else:
        st.caption("No parameters were sent in the URI or in a form body.")

    st.markdown("#### Response")
    response = details["response"]
    if response is None:
        st.caption("No response was captured for this request.")
    else:
        show_key_values([
            ("Status line", response["status_line"]),
            ("Frame", response["frame"]),
            ("Timestamp", response["timestamp"]),
            ("Response time (ms)", f"{details['response_time_ms']:.3f}" if details["response_time_ms"] is not None else "–"),
            ("Server", response["server"]),
            ("Content-Type", response["content_type"]),
            ("Content-Length", response["content_length"]),
        ])
        st.caption("Response header lines")
        show_header_lines(response["header_lines"])

        st.markdown("#### TCP reassembly")
        st.markdown(details["tcp_reassembly"])

        st.markdown("#### Body preview")
        body = details["body_preview"]
        if not body["text"]:
            st.caption("The response has no body.")
        else:
            st.code(body["text"], language=None, wrap_lines=True)
            if body["truncated"]:
                st.caption(
                    f"Truncated: showing the first {config.BODY_PREVIEW_MAX_CHARS:,} characters "
                    f"of a {body['size_bytes']:,}-byte body."
                )

    stream_id = details["tcp_stream"]
    if stream_id is not None:
        with st.expander("Follow HTTP stream"):
            st.caption(f"Equivalent to Wireshark's Follow HTTP Stream for TCP stream {stream_id}.")
            st.code(load_followed_stream(sha256, stream_id, file_path, tshark_path), language=None, wrap_lines=True)


# --- Flows tab (V2: Assignment 2, Sections 11-13) ---------------------------------------

DIRECTION_LABELS = {
    config.DIRECTION_CLIENT_TO_SERVER: "Client → Server",
    config.DIRECTION_SERVER_TO_CLIENT: "Server → Client",
}
FLOW_DEFINITION_TEXT = (
    "A flow is one connection: one TCP stream or one UDP stream as numbered by Wireshark "
    "(built from addresses, ports and protocol). The client is the side that sent the first SYN; "
    "without a handshake, the side with the higher port; with equal ports, the first sender. "
    "Direction: Client → Server = +1, Server → Client = −1."
)


@st.cache_data(show_spinner=False, max_entries=8)
def load_flow_table(sha256: str, _capture: ParsedCapture) -> pd.DataFrame:
    """Build the flow table once per file (the cache key is its SHA-256).

    Why cached: building the flow table reads every packet, so it is done once per file
    instead of on every click.
    """
    return flows.build_flow_table(_capture.packets)


def build_flow_display_table(flow_table: pd.DataFrame) -> pd.DataFrame:
    """The flow table with readable column names and formatted times, for display.

    How it works: copies the flow table with readable column names.
    .map(analysis.format_timestamp) formats every start and end time.
    """
    return pd.DataFrame({
        "Flow": flow_table["flow_id"],
        "Client": flow_table["client_addr"],
        "Client port": flow_table["client_port"],
        "Server": flow_table["server_addr"],
        "Server port": flow_table["server_port"],
        "Start": flow_table["start_time"].map(analysis.format_timestamp),
        "End": flow_table["end_time"].map(analysis.format_timestamp),
        "Duration (s)": flow_table["duration_s"],
        "Packets": flow_table["packet_count"],
        "Bytes": flow_table["total_bytes"],
        "Protocols": flow_table["protocols"],
        "Client decided by": flow_table["client_rule"],
    })


def build_packet_vector_table(flow_packets: pd.DataFrame, basic: dict) -> pd.DataFrame:
    """One row per position 1-30 with the Section 12 vectors; padded rows are labelled.

    How it works: 30 rows, one per position. The Frame column has the real frame numbers,
    then "padding" for the empty positions; the size, direction and IAT come from
    basic_features().
    """
    real_count = basic["window_packet_count"]
    frames = flow_packets["frame_number"].head(real_count).tolist()
    return pd.DataFrame({
        "#": range(1, config.FEATURE_WINDOW_PACKETS + 1),
        "Frame": [str(frame) for frame in frames] + ["padding"] * (config.FEATURE_WINDOW_PACKETS - real_count),
        "Size (bytes)": basic["packet_sizes"],
        "Direction": basic["packet_directions"],
        "IAT (s)": basic["inter_arrival_times"],
    })


def build_packet_size_chart(flow_packets: pd.DataFrame, real_count: int) -> go.Figure:
    """Bar per packet: height = size, drawn up for Client → Server and down for Server → Client.

    How it works: size * direction makes client packets positive and server packets
    negative, so requests are bars going up and responses are bars going down.
    """
    window = flow_packets.head(real_count)
    chart_data = pd.DataFrame({
        "Packet": range(1, real_count + 1),
        "Size (bytes)": window["length"] * window["direction"],
        "Direction": window["direction"].map(DIRECTION_LABELS),
        "Frame": window["frame_number"],
    })
    figure = px.bar(
        chart_data, x="Packet", y="Size (bytes)", color="Direction", hover_data=["Frame"],
        template=config.PLOTLY_TEMPLATE,
        color_discrete_map={
            DIRECTION_LABELS[config.DIRECTION_CLIENT_TO_SERVER]: config.CHART_PALETTE[0],
            DIRECTION_LABELS[config.DIRECTION_SERVER_TO_CLIENT]: config.CHART_PALETTE[1],
        },
    )
    figure.update_layout(margin={"l": 0, "r": 0, "t": 10, "b": 0}, legend_title_text="Direction")
    figure.update_yaxes(title_text="Size (bytes), negative = Server → Client")
    return figure


def format_extra_feature(name: str, value: object) -> str:
    """Turn one Section 13 feature value into a short readable string.

    Example: {"client_to_server": 3, "server_to_client": 3} -> "3 requests, 3 responses".
    """
    if name == "message_counts":
        requests, responses = value["client_to_server"], value["server_to_client"]
        return f"{requests} request{'s' if requests != 1 else ''}, {responses} response{'s' if responses != 1 else ''}"
    if name == "cache_hits":
        return f"proxy cache: {value['proxy_cache_hits']}, server cache: {value['server_cache_hits']}"
    if name == "error_responses":
        codes = ", ".join(f"{code} ×{count}" for code, count in value["error_codes"].items())
        return f"{value['error_count']} ({codes})" if codes else "0"
    return str(value)


def build_payload_table(flow_packets: pd.DataFrame) -> pd.DataFrame:
    """Packets that carry application data, with the payload shown as text (the evidence
    behind the application-layer features).

    How it works: .map(len) gives each payload's length, and "> 0" keeps only packets that
    carry data. .decode("utf-8") turns the bytes into readable text (bad bytes are replaced,
    not crashed on).
    """
    with_data = flow_packets[flow_packets["tcp_payload"].map(len) > 0]
    return pd.DataFrame({
        "Frame": with_data["frame_number"],
        "Direction": with_data["direction"].map(DIRECTION_LABELS),
        "Payload": with_data["tcp_payload"].map(lambda data: data.decode("utf-8", errors="replace").rstrip("\n")),
    })


def render_flow_details(capture: ParsedCapture, flow: pd.Series) -> None:
    """Section 11 summary, Section 12 basic features and Section 13 extra features of one flow.

    How it works:
    1. Get the flow's packets (with directions) and compute the basic and extra features.
    2. Section 11: client, server, which rule decided it, start, end, duration, packets,
       bytes.
    3. Section 12: packets and bytes per direction, duration, the size chart and the 30-row
       vector table.
    4. Section 13: the six extra features, each with what it describes.
    5. The raw JSON messages, as proof.
    """
    flow_packets = flows.get_flow_packets(capture.packets, flow["flow_id"])
    basic = features.basic_features(flow_packets)
    extra = features.extra_features(flow_packets)

    st.subheader(f"Flow {flow['flow_id']}")
    show_key_values([
        ("Client", f"{flow['client_addr']}:{flow['client_port']}"),
        ("Server", f"{flow['server_addr']}:{flow['server_port']}"),
        ("Client decided by", flow["client_rule"]),
        ("Start time", analysis.format_timestamp(flow["start_time"])),
        ("End time", analysis.format_timestamp(flow["end_time"])),
        ("Duration (s)", f"{flow['duration_s']:.6f}"),
        ("Packets", flow["packet_count"]),
        ("Bytes", f"{flow['total_bytes']:,}"),
    ])

    st.markdown("#### Basic features (first 30 packets)")
    real_count = basic["window_packet_count"]
    st.caption(
        f"Computed on the first {real_count} of {flow['packet_count']} packets. "
        + (f"The remaining {config.FEATURE_WINDOW_PACKETS - real_count} positions are padded with 0. "
           if real_count < config.FEATURE_WINDOW_PACKETS else "")
        + "Size = frame length; the first packet's IAT is 0."
    )
    totals = pd.DataFrame({
        "Direction": [DIRECTION_LABELS[config.DIRECTION_CLIENT_TO_SERVER], DIRECTION_LABELS[config.DIRECTION_SERVER_TO_CLIENT]],
        "Packets": [basic["packets_per_direction"]["client_to_server"], basic["packets_per_direction"]["server_to_client"]],
        "Bytes": [basic["bytes_per_direction"]["client_to_server"], basic["bytes_per_direction"]["server_to_client"]],
    })
    totals_column, duration_column = st.columns([3, 1])
    with totals_column:
        st.dataframe(totals, hide_index=True, width="stretch")
    duration_column.metric("Duration (first 30 packets)", f"{basic['duration_s']:.6f} s")

    st.plotly_chart(build_packet_size_chart(flow_packets, real_count), width="stretch", theme=None)
    with st.expander("Packet vectors: size, direction and IAT of each of the 30 positions"):
        st.dataframe(
            build_packet_vector_table(flow_packets, basic), hide_index=True, width="stretch",
            column_config={"IAT (s)": st.column_config.NumberColumn(format="%.6f")},
        )

    st.markdown("#### Extra features (whole flow)")
    st.table(pd.DataFrame([
        {"Feature": label, "Value": format_extra_feature(name, extra[name]), "What it describes": description}
        for name, (label, description) in features.EXTRA_FEATURE_DESCRIPTIONS.items()
    ]).set_index("Feature"))

    payloads = build_payload_table(flow_packets)
    with st.expander(f"Application data ({len(payloads)} packets with payload)"):
        if payloads.empty:
            st.caption("No packet in this flow carries application data.")
        else:
            st.dataframe(payloads, hide_index=True, width="stretch")


def render_flows_tab(capture: ParsedCapture, sha256: str) -> None:
    """Flow selector with filters (Section 11) and the features of the selected flow.

    How it works:
    1. Load the cached flow table.
    2. The "only our system" checkbox is on by default when the capture has flows on
       5554/5555. The radio buttons filter TCP or UDP.
    3. Filter the table, show it as a clickable table, and show the details of the selected
       flow.
    The table's key includes the filters, so changing a filter clears an old selection that
    might point at a different row.
    """
    flow_table = load_flow_table(sha256, capture)
    if flow_table.empty:
        st.markdown("This capture has no TCP or UDP flows.")
        return
    st.caption(FLOW_DEFINITION_TEXT)

    has_system_flows = bool(flow_table["is_system_flow"].any())
    filter_column, transport_column = st.columns([2, 1])
    only_system = filter_column.checkbox(
        "Only our system's flows (port 5554 proxy / 5555 server)",
        value=has_system_flows, key=f"flows_only_system_{sha256}",
    )
    transport = transport_column.radio(
        "Transport", ["All", "TCP", "UDP"], horizontal=True, key=f"flows_transport_{sha256}",
    )

    shown = flow_table
    if only_system:
        shown = shown[shown["is_system_flow"]]
    if transport != "All":
        shown = shown[shown["transport"] == transport]
    shown = shown.reset_index(drop=True)

    st.markdown(f"{len(shown)} of {len(flow_table)} flows shown. Click a column header to sort.")
    if shown.empty:
        st.caption("No flow matches these filters.")
        return

    selection_event = st.dataframe(
        build_flow_display_table(shown), hide_index=True, width="stretch",
        on_select="rerun", selection_mode="single-row",
        # The key includes the filters, so changing a filter clears a stale selection.
        key=f"flow_table_{sha256}_{only_system}_{transport}",
        column_config={
            "Client port": st.column_config.NumberColumn(format="%d", width="small"),
            "Server port": st.column_config.NumberColumn(format="%d", width="small"),
            "Duration (s)": st.column_config.NumberColumn(format="%.6f", width="small"),
            "Packets": st.column_config.NumberColumn(width="small"),
            "Bytes": st.column_config.NumberColumn(width="small"),
        },
    )
    selected_rows = selection_event.selection.rows
    if not selected_rows:
        st.caption("Select a flow to view its summary and features.")
        return
    render_flow_details(capture, shown.iloc[selected_rows[0]])


# --- Transport protocol tab (V3, Assignment 3 Part 2) ----------------------------------------

LOG_FILE_TYPES = ["jsonl", "log", "json", "txt"]

TRANSPORT_INTRO_TEXT = (
    "Rebuilds the message flow of the Assignment 3 reliable protocol (JSON packets over UDP) "
    "from the capture, and checks automatically whether the run followed the specification. "
    "Protocol connections are found by decoding the packets, not by port number. "
    "Optionally upload the client and server logs: they add what never reaches the network "
    "(packets DROPPED by the loss emulation, timeouts, attempt numbers, the allowed window)."
)

# The message-table columns that come from the log are labelled "(log)" (Section 7, rule 8).
MESSAGE_TABLE_HELP = (
    "Source: PCAP = the frame only; Log = a log event without a frame (DROPPED, timeout, "
    "sent but not captured); PCAP + Log = a frame linked to the log's \"sent\" event. "
    "Columns marked (log) come from the log: the packets carry no attempt number."
)


def format_epoch(time_epoch: float | None) -> str:
    """Format epoch seconds as local "YYYY-MM-DD HH:MM:SS.ffffff", like the other tabs.

    How it works: datetime.fromtimestamp() turns epoch seconds into this computer's local
    time, then strftime() writes it in the dashboard's usual format. None becomes "".
    """
    if time_epoch is None:
        return ""
    return datetime.fromtimestamp(time_epoch).strftime(config.TIMESTAMP_DISPLAY_FORMAT)


def logs_fingerprint(log_files: list[UploadedFile]) -> str:
    """One SHA-256 over every uploaded log (names and contents), used as a cache key.

    Why: the cached results must change when a log is added, removed or replaced, not
    only when the capture changes.
    """
    digest = hashlib.sha256()
    for log_file in log_files:
        digest.update(log_file.name.encode("utf-8"))
        digest.update(hashlib.sha256(log_file.getvalue()).digest())
    return digest.hexdigest()


@st.cache_data(show_spinner=False, max_entries=8)
def load_protocol_connections(sha256: str, _capture: ParsedCapture) -> list[Connection]:
    """Decode the capture's protocol connections once per file (the cache key is its SHA-256)."""
    return transport_decoder.find_connections(_capture.packets)


@st.cache_data(show_spinner=False, max_entries=8)
def load_log_reading(logs_key: str, _log_files: list[tuple[str, bytes]]) -> transport_log.LogReading:
    """Read the uploaded logs once per set of files (the key is logs_fingerprint())."""
    return transport_log.read_logs(_log_files)


@st.cache_data(show_spinner=False, max_entries=16)
def load_flow_and_checks(
    sha256: str, logs_key: str, connection_id: str,
    _connection: Connection, _log_events: list[LogEvent],
) -> tuple[transport_flow.FlowReconstruction, list[CheckResult]]:
    """Rebuild one connection's flow and run the checks, once per capture + logs + connection.

    The cache key holds the capture's SHA-256 AND the logs' fingerprint, so a new log
    never shows results computed without it.
    """
    flow = transport_flow.build_flow(_connection, _log_events)
    return flow, transport_checks.run_all_checks(flow)


def build_evidence_display(evidence: list[Evidence]) -> pd.DataFrame:
    """The evidence of one check as a table: frame, time, log event, what, expected, actual."""
    return pd.DataFrame({
        "Frame": [item.frame_number for item in evidence],
        "Time": [format_epoch(item.time_epoch) for item in evidence],
        "Log event": [item.log_reference or "" for item in evidence],
        "What": [item.detail for item in evidence],
        "Expected": [item.expected for item in evidence],
        "Actual": [item.actual for item in evidence],
    })


def build_message_display(rows: list[MessageRow], start_time: float) -> pd.DataFrame:
    """The message table for display: one row per frame or log-only event, in time order.

    How it works: copy each MessageRow into readable columns. "t (s)" is the time since
    the connection's first frame. Marks are joined with "; ". Columns that come from the
    log are labelled "(log)".
    """
    return pd.DataFrame({
        "Time": [format_epoch(row.time_epoch) for row in rows],
        "t (s)": [row.time_epoch - start_time for row in rows],
        "Frame": pd.array([row.frame_number for row in rows], dtype="Int64"),
        "Direction": [row.direction for row in rows],
        "Type": [row.msg_type for row in rows],
        "Seq": pd.array([row.seq for row in rows], dtype="Int64"),
        "ACK": pd.array([row.ack for row in rows], dtype="Int64"),
        "Attempt (log)": pd.array([row.attempt for row in rows], dtype="Int64"),
        "Payload (bytes)": pd.array([row.payload_size for row in rows], dtype="Int64"),
        "Frame length": pd.array([row.frame_length for row in rows], dtype="Int64"),
        "Marks": ["; ".join(row.marks) for row in rows],
        "Source": [row.source for row in rows],
        "Log event": [row.log_reference or "" for row in rows],
        "Note": [row.note for row in rows],
    })


def mark_name(mark: str) -> str:
    """The mark without its details: "gap opened (missing 3, 4)" -> "gap opened" (for the filter)."""
    return mark.split(" (", 1)[0]


def render_check(result: CheckResult) -> None:
    """One check: its status written as text (never color alone), the question, the
    explanation, and its evidence table.
    """
    st.markdown(f"**{result.status}** · {result.title}")
    st.markdown(result.explanation)
    if result.evidence:
        st.dataframe(
            build_evidence_display(result.evidence), hide_index=True, width="stretch",
            column_config={"Frame": st.column_config.NumberColumn(format="%d", width="small")},
        )


def render_log_status(reading: transport_log.LogReading | None, flow: transport_flow.FlowReconstruction) -> None:
    """What the logs contributed: files read, bad lines, and how they line up with the capture.

    Every problem is listed: malformed lines, "sent" events with no frame, frames with no
    "sent" event, links whose times disagree, and a log from a different run.
    """
    if reading is None:
        st.caption("No log loaded: the table and checks use the capture only.")
        return
    link = flow.link
    used_sides = ", ".join(link.sides_loaded) if link.sides_loaded else "none"
    st.caption(
        f"Logs read: {', '.join(reading.files)} · {len(reading.events)} events · sides used for this connection: "
        f"{used_sides} · {link.matched} \"sent\" events linked to frames."
    )
    for note in link.notes:
        show_notice(f"**Note:** {note}")
    if reading.problems:
        with st.expander(f"Lines that could not be read ({len(reading.problems)})"):
            st.markdown("\n".join(f"- {problem}" for problem in reading.problems))
    if link.unmatched_events:
        with st.expander(f"\"Sent\" events with no frame in the capture ({len(link.unmatched_events)})"):
            st.dataframe(pd.DataFrame({
                "Time": [format_epoch(event.time_epoch) for event in link.unmatched_events],
                "Log event": [event.reference for event in link.unmatched_events],
                "Type": [event.msg_type for event in link.unmatched_events],
                "Seq": pd.array([event.seq for event in link.unmatched_events], dtype="Int64"),
                "ACK": pd.array([event.ack for event in link.unmatched_events], dtype="Int64"),
            }), hide_index=True, width="stretch")
    if link.unmatched_frames:
        with st.expander(f"Frames with no \"sent\" event in the log ({len(link.unmatched_frames)})"):
            st.dataframe(pd.DataFrame({
                "Frame": [packet.frame_number for packet in link.unmatched_frames],
                "Time": [format_epoch(packet.time_epoch) for packet in link.unmatched_frames],
                "Type": [packet.msg_type for packet in link.unmatched_frames],
                "Seq": pd.array([packet.seq for packet in link.unmatched_frames], dtype="Int64"),
                "ACK": pd.array([packet.ack for packet in link.unmatched_frames], dtype="Int64"),
            }), hide_index=True, width="stretch")
    if link.time_mismatches:
        with st.expander(f"Links whose times disagree by more than {config.LOG_MATCH_TOLERANCE_S} s "
                         f"({len(link.time_mismatches)})"):
            st.dataframe(pd.DataFrame({
                "Frame": [frame for frame, _, _ in link.time_mismatches],
                "Log event": [event.reference for _, event, _ in link.time_mismatches],
                "Difference (s)": [seconds for _, _, seconds in link.time_mismatches],
            }), hide_index=True, width="stretch")


def render_message_table(flow: transport_flow.FlowReconstruction, sha256: str, logs_key: str) -> None:
    """The message table with filters by type and by mark, and the list of gaps.

    How it works: two multiselects list the types and marks present in this connection;
    an empty selection means "all". The widget keys include the capture and logs, so a
    new file starts with fresh filters.
    """
    rows = flow.rows
    types = sorted({row.msg_type for row in rows})
    marks = sorted({mark_name(mark) for row in rows for mark in row.marks})
    key_suffix = f"{sha256}_{logs_key}_{flow.connection.connection_id}"
    type_column, mark_column = st.columns(2)
    chosen_types = type_column.multiselect("Filter by type", types, key=f"transport_types_{key_suffix}",
                                           placeholder="All types")
    chosen_marks = mark_column.multiselect("Filter by mark", marks, key=f"transport_marks_{key_suffix}",
                                           placeholder="All rows (marked or not)")
    shown = [
        row for row in rows
        if (not chosen_types or row.msg_type in chosen_types)
        and (not chosen_marks or any(mark_name(mark) in chosen_marks for mark in row.marks))
    ]
    st.markdown(f"{len(shown)} of {len(rows)} rows shown, in time order.")
    st.caption(MESSAGE_TABLE_HELP)
    st.dataframe(
        build_message_display(shown, flow.connection.start_time), hide_index=True, width="stretch",
        column_config={
            "t (s)": st.column_config.NumberColumn(format="%.6f"),
            "Frame": st.column_config.NumberColumn(format="%d", width="small"),
            "Seq": st.column_config.NumberColumn(format="%d", width="small"),
            "ACK": st.column_config.NumberColumn(format="%d", width="small"),
            "Attempt (log)": st.column_config.NumberColumn(format="%d", width="small"),
        },
    )
    if flow.gaps:
        with st.expander(f"Gaps in the received sequence ({len(flow.gaps)})"):
            st.dataframe(pd.DataFrame({
                "Missing": [", ".join(str(number) for number in gap.missing) for gap in flow.gaps],
                "Opened by frame": [gap.opened_frame for gap in flow.gaps],
                "Opened at": [format_epoch(gap.opened_time) for gap in flow.gaps],
                "Closed by frame": pd.array([gap.closed_frame for gap in flow.gaps], dtype="Int64"),
                "Closed at": [format_epoch(gap.closed_time) for gap in flow.gaps],
            }), hide_index=True, width="stretch")


def render_transport_tab(capture: ParsedCapture, sha256: str) -> None:
    """The V3 tab: log upload, connection selector, the three checks, and the message table.

    How it works:
    1. The optional log upload. Its widget key includes the capture's SHA-256, so loading
       a new capture clears the old logs and their results.
    2. Decode the protocol connections (cached). None: say so and stop.
    3. A selector when the capture holds several connections.
    4. Rebuild the flow and run the checks (cached by capture, logs and connection).
    5. Show the connection facts, the log status, the three checks and the table.
    """
    st.caption(TRANSPORT_INTRO_TEXT)
    log_files = st.file_uploader(
        "Client and server logs (optional, JSON Lines)", type=LOG_FILE_TYPES,
        accept_multiple_files=True, key=f"transport_logs_{sha256}",
    )
    connections = load_protocol_connections(sha256, capture)
    if not connections:
        st.markdown("This capture has no Assignment 3 protocol traffic: no UDP payload decodes as a protocol "
                    "packet (one JSON object with type, seq, ack, size and payload).")
        return

    reading = None
    logs_key = "no-logs"
    if log_files:
        logs_key = logs_fingerprint(log_files)
        reading = load_log_reading(logs_key, [(log_file.name, log_file.getvalue()) for log_file in log_files])

    connection = connections[0]
    if len(connections) > 1:
        labels = [item.label for item in connections]
        chosen = st.selectbox(f"Connection ({len(connections)} in this capture)", labels,
                              key=f"transport_connection_{sha256}")
        connection = connections[labels.index(chosen)]

    flow, checks = load_flow_and_checks(sha256, logs_key, connection.connection_id, connection,
                                        reading.events if reading else [])
    show_key_values([
        ("Connection", connection.label),
        ("Client decided by", connection.client_rule),
        ("Frames", f"{len(connection.packets)} decoded, {len(connection.undecodable)} undecodable"),
        ("First and last frame", f"{format_epoch(connection.start_time)} to {format_epoch(connection.end_time)}"),
    ])
    if not transport_flow.connection_has_syn(connection):
        show_notice("**Note:** the capture starts in the middle of this connection (no SYN was captured).")
    if not any(packet.msg_type == config.PROTOCOL_TYPE_FIN_ACK for packet in connection.packets):
        show_notice("**Note:** the capture has no FIN-ACK: it ends before this connection was closed.")
    if connection.undecodable:
        show_notice(f"**Note:** {len(connection.undecodable)} frame(s) of this connection could not be decoded; "
                    "they are listed in the table with the mark \"undecodable\".")
    if connection.format_notes:
        with st.expander(f"Packets that break the documented format ({len(connection.format_notes)})"):
            st.markdown("\n".join(f"- {note}" for note in connection.format_notes))
    render_log_status(reading, flow)

    st.subheader("Automatic checks")
    for result in checks:
        render_check(result)

    st.subheader("Message flow")
    render_message_table(flow, sha256, logs_key)


# --- HTTP vs HTTPS tab (R35) ------------------------------------------------------------


def render_comparison_tab(capture: ParsedCapture, tshark_path: str) -> ParsedCapture | None:
    """Visibility report for the loaded capture and an optional second one.

    Returns the second capture (or None) so the AI tool can include it as well.

    How it works: an optional second uploader; the second file is parsed like the first
    (with the same cache). Then one visibility table for one or both captures.
    """
    second_upload = st.file_uploader("Upload a second capture for comparison", type=CAPTURE_FILE_TYPES)
    comparison_capture: ParsedCapture | None = None
    if second_upload is not None:
        second_path, second_sha256 = store_upload(second_upload)
        try:
            with st.spinner("Reading capture…"):
                comparison_capture = load_capture(second_sha256, second_upload.name, second_path, tshark_path)
        except CaptureParseError as error:
            show_notice(f"**Capture 2: {error}**")

    captures = [capture] + ([comparison_capture] if comparison_capture is not None else [])
    st.markdown("  \n".join(
        f"**Capture {position}:** {item.file_name} ({analysis.classify_capture(item)})"
        for position, item in enumerate(captures, start=1)
    ))
    # A static table wraps long cells, so every statement and its evidence stays readable.
    st.table(analysis.build_visibility_table(captures).set_index("Item"))
    st.caption(analysis.ENCRYPTION_EXPLANATION)
    return comparison_capture


# --- Ask AI tab (R30-R32) ---------------------------------------------------------------


def render_answer_support(answer: ai_assistant.AssistantAnswer) -> None:
    """Show the citation check, the Evidence table and the Tool calls under an answer.

    In plain English: under every AI answer, show any unverified frame warnings, the
    Evidence table built from the tool results, and the list of tool calls.
    """
    for frame in answer.unverified_frames:
        st.markdown(f"**Unverified reference: frame {frame}**")

    with st.expander("Evidence"):
        if answer.evidence:
            evidence_table = pd.DataFrame(answer.evidence).rename(columns={
                "frame": "Frame", "timestamp": "Timestamp",
                "relative_time_s": "Relative time (s)", "detail": "Detail",
            })
            st.dataframe(
                evidence_table, hide_index=True, width="stretch",
                column_config={"Relative time (s)": st.column_config.NumberColumn(format="%.6f")},
            )
        else:
            st.caption("No capture data was used for this answer.")

    with st.expander("Tool calls"):
        if answer.tool_calls:
            for call in answer.tool_calls:
                st.code(f"{call.name}({json.dumps(call.arguments)})", language=None)
        else:
            st.caption("The assistant did not call any tool.")


# Streamlit's default chat avatars are red and orange; neutral icons keep the chat
# within the black, white and gray palette (Section 9.2) while still showing who speaks.
CHAT_AVATARS = {"user": ":material/person:", "assistant": ":material/analytics:"}


def render_ask_tab(context: ai_assistant.AnalysisContext) -> None:
    """A minimal question-and-answer chat grounded in the capture's tool results.

    How it works:
    1. The chat history lives in st.session_state, so it survives re-runs.
    2. Draw the earlier turns, then wait for a question in the chat box.
    3. Send only the earlier question and answer TEXT as history, never capture data.
    4. ai_assistant.answer_question() does the work; show its answer and evidence, and add
       both turns to the history.
    """
    if not ai_assistant.is_configured():
        st.markdown(ai_assistant.MISSING_KEY_MESSAGE)
        return

    # The conversation is drawn into a container placed above the input box, so the
    # input stays at the bottom like a normal chat even right after a new answer.
    conversation = st.container()
    question = st.chat_input("Ask a question about this capture")

    history: list[dict] = st.session_state.setdefault("chat_history", [])
    with conversation:
        for turn in history:
            with st.chat_message(turn["role"], avatar=CHAT_AVATARS[turn["role"]]):
                st.markdown(turn["content"])
                if turn.get("answer") is not None:
                    render_answer_support(turn["answer"])
    if not question:
        return

    # Only earlier successful question/answer text is sent back; never any capture data.
    text_history = [
        {"role": turn["role"], "content": turn["content"]}
        for turn in history if not turn.get("is_error")
    ]
    with conversation:
        with st.chat_message("user", avatar=CHAT_AVATARS["user"]):
            st.markdown(question)
        with st.chat_message("assistant", avatar=CHAT_AVATARS["assistant"]):
            with st.spinner("Analyzing the capture…"):
                answer = ai_assistant.answer_question(question, context, history=text_history)
            st.markdown(answer.text)
            render_answer_support(answer)

    history.append({"role": "user", "content": question, "is_error": answer.is_error})
    history.append({"role": "assistant", "content": answer.text, "answer": answer, "is_error": answer.is_error})


# --- Capture report tab (R35, creativity) -----------------------------------------------


@st.cache_data(show_spinner=False, max_entries=8)
def load_report_facts(sha256: str, file_name: str, _capture: ParsedCapture) -> dict:
    """Build the report facts once per file (the cache key is its SHA-256 and its name).

    The name is part of the key because the report quotes it: the same bytes uploaded
    under another name must not show the old name.

    Why cached: the report facts are computed once per file and name, not on every click.
    """
    return report.build_report_facts(_capture)


def show_evidence_table(evidence: list[dict]) -> None:
    """The Frame / Timestamp / Relative time / Detail table used under each report section.

    In plain English: the Frame / Timestamp / Relative time / Detail table under each report
    section.
    """
    if not evidence:
        st.caption("No frames to show for this section.")
        return
    evidence_table = pd.DataFrame(evidence).rename(columns={
        "frame": "Frame", "timestamp": "Timestamp", "relative_time_s": "Relative time (s)", "detail": "Detail",
    })
    st.dataframe(
        evidence_table[["Frame", "Timestamp", "Relative time (s)", "Detail"]], hide_index=True, width="stretch",
        column_config={"Relative time (s)": st.column_config.NumberColumn(format="%.6f")},
    )


def render_report_summary(facts: dict, sha256: str) -> None:
    """The optional AI summary: generated only on click, then kept for this file.

    How it works: nothing is sent to the AI until the button is clicked. A successful
    summary is kept in st.session_state under the file's SHA-256, so the same file never
    costs a second API call. An error is shown but not kept, so the button can be clicked
    again.
    """
    if not ai_assistant.is_configured():
        st.caption(ai_assistant.MISSING_KEY_SUMMARY_MESSAGE)
        return

    narratives: dict[str, ai_assistant.NarrativeResult] = st.session_state.setdefault("report_narratives", {})
    narrative = narratives.get(sha256)
    if narrative is None:
        st.caption("A short story of this capture, written by AI using only the facts in this report.")
        if st.button("Generate plain-language summary"):
            with st.spinner("Writing the summary…"):
                narrative = ai_assistant.generate_report_narrative(facts)
            if narrative.is_error:
                # Errors are shown but not kept, so the button can be used again.
                st.markdown(f"**{narrative.text}**")
                return
            narratives[sha256] = narrative
    if narrative is None:
        return

    st.markdown(report.render_section_markdown(facts, "summary", narrative.text))
    st.caption("Written by AI from this report's facts only. Check it against the sections below.")
    for frame in narrative.unverified_frames:
        st.markdown(f"**Unverified reference: frame {frame}**")
    with st.expander("Evidence"):
        show_evidence_table(narrative.evidence)


def render_report_tab(capture: ParsedCapture, sha256: str) -> None:
    """A plain-language report of the whole capture, section by section, with evidence.

    How it works: loop over the report sections in order: a heading, the text, and an
    Evidence expander (only when the section has evidence).
    """
    facts = load_report_facts(sha256, capture.file_name, capture)
    # A narrower text column keeps lines at a comfortable reading length.
    text_column, _ = st.columns([3, 1])
    with text_column:
        st.caption(
            "Everything below is computed from the capture by the dashboard itself. "
            "Frame numbers in brackets are the evidence; each section's evidence is listed under it."
        )
        for section_id, title in report.SECTION_TITLES:
            st.subheader(title)
            if section_id == "summary":
                render_report_summary(facts, sha256)
                continue
            st.markdown(report.render_section_markdown(facts, section_id))
            # Sections with nothing to cite (e.g. no HTTPS traffic) get no empty expander;
            # the glossary holds definitions, not facts from the capture.
            evidence = report.section_evidence(facts, section_id)
            if evidence:
                with st.expander("Evidence"):
                    show_evidence_table(evidence)


# --- Page -------------------------------------------------------------------------------


def main() -> None:
    """Render the sidebar and, once a capture is loaded, the seven tabs.

    How it works:
    1. Page setup and the sidebar with the file uploader.
    2. Stop with a message if tshark is missing or no file is uploaded yet.
    3. Save the upload, clear the chat on a new file, and parse it (cached).
    4. Create the seven tabs (V3 adds "Transport protocol" after "Flows") and match the HTTP transactions once for all of them.
    5. Fill each tab. The HTTP vs HTTPS tab is filled before Ask AI so the AI can also use a
       second capture; the tabs still appear in the declared order.
    """
    st.set_page_config(page_title="PCAP Dashboard", layout="wide")
    st.markdown(PAGE_CSS, unsafe_allow_html=True)
    tshark_path, version_label = detect_parser()

    with st.sidebar:
        st.title("PCAP Dashboard")
        st.caption("Version 3")
        uploaded_file = st.file_uploader("Upload capture", type=CAPTURE_FILE_TYPES)
        file_info_area = st.container()
        st.divider()
        st.caption(f"Parser: {version_label}" if version_label else "Parser: not found")

    if tshark_path is None:
        show_notice(
            "**Wireshark is needed to read captures.** The dashboard uses Wireshark's "
            "command-line tool, which was not found on this Mac. Install Wireshark from "
            "wireshark.org, or run `brew install --cask wireshark`, then restart the dashboard."
        )
        return
    if uploaded_file is None:
        st.markdown("Upload a PCAP or PCAPNG file to begin.")
        return

    file_path, sha256 = store_upload(uploaded_file)
    with file_info_area:
        st.caption(
            f"{uploaded_file.name}  \n"
            f"{uploaded_file.size:,} bytes  \n"
            f"SHA-256 {sha256[:12]}"
        )
    reset_state_for_new_file(sha256)

    try:
        with st.spinner("Reading capture…"):
            capture = load_capture(sha256, uploaded_file.name, file_path, tshark_path)
    except CaptureParseError as error:
        show_notice(f"**{error}**")
        return
    for warning in capture.warnings:
        show_notice(f"**Note:** {warning}")

    overview_tab, transactions_tab, flows_tab, transport_tab, ask_tab, comparison_tab, report_tab = st.tabs(
        ["Overview", "HTTP transactions", "Flows", "Transport protocol", "Ask AI", "HTTP vs HTTPS", "Capture report"]
    )
    transactions = analysis.match_transactions(capture.http_packets)
    with overview_tab:
        render_overview_tab(capture)
    with transactions_tab:
        render_transactions_tab(capture, transactions, file_path, tshark_path, sha256)
    with flows_tab:
        render_flows_tab(capture, sha256)
    with transport_tab:
        render_transport_tab(capture, sha256)
    # The comparison tab is filled before the Ask AI tab so the AI can also see the
    # second capture. Tabs are displayed in the order declared above, not this order.
    with comparison_tab:
        comparison_capture = render_comparison_tab(capture, tshark_path)
    with ask_tab:
        render_ask_tab(ai_assistant.AnalysisContext(
            capture=capture, transactions=transactions, comparison_capture=comparison_capture,
        ))
    with report_tab:
        render_report_tab(capture, sha256)


main()

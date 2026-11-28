"""Query functions that let the AI assistant answer questions about flows (V2).

They follow the same contract as the V1 query functions in analysis.py: each returns
{"result": <JSON-safe data>, "evidence": [<frame items>]}. The model only ever sees
these results, never the packets themselves, and every frame number it cites is
checked against the evidence (ai_assistant.find_unverified_frames).
"""

from __future__ import annotations

from typing import Any

import pandas as pd

import analysis
import config
import features
import flows
from pcap_parser import ParsedCapture

# Busy captures can have hundreds of flows; the model gets at most this many rows
# (plus the total), which keeps requests within Groq's size limits.
MAX_FLOWS_FOR_MODEL = 20
# Cap on evidence frames per flow (handshake, messages, teardown are what matter).
MAX_EVIDENCE_FRAMES_PER_FLOW = 20
# Long JSON messages are shortened in evidence details. 200 characters keep the whole
# "meta" part of a normal response (from_cache / proxy_cache), which is the proof of a hit.
MESSAGE_PREVIEW_CHARS = 200

# Given to the model with every flow result, so it can explain how numbers were made.
FLOW_DEFINITIONS: dict[str, str] = {
    "flow": "One TCP stream or one UDP stream as numbered by Wireshark. Flow IDs look like 'TCP-6'.",
    "client": "The side that sent the first SYN; without a handshake, the side with the higher port; "
              "with equal ports, the first sender. 'client_rule' says which rule was used.",
    "direction": "+1 = client -> server, -1 = server -> client, 0 = padding.",
    "basic_features": "Computed on the first 30 packets; shorter flows are padded with 0. "
                      "Packet size = frame length; the first IAT is 0; times are in seconds.",
    "extra_features": "Computed on the whole flow. Application features read the JSON messages "
                      "(one per line) of the Assignment 2 protocol.",
    "system_ports": "Port 5554 = proxy, port 5555 = server of the Assignment 2 system. "
                    "'system_role' says which link a flow is: client <-> proxy, proxy <-> server, "
                    "or client <-> server when there is no proxy.",
}


# --- Helpers ----------------------------------------------------------------------------


def normalize_flow_id(raw_flow_id: Any) -> str:
    """Accept "TCP-6", "tcp-6", "tcp 6" or just 6 (assumed TCP) and return "TCP-6"."""
    text = str(raw_flow_id).strip().upper().replace(" ", "-")
    if text.isdigit():
        return f"TCP-{text}"
    return text


def _flow_row_summary(flow: pd.Series) -> dict[str, Any]:
    """The Section 11 facts of one flow as JSON-safe values."""
    return {
        "flow_id": flow["flow_id"],
        "client": f"{flow['client_addr']}:{int(flow['client_port'])}",
        "server": f"{flow['server_addr']}:{int(flow['server_port'])}",
        "client_rule": flow["client_rule"],
        "start_time": analysis.format_timestamp(flow["start_time"]),
        "end_time": analysis.format_timestamp(flow["end_time"]),
        "duration_s": round(float(flow["duration_s"]), 6),
        "packet_count": int(flow["packet_count"]),
        "total_bytes": int(flow["total_bytes"]),
        "protocols": flow["protocols"],
        "is_system_flow": bool(flow["is_system_flow"]),
        "first_frame": int(flow["first_frame"]),
    }


PROXY_PORT = 5554
SERVER_PORT = 5555


def system_role(flow: pd.Series, capture_has_proxy: bool) -> str | None:
    """Which link of the Assignment 2 system a flow is, decided from its server port.

    With a proxy in the capture, connections to the server port are opened by the
    proxy (one per cache miss); without one, the client talks to the server directly.
    Returns None for flows that are not part of the system.
    """
    if flow["server_port"] == PROXY_PORT:
        return "client <-> proxy"
    if flow["server_port"] == SERVER_PORT:
        if capture_has_proxy:
            return "proxy <-> server (opened by the proxy for a cache miss)"
        return "client <-> server (no proxy)"
    return None


def _evidence_for_frame(flow_packets: pd.DataFrame, position: int, detail: str) -> dict[str, Any]:
    """Evidence item for the packet at `position` in the flow."""
    packet = flow_packets.iloc[position]
    return analysis.make_evidence(packet["frame_number"], packet["timestamp"], packet["time_relative"], detail)


def _flow_evidence(flow_packets: pd.DataFrame, flow_id: str) -> list[dict[str, Any]]:
    """Frames that prove the flow's features: first/last packet, handshake and teardown
    flags, and every packet carrying an application message."""
    direction_names = {config.DIRECTION_CLIENT_TO_SERVER: "client -> server", config.DIRECTION_SERVER_TO_CLIENT: "server -> client"}
    flags = flow_packets["tcp_flags"].fillna(0).astype(int)
    items: list[dict[str, Any]] = [_evidence_for_frame(flow_packets, 0, f"First packet of flow {flow_id}")]

    for position in range(len(flow_packets)):
        packet = flow_packets.iloc[position]
        direction = direction_names[int(packet["direction"])]
        flag_value = int(flags.iloc[position])
        if flag_value & config.TCP_FLAG_SYN and not flag_value & config.TCP_FLAG_ACK:
            items.append(_evidence_for_frame(flow_packets, position, f"SYN, {direction} (connection opened)"))
        elif flag_value & config.TCP_FLAG_RST:
            items.append(_evidence_for_frame(flow_packets, position, f"RST, {direction}"))
        elif flag_value & config.TCP_FLAG_FIN:
            items.append(_evidence_for_frame(flow_packets, position, f"FIN, {direction}"))
        elif len(packet["tcp_payload"]) > 0:
            text = packet["tcp_payload"].decode("utf-8", errors="replace").strip()
            if len(text) > MESSAGE_PREVIEW_CHARS:
                text = text[:MESSAGE_PREVIEW_CHARS] + "…"
            items.append(_evidence_for_frame(flow_packets, position, f"Payload {direction}: {text}"))

    items.append(_evidence_for_frame(flow_packets, len(flow_packets) - 1, f"Last packet of flow {flow_id}"))
    # One item per frame (the first description wins), in frame order, capped.
    unique: dict[int, dict[str, Any]] = {}
    for item in items:
        unique.setdefault(item["frame"], item)
    return sorted(unique.values(), key=lambda item: item["frame"])[:MAX_EVIDENCE_FRAMES_PER_FLOW]


# --- Tool: list_flows -------------------------------------------------------------------


def query_list_flows(
    capture: ParsedCapture,
    only_system: bool | None = None,
    transport: str | None = None,
    port: int | None = None,
) -> dict[str, Any]:
    """List the capture's flows (Section 11), optionally filtered, with key extra features.

    Args:
        only_system: True = only flows on port 5554/5555. None = True when the capture
            has such flows, otherwise False.
        transport: "TCP" or "UDP" to keep only that transport.
        port: keep only flows where the client or server uses this port.
    """
    table = flows.build_flow_table(capture.packets)
    total_flows = len(table)
    capture_has_proxy = bool((table["server_port"] == PROXY_PORT).any()) if total_flows else False
    if only_system is None:
        only_system = bool(table["is_system_flow"].any()) if total_flows else False
    if only_system:
        table = table[table["is_system_flow"]]
    if transport:
        table = table[table["transport"] == transport.strip().upper()]
    if port is not None:
        table = table[(table["client_port"] == int(port)) | (table["server_port"] == int(port))]

    rows: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    for _, flow in table.head(MAX_FLOWS_FOR_MODEL).iterrows():
        flow_packets = flows.get_flow_packets(capture.packets, flow["flow_id"])
        extra = features.extra_features(flow_packets)
        summary = _flow_row_summary(flow)
        # Not needed in a list (it is filtered on already / the start time says the same),
        # and dropping them keeps long lists small.
        del summary["is_system_flow"], summary["end_time"]
        rows.append({
            **summary,
            "system_role": system_role(flow, capture_has_proxy),
            "messages": extra["message_counts"],
            "cache_hits": extra["cache_hits"],
            "error_responses": extra["error_responses"],
            "connection_end": extra["connection_end"],
        })
        evidence.append(_evidence_for_frame(flow_packets, 0, f"First packet of flow {flow['flow_id']}"))

    result = {
        "filters": {"only_system": only_system, "transport": transport, "port": port},
        "total_flows_in_capture": total_flows,
        "matching_flows": len(table),
        "flows_listed": len(rows),
        "flows": rows,
        "definitions": FLOW_DEFINITIONS,
    }
    if len(table) > len(rows):
        result["note"] = f"Only the first {len(rows)} matching flows (by start time) are listed."
    return {"result": result, "evidence": evidence}


# --- Tool: get_flow_features ---------------------------------------------------------------


def query_flow_features(capture: ParsedCapture, flow_id: Any) -> dict[str, Any]:
    """Summary (Section 11), basic features (Section 12) and extra features (Section 13) of one flow."""
    normalized_id = normalize_flow_id(flow_id)
    table = flows.build_flow_table(capture.packets)
    matching = table[table["flow_id"] == normalized_id]
    if matching.empty:
        return {
            "result": {"note": f"Flow {normalized_id} does not exist in this capture. Use list_flows to see the flow IDs."},
            "evidence": [],
        }

    flow_packets = flows.get_flow_packets(capture.packets, normalized_id)
    capture_has_proxy = bool((table["server_port"] == PROXY_PORT).any())
    result = {
        "summary": {
            **_flow_row_summary(matching.iloc[0]),
            "system_role": system_role(matching.iloc[0], capture_has_proxy),
        },
        "basic_features": features.basic_features(flow_packets),
        "extra_features": features.extra_features(flow_packets),
        "extra_feature_descriptions": {
            name: description for name, (_, description) in features.EXTRA_FEATURE_DESCRIPTIONS.items()
        },
        "definitions": FLOW_DEFINITIONS,
    }
    return {"result": result, "evidence": _flow_evidence(flow_packets, normalized_id)}

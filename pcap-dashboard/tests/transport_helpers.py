"""Helpers that build synthetic Assignment 3 packets for the V3 tests.

The packets follow the Assignment 3 protocol.md (section 1): one JSON object per UDP
datagram with type, seq, ack, size and payload, plus the extra fields of the type.
"""

from __future__ import annotations

import base64
import json
import os
import sys

import pandas as pd

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

CLIENT = ("127.0.0.1", 50000)
SERVER = ("127.0.0.1", 9000)

# The extra fields of each type, with plausible values (protocol.md 1.2).
EXTRA_VALUES: dict[str, dict] = {
    "SYN": {"window": 4, "timeout": 1.0, "file_name": "input.txt"},
    "SYN-ACK": {"max_msg_size": 20, "limit_from_seq": 0, "rwnd": 64, "dynamic": False},
    "ACK": {},
    "DATA": {},
    "DATA-ACK": {"max_msg_size": 20, "limit_from_seq": 0, "rwnd": 64},
    "FIN": {"total_segments": 4, "total_bytes": 80, "sha256": "0" * 64},
    "FIN-ACK": {"ok": True, "received_bytes": 80},
}


def packet_bytes(message_type: str, seq: int = -1, ack: int = -1, payload: bytes = b"", **extra: object) -> bytes:
    """Encode one protocol packet exactly as the Assignment 3 programs put it on the wire."""
    fields = {"type": message_type, "seq": seq, "ack": ack, "size": len(payload),
              "payload": base64.b64encode(payload).decode("ascii")}
    fields.update(EXTRA_VALUES[message_type])
    fields.update(extra)
    return json.dumps(fields, separators=(",", ":")).encode("utf-8")


def packet_table(rows: list[tuple[float, str, bytes]], udp_stream: int = 0) -> pd.DataFrame:
    """Build a packet table with the parser's V3 columns.

    Args:
        rows: (time_epoch, sender, payload) per frame, where sender is "client" or "server".
    """
    records = []
    for index, (time_epoch, sender, payload) in enumerate(rows, start=1):
        source, destination = (CLIENT, SERVER) if sender == "client" else (SERVER, CLIENT)
        records.append({
            "frame_number": index, "time_epoch": time_epoch, "length": len(payload) + 32,
            "src_addr": source[0], "src_port": source[1],
            "dst_addr": destination[0], "dst_port": destination[1],
            "udp_stream": udp_stream, "udp_payload": payload, "udp_payload_len": len(payload),
        })
    table = pd.DataFrame(records)
    table["udp_stream"] = table["udp_stream"].astype("Int64")
    return table


def connection_from(rows: list[tuple[float, str, bytes]]):
    """Decode a synthetic capture and return its single connection."""
    import transport_decoder
    [connection] = transport_decoder.find_connections(packet_table(rows))
    return connection


def log_event(kind: str, time_epoch: float, side: str = "client", line: int = 1, **values):
    """A LogEvent of the given kind (the event name is the kind in upper case)."""
    from transport_model import LogEvent
    return LogEvent(file_name=f"{side}.jsonl", line_number=line, side=side, time_epoch=time_epoch,
                    event=kind.upper(), kind=kind, **values)

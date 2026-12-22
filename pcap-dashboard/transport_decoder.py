"""Decode Assignment 3 protocol packets from the capture and group them into connections (V3).

The Assignment 3 protocol sends every packet as ONE JSON object in ONE UDP datagram
(its protocol.md, section 1). This module:

1. tries to decode the UDP payload of every frame as such a packet
   (decode_protocol_payload), and
2. groups the frames that decoded into connections, one per UDP stream, and decides
   which side is the client (find_connections).

A UDP stream counts as a protocol connection only if at least one of its frames
decodes. Port numbers are never used to find the protocol: the Assignment 3 programs
can run on any port, and unrelated UDP traffic (DNS, mDNS) never decodes.

Pure functions: no UI and no tshark. The packet table comes from pcap_parser.py.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

import pandas as pd

import config
import flows
from transport_model import Connection, ProtocolPacket, UndecodableFrame

# Labels for the rule that identified the client of a protocol connection.
CLIENT_RULE_PROTOCOL_SYN = "sender of the protocol's SYN"
CLIENT_RULE_CLIENT_TYPES = "sender of DATA / ACK / FIN (no SYN in the capture)"
CLIENT_RULE_UNKNOWN = "first sender (no SYN and no client-only message in the capture)"


class NotAProtocolPacket(ValueError):
    """Raised when a UDP payload is not an Assignment 3 protocol packet.

    In plain English: our own error type. Its message says why, in one short sentence,
    and that sentence is shown to the user for frames that belong to a protocol
    connection but could not be decoded.
    """


def _require_int(packet_object: dict[str, Any], field_name: str) -> int:
    """Return an integer field of the packet, or raise NotAProtocolPacket.

    How it works:
    1. Read the value. isinstance(value, bool) is checked first, because in Python
       True and False are also ints (True == 1), and a JSON true is not a number.
    2. Anything that is not a whole number is rejected.
    """
    value = packet_object[field_name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise NotAProtocolPacket(f"field '{field_name}' is not an integer")
    return value


def decode_protocol_payload(payload: bytes) -> tuple[dict[str, Any], list[str]]:
    """Decode one UDP payload as an Assignment 3 packet.

    Returns:
        (packet_object, format_notes). packet_object is the JSON object of the packet.
        format_notes lists the ways the packet breaks the documented format without
        making it unreadable (an unexpected extra field, a size that does not match the
        payload). An empty list means the packet follows protocol.md exactly.

    Raises:
        NotAProtocolPacket: the payload is not a protocol packet at all.

    How it works:
    1. The payload must be UTF-8 text holding one JSON object (json.loads parses it;
       a JSON list or number is not a packet).
    2. "type" must be one of the seven message types, and the five common fields must
       be present with the right types. These are the fields the dashboard needs, so
       a packet without them is rejected.
    3. The extra fields of the type are compared with protocol.md. A missing or
       unexpected extra field is a format note, not a rejection: the packet is still
       shown, and the note helps debug the protocol.
    4. The base64 payload is decoded and its length compared with "size".
    Syntax: set(a) - set(b) gives the elements of a that are not in b.
    """
    try:
        packet_object = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NotAProtocolPacket("the payload is not a JSON text") from error
    if not isinstance(packet_object, dict):
        raise NotAProtocolPacket("the payload is JSON but not a JSON object")

    missing_common = [name for name in config.PROTOCOL_COMMON_FIELDS if name not in packet_object]
    if missing_common:
        raise NotAProtocolPacket(f"missing field(s): {', '.join(missing_common)}")
    message_type = packet_object["type"]
    if message_type not in config.PROTOCOL_EXTRA_FIELDS:
        raise NotAProtocolPacket(f"unknown message type {message_type!r}")
    for number_field in ("seq", "ack", "size"):
        _require_int(packet_object, number_field)
    if not isinstance(packet_object["payload"], str):
        raise NotAProtocolPacket("field 'payload' is not a string")

    notes: list[str] = []
    expected_extra = config.PROTOCOL_EXTRA_FIELDS[message_type]
    present_extra = set(packet_object) - set(config.PROTOCOL_COMMON_FIELDS)
    if expected_extra - present_extra:
        notes.append(f"{message_type} is missing {', '.join(sorted(expected_extra - present_extra))}")
    if present_extra - expected_extra:
        notes.append(f"{message_type} has unexpected field(s) {', '.join(sorted(present_extra - expected_extra))}")
    try:
        payload_bytes = base64.b64decode(packet_object["payload"], validate=True)
    except (binascii.Error, ValueError):
        notes.append("payload is not valid base64")
    else:
        if len(payload_bytes) != packet_object["size"]:
            notes.append(f"size is {packet_object['size']} but the payload holds {len(payload_bytes)} bytes")
    return packet_object, notes


def _number_or_none(value: int) -> int | None:
    """Turn the protocol's "no number" value (-1) into None, so it is shown as empty.

    The exception is the ACK number of a DATA-ACK, where -1 is a real value ("segment 0
    has not arrived yet"); the caller keeps that one (see _to_protocol_packet).
    """
    return None if value == config.PROTOCOL_NO_NUMBER else value


def _to_protocol_packet(packet_row: pd.Series, connection_id: str, packet_object: dict[str, Any]) -> ProtocolPacket:
    """Build one ProtocolPacket from a row of the packet table and its decoded JSON.

    How it works:
    1. seq is kept only for DATA (the segment number) and FIN (the total number of
       segments, protocol.md 1.1). For every other type it is -1, shown as empty.
    2. ack is kept only for DATA-ACK. There -1 is a real value: "segment 0 has not
       arrived yet" (protocol.md D-03), so it is NOT turned into None.
    3. The packets carry no attempt number (protocol.md 1.1), so attempt is None; the
       attempt comes from the client log when one is loaded.
    """
    message_type = packet_object["type"]
    seq = packet_object["seq"] if message_type in (config.PROTOCOL_TYPE_DATA, config.PROTOCOL_TYPE_FIN) else None
    ack = packet_object["ack"] if message_type == config.PROTOCOL_TYPE_DATA_ACK else _number_or_none(packet_object["ack"])
    return ProtocolPacket(
        frame_number=int(packet_row["frame_number"]),
        time_epoch=float(packet_row["time_epoch"]),
        connection_id=connection_id,
        src_addr=str(packet_row["src_addr"]),
        src_port=int(packet_row["src_port"]),
        dst_addr=str(packet_row["dst_addr"]),
        dst_port=int(packet_row["dst_port"]),
        msg_type=message_type,
        seq=seq,
        ack=ack,
        attempt=None,
        payload_size=int(packet_object["size"]),
        frame_length=int(packet_row["length"]),
        # The payload itself is left out: it can be thousands of characters of base64.
        fields={name: value for name, value in packet_object.items() if name != "payload"},
    )


def _decide_client(stream_packets: pd.DataFrame, decoded: dict[int, dict[str, Any]]) -> tuple[flows.Endpoint, flows.Endpoint, str]:
    """Find the client and the server of one protocol connection.

    Args:
        stream_packets: every frame of the UDP stream, in frame order.
        decoded: frame number -> decoded JSON object, for the frames that decoded.

    How it works:
    1. The client is the side that sent the protocol's own SYN (handshake step 1).
       UDP has no SYN flag, so V2's rule (TCP SYN, else port numbers) does not apply.
    2. If the capture started after the SYN, the client is the sender of any type that
       only the client sends (DATA, ACK, FIN).
    3. Otherwise (only server messages seen) the sender of the first frame is used, and
       the rule label says so.
    Syntax: (*pair, label) unpacks the two endpoints of `pair` into a new 3-item tuple.
    """
    def endpoints_of(frame_number: int) -> tuple[flows.Endpoint, flows.Endpoint]:
        """(source, destination) of the frame with this number."""
        row = stream_packets[stream_packets["frame_number"] == frame_number].iloc[0]
        return (flows.Endpoint(str(row["src_addr"]), int(row["src_port"])),
                flows.Endpoint(str(row["dst_addr"]), int(row["dst_port"])))

    for frame_number, packet_object in decoded.items():
        if packet_object["type"] == config.PROTOCOL_TYPE_SYN:
            return (*endpoints_of(frame_number), CLIENT_RULE_PROTOCOL_SYN)
    for frame_number, packet_object in decoded.items():
        if packet_object["type"] in config.PROTOCOL_CLIENT_TYPES:
            return (*endpoints_of(frame_number), CLIENT_RULE_CLIENT_TYPES)
    first_frame = next(iter(decoded))
    return (*endpoints_of(first_frame), CLIENT_RULE_UNKNOWN)


def find_connections(packets: pd.DataFrame) -> list[Connection]:
    """Return every Assignment 3 protocol connection in the capture, in start order.

    Args:
        packets: the packet table from pcap_parser.py (needs the V3 udp_payload column).

    How it works:
    1. Keep the UDP frames that carry a payload, sorted by frame number.
    2. Group them by UDP stream (Wireshark's 5-tuple stream index).
    3. In each stream, try to decode every frame. A stream where no frame decodes is not
       a protocol connection and is skipped (this is how DNS and other traffic are left
       out, without looking at ports).
    4. For a protocol stream, decide the client, then build one ProtocolPacket per
       decoded frame and one UndecodableFrame per frame that failed.
    Syntax: `decoded` is a dict; dicts keep insertion order, so it stays in frame order.
    """
    has_udp_payload = packets["udp_stream"].notna() & (packets["udp_payload"].map(len) > 0)
    udp_frames = packets[has_udp_payload].sort_values("frame_number")
    connections: list[Connection] = []

    for stream_id, stream_packets in udp_frames.groupby("udp_stream", sort=True):
        decoded: dict[int, dict[str, Any]] = {}
        notes: dict[int, list[str]] = {}
        problems: dict[int, str] = {}
        for _, row in stream_packets.iterrows():
            frame_number = int(row["frame_number"])
            try:
                decoded[frame_number], notes[frame_number] = decode_protocol_payload(row["udp_payload"])
            except NotAProtocolPacket as error:
                problems[frame_number] = str(error)
        if not decoded:
            continue

        connection_id = f"UDP-{int(stream_id)}"
        client, server, rule = _decide_client(stream_packets, decoded)
        connection = Connection(connection_id, client.addr, client.port, server.addr, server.port, rule)
        for _, row in stream_packets.iterrows():
            frame_number = int(row["frame_number"])
            if frame_number in decoded:
                connection.packets.append(_to_protocol_packet(row, connection_id, decoded[frame_number]))
                connection.format_notes.extend(f"Frame {frame_number}: {note}" for note in notes[frame_number])
            else:
                connection.undecodable.append(
                    UndecodableFrame(frame_number, float(row["time_epoch"]), problems[frame_number])
                )
        connections.append(connection)

    return sorted(connections, key=lambda connection: connection.start_time)

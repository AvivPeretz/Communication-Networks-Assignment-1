"""Read the client and server logs of the Assignment 3 programs (V3, Section 14).

The Assignment 3 client and server each write a JSON Lines log: one JSON object per
line, starting with "ts" (epoch seconds, the same clock as the capture), "role"
("client" or "server") and "event" (its protocol.md, section 4). The log is the
source of truth for what never reaches the network: packets DROPPED by the loss
emulation, timeouts, attempt numbers, and the window the client was allowed.

This module turns every line into a LogEvent and gives it a `kind` (sent, dropped,
timeout, ...), so transport_flow.py and transport_checks.py work with kinds and never
with the exact event names. A malformed line is reported with its line number and
skipped; it never stops the rest of the file from being read.

Pure functions: no UI and no tshark.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any

import config
from transport_model import (
    KIND_CONFIG, KIND_DROPPED, KIND_OTHER, KIND_QUEUED, KIND_RECEIVED, KIND_RETRANSMIT, KIND_SENT,
    KIND_TIMEOUT, SIDE_CLIENT, SIDE_SERVER, LogEvent,
)

# Event names of the Assignment 3 logs that have a fixed meaning for the dashboard
# (Assignment 3 client.py and server.py). "<TYPE>_SENT" events are recognised by their
# name instead (see sent_packet_type).
EVENT_KINDS: dict[str, str] = {
    "CLIENT_START": KIND_CONFIG,
    "SERVER_START": KIND_CONFIG,
    "DATA_QUEUED": KIND_QUEUED,        # entered the emulated delay queue (not on the wire yet)
    "DROPPED": KIND_DROPPED,           # the loss emulation dropped it before sendto
    "TIMEOUT": KIND_TIMEOUT,           # data timer of the oldest unacknowledged segment
    "HANDSHAKE_TIMEOUT": KIND_TIMEOUT, # no SYN-ACK within one timeout
    "CLOSE_TIMEOUT": KIND_TIMEOUT,     # no FIN-ACK within one timeout
    "RETRANSMIT": KIND_RETRANSMIT,     # the decision to retransmit, with its reason
    "ACK_RECEIVED": KIND_RECEIVED,     # client: a DATA-ACK arrived (new, duplicate, old)
    "DATA_RECEIVED": KIND_RECEIVED,    # server: a DATA arrived
}

# The packet type an event is about, for events that do not carry a "type" field.
# For a timeout it is the packet that must be retransmitted: the data timer resends the
# DATA, the handshake timer resends the SYN, the closing timer resends the FIN.
EVENT_PACKET_TYPES: dict[str, str] = {
    "DATA_QUEUED": config.PROTOCOL_TYPE_DATA,
    "DROPPED": config.PROTOCOL_TYPE_DATA,
    "RETRANSMIT": config.PROTOCOL_TYPE_DATA,
    "TIMEOUT": config.PROTOCOL_TYPE_DATA,
    "HANDSHAKE_TIMEOUT": config.PROTOCOL_TYPE_SYN,
    "CLOSE_TIMEOUT": config.PROTOCOL_TYPE_FIN,
    "DATA_RECEIVED": config.PROTOCOL_TYPE_DATA,
}


@dataclass
class LogReading:
    """The result of reading one or more log files.

    Attributes:
        events: every understood line, sorted by time.
        problems: one sentence per line that could not be read (file and line number).
        files: the names of the files that were read.
    """

    events: list[LogEvent] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)

    @property
    def sides(self) -> list[str]:
        """The sides ("client", "server") that at least one event belongs to."""
        return sorted({event.side for event in self.events})


def _optional_int(record: dict[str, Any], name: str) -> int | None:
    """Read an integer field, or None if it is missing, -1 ("no number") or not an integer.

    Syntax: isinstance(value, bool) is excluded first, because True is also an int in Python.
    """
    value = record.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return None if value == config.PROTOCOL_NO_NUMBER else value


def sent_packet_type(event_name: str) -> str | None:
    """The packet type of a "<TYPE>_SENT" event name, or None for any other name.

    Examples: "DATA_SENT" -> "DATA", "DATA-ACK_SENT" -> "DATA-ACK",
    "HANDSHAKE_SYN_SENT" -> None ("HANDSHAKE_SYN" is not a packet type: it is a progress
    message; the SYN itself is logged as "SYN_SENT").

    Syntax: str.removesuffix() returns the text without the given ending (Python 3.9+).
    """
    if not event_name.endswith(config.LOG_SENT_SUFFIX):
        return None
    packet_type = event_name.removesuffix(config.LOG_SENT_SUFFIX)
    return packet_type if packet_type in config.PROTOCOL_EXTRA_FIELDS else None


def classify_event(record: dict[str, Any]) -> str:
    """Return the kind of one log record (one of the KIND_* constants).

    How it works:
    1. "<TYPE>_SENT", where <TYPE> is one of the seven packet types, is a transmitted
       packet: the only kind that matches a frame.
    2. Otherwise the name is looked up in EVENT_KINDS; unknown names are KIND_OTHER, so
       they are kept and shown but never used by the checks.
    """
    event_name = record[config.LOG_FIELD_EVENT]
    if sent_packet_type(event_name) is not None:
        return KIND_SENT
    return EVENT_KINDS.get(event_name, KIND_OTHER)


def _to_event(record: dict[str, Any], file_name: str, line_number: int) -> LogEvent:
    """Build one LogEvent from a parsed log line.

    How it works:
    1. The side comes from "role", the time from "ts". The packet type comes from the
       "type" field, or from the event name: "DATA_SENT" has no "type" field, and
       DROPPED, DATA_QUEUED, RETRANSMIT and the timeouts imply theirs (EVENT_PACKET_TYPES).
    2. The packet numbers follow the same rule as the decoder: -1 means "none", except
       the ACK of a DATA-ACK, where -1 is a real value ("segment 0 not yet received").
    """
    # The packet type: the "type" field when present, else from a "<TYPE>_SENT" name,
    # else the type implied by the event name (e.g. DROPPED is always about a DATA).
    event_name = record[config.LOG_FIELD_EVENT]
    packet_type = record.get(config.LOG_FIELD_TYPE)
    if not isinstance(packet_type, str):
        packet_type = sent_packet_type(event_name) or EVENT_PACKET_TYPES.get(event_name)
    ack = _optional_int(record, config.LOG_FIELD_ACK)
    if packet_type == config.PROTOCOL_TYPE_DATA_ACK and record.get(config.LOG_FIELD_ACK) == config.PROTOCOL_NO_NUMBER:
        ack = config.PROTOCOL_NO_NUMBER
    reason = record.get(config.LOG_FIELD_REASON)
    return LogEvent(
        file_name=file_name,
        line_number=line_number,
        side=record[config.LOG_FIELD_ROLE],
        time_epoch=float(record[config.LOG_FIELD_TIME]),
        event=record[config.LOG_FIELD_EVENT],
        msg_type=packet_type,
        seq=_optional_int(record, config.LOG_FIELD_SEQ),
        ack=ack,
        attempt=_optional_int(record, config.LOG_FIELD_ATTEMPT),
        in_flight=_optional_int(record, config.LOG_FIELD_IN_FLIGHT),
        allowed_window=_optional_int(record, config.LOG_FIELD_ALLOWED_WINDOW),
        reason=str(reason) if reason is not None else None,
        kind=classify_event(record),
        fields=record,
    )


def _line_problem(record: Any) -> str | None:
    """Return why a parsed line is not a valid log record, or None if it is valid.

    A valid record is a JSON object with a numeric "ts", a "role" of client or server,
    and a text "event".
    """
    if not isinstance(record, dict):
        return "not a JSON object"
    time_value = record.get(config.LOG_FIELD_TIME)
    if isinstance(time_value, bool) or not isinstance(time_value, (int, float)) or not math.isfinite(time_value):
        return f"'{config.LOG_FIELD_TIME}' is missing or not a number"
    if record.get(config.LOG_FIELD_ROLE) not in (SIDE_CLIENT, SIDE_SERVER):
        return f"'{config.LOG_FIELD_ROLE}' is not 'client' or 'server'"
    if not isinstance(record.get(config.LOG_FIELD_EVENT), str):
        return f"'{config.LOG_FIELD_EVENT}' is missing"
    return None


def parse_log_text(text: str, file_name: str) -> tuple[list[LogEvent], list[str]]:
    """Read the text of one log file.

    Returns:
        (events, problems): the understood lines, and one sentence per bad line.

    How it works:
    1. Go over the lines; enumerate(..., start=1) numbers them from 1, as an editor does.
    2. Skip empty lines. Parse each other line with json.loads.
    3. A line that is not JSON, or misses ts / role / event, becomes a problem
       ("client.jsonl line 12: not valid JSON") and is skipped.
    """
    events: list[LogEvent] = []
    problems: list[str] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"{file_name} line {line_number}: not valid JSON")
            continue
        problem = _line_problem(record)
        if problem is not None:
            problems.append(f"{file_name} line {line_number}: {problem}")
            continue
        events.append(_to_event(record, file_name, line_number))
    return events, problems


def read_logs(files: list[tuple[str, bytes]]) -> LogReading:
    """Read several log files (for example the client log and the server log).

    Args:
        files: (file name, file content) pairs, as uploaded.

    How it works:
    1. Decode each file as UTF-8 (a file that is not text becomes one problem).
    2. Parse it with parse_log_text and collect the events and problems.
    3. Sort all events by time, then by file and line, so client and server events
       interleave in the order they happened.
    """
    reading = LogReading()
    for file_name, content in files:
        reading.files.append(file_name)
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            reading.problems.append(f"{file_name}: not a UTF-8 text file, so it was not read")
            continue
        events, problems = parse_log_text(text, file_name)
        if not events and not problems:
            reading.problems.append(f"{file_name}: the file is empty")
        reading.events.extend(events)
        reading.problems.extend(problems)
    reading.events.sort(key=lambda event: (event.time_epoch, event.file_name, event.line_number))
    return reading

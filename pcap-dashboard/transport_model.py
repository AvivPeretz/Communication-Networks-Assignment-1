"""The records shared by the V3 transport protocol modules (Assignment 3, Part 2).

Version 3 reads two sources about one run of the Assignment 3 protocol:

* the capture (PCAP), decoded packet by packet by transport_decoder.py, and
* the client and server logs (JSON Lines), read by transport_log.py.

Both are turned into the small records below, so the rest of the code
(transport_flow.py builds the message table, transport_checks.py runs the checks)
never has to know the exact JSON field names. Those names live in config.py and are
used only by the decoder and the log reader.

This module holds data definitions only: no logic, no UI, no tshark.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Where a row of the message table came from (shown in the "Source" column).
SOURCE_PCAP = "PCAP"
SOURCE_LOG = "Log"
SOURCE_BOTH = "PCAP + Log"

# The three results a check can have (Section 15 of the assignment).
STATUS_PASS = "PASS"
STATUS_WARNING = "WARNING"
STATUS_FAIL = "FAIL"

# The two sides of a connection. A log file belongs to one side.
SIDE_CLIENT = "client"
SIDE_SERVER = "server"


@dataclass(frozen=True)
class ProtocolPacket:
    """One captured frame that decoded as an Assignment 3 protocol packet.

    Attributes:
        frame_number: Wireshark's frame number.
        time_epoch: capture time in seconds since 1970 (comparable with log times).
        connection_id: the UDP stream the frame belongs to, e.g. "UDP-0".
        src_addr, src_port, dst_addr, dst_port: who sent it to whom.
        msg_type: the protocol message type, e.g. "DATA" or "ACK".
        seq: sequence number, or None when the type has none.
        ack: acknowledgement number, or None when the type has none.
        attempt: transmission attempt (1 = first), or None when the packet does not carry it.
        payload_size: number of application bytes the packet carries (0 for control packets).
        frame_length: length of the whole frame on the wire, headers included.
        fields: every decoded field, kept for display ("raw" view).

    In plain English: one row of "what crossed the network", already decoded.
    @dataclass writes __init__ for us; frozen=True makes the record read-only, so no
    later step can change what was captured by mistake.
    """

    frame_number: int
    time_epoch: float
    connection_id: str
    src_addr: str
    src_port: int
    dst_addr: str
    dst_port: int
    msg_type: str
    seq: int | None
    ack: int | None
    attempt: int | None
    payload_size: int
    frame_length: int
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LogEvent:
    """One line of a client or server log, already understood.

    Attributes:
        file_name: the log file it came from.
        line_number: its line in that file (1 = first line), used as evidence.
        side: SIDE_CLIENT or SIDE_SERVER.
        time_epoch: the event time in seconds since 1970.
        event: the event name exactly as written in the log.
        msg_type, seq, ack, attempt: the packet the event is about, when it has one.
        in_flight: segments in flight that the client recorded with a DATA event.
        allowed_window: the window that was allowed at that moment.
        reason: why it happened, e.g. the reason of a retransmission.
        fields: the whole JSON object of the line.

    In plain English: one event the program itself wrote down, such as "sent DATA 7"
    or "timeout on 4". field(default_factory=dict) gives every event its own new
    dict (a shared default dict would be a classic Python bug).
    """

    file_name: str
    line_number: int
    side: str
    time_epoch: float
    event: str
    msg_type: str | None = None
    seq: int | None = None
    ack: int | None = None
    attempt: int | None = None
    in_flight: int | None = None
    allowed_window: int | None = None
    reason: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)

    @property
    def reference(self) -> str:
        """A short label that points to this line, e.g. "client.log line 57 (sent)".

        Syntax: @property lets callers write event.reference (no parentheses), as if
        it were a stored field, while the text is built on demand.
        """
        return f"{self.file_name} line {self.line_number} ({self.event})"


@dataclass(frozen=True)
class Evidence:
    """The proof behind one finding: a frame, a log line, or both.

    Attributes:
        time_epoch: when it happened (seconds since 1970), or None if unknown.
        frame_number: the captured frame, or None (a DROPPED packet has no frame).
        log_reference: the log line (LogEvent.reference), or None.
        detail: what this item shows, in one sentence.
        expected: the value the specification requires, when there is one.
        actual: the value that was observed.

    Every FAIL and every WARNING about a specific event carries at least one of these,
    so the user can open that frame in Wireshark or that line in the log.
    """

    time_epoch: float | None
    frame_number: int | None
    log_reference: str | None
    detail: str
    expected: str = ""
    actual: str = ""


@dataclass(frozen=True)
class CheckResult:
    """The result of one automatic check (Section 15).

    Attributes:
        title: the question the check answers, e.g. "Do the sequence numbers advance?".
        status: STATUS_PASS, STATUS_WARNING or STATUS_FAIL.
        explanation: a short explanation of the status: what was verified and what was not.
        evidence: the frames or log events behind the status (empty for a clean PASS).
    """

    title: str
    status: str
    explanation: str
    evidence: list[Evidence] = field(default_factory=list)


@dataclass(frozen=True)
class UndecodableFrame:
    """A UDP frame of a protocol connection that did not decode as a protocol packet.

    Attributes:
        frame_number, time_epoch: where it is in the capture.
        problem: why decoding failed, in one sentence (e.g. "not valid JSON").

    Such a frame is reported in the message table instead of being silently skipped.
    """

    frame_number: int
    time_epoch: float
    problem: str


@dataclass
class Connection:
    """One connection of the Assignment 3 protocol found in the capture.

    Attributes:
        connection_id: the UDP stream, e.g. "UDP-0".
        client_addr, client_port: the side that opened the connection.
        server_addr, server_port: the other side.
        client_rule: how the client was found, e.g. "sender of the protocol's SYN".
        packets: the decoded frames, in frame order.
        undecodable: frames of the same UDP stream that did not decode.
        format_notes: packets that decoded but break the documented format (one line each).

    Not frozen: the decoder fills the lists while it reads the capture.
    """

    connection_id: str
    client_addr: str
    client_port: int
    server_addr: str
    server_port: int
    client_rule: str
    packets: list[ProtocolPacket] = field(default_factory=list)
    undecodable: list[UndecodableFrame] = field(default_factory=list)
    format_notes: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        """A readable name for the connection selector, e.g. "UDP-0: 127.0.0.1:50000 → 127.0.0.1:9000"."""
        return (f"{self.connection_id}: {self.client_addr}:{self.client_port} → "
                f"{self.server_addr}:{self.server_port}")

    @property
    def start_time(self) -> float:
        """Capture time of the first decoded packet of the connection."""
        return self.packets[0].time_epoch

    @property
    def end_time(self) -> float:
        """Capture time of the last decoded packet of the connection."""
        return self.packets[-1].time_epoch

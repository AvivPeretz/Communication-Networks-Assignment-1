"""Rebuild the message flow of one Assignment 3 connection and mark its events (V3, Section 14).

Input: one Connection from transport_decoder.py (what crossed the network) and,
optionally, the LogEvents of the client and/or server log from transport_log.py
(what the programs did, including what never reached the network).

Output: a FlowReconstruction with
* rows: the message table in time order, one row per frame, plus log-only rows for
  DROPPED packets, timeouts and "sent" events that have no frame;
* gaps: every hole in the received sequence, with the frames that opened and closed it;
* link: how the log lines up with the capture.

The marks (Section 14), with the rules this module follows:
* retransmission: the CLIENT sent the same sequence number again. With a log, the
  attempt number decides (attempt > 1). This also finds a retransmission whose first
  attempt was dropped, which appears only once in the capture.
* duplicate message: the SERVER received a sequence number it already had, i.e. a
  DATA frame whose number already appeared in an earlier frame. If the first attempt
  was dropped, the retransmission is NOT a duplicate.
* duplicate ACK: a DATA-ACK that repeats the current highest ACK number (including -1,
  "segment 0 has not arrived yet", protocol.md D-03). A lower number is an old ACK.
* gap: a segment arrived while an earlier one was missing; the gap closes when the last
  missing segment arrives.

Pure functions: no UI and no tshark.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field

import config
from transport_model import (
    KIND_DROPPED, KIND_SENT, KIND_TIMEOUT, SIDE_CLIENT, SIDE_SERVER, SOURCE_BOTH, SOURCE_LOG,
    Connection, Gap, LinkReport, LogEvent, MessageRow, ProtocolPacket,
)

DIRECTION_CLIENT_TO_SERVER = "client → server"
DIRECTION_SERVER_TO_CLIENT = "server → client"
DIRECTION_CLIENT_LOG = "client (log only)"
DIRECTION_SERVER_LOG = "server (log only)"

# Type shown for a frame of a protocol connection that could not be decoded.
UNDECODABLE_TYPE = "(undecodable)"


@dataclass
class FlowReconstruction:
    """Everything transport_flow.py works out for one connection.

    Attributes:
        connection: the connection it describes.
        rows: the message table, in time order.
        gaps: the holes in the received sequence, in the order they opened.
        link: how the log lines up with the capture (empty when no log is loaded).
        log_events: the log events used for this connection (empty without a log).
        links: frame number -> the log "sent" event linked to that frame.
        logs_loaded: True when any log event was passed in, even if none of them
            belongs to this connection (a log of another run is loaded but not used).
    """

    connection: Connection
    rows: list[MessageRow]
    gaps: list[Gap]
    link: LinkReport
    log_events: list[LogEvent] = field(default_factory=list)
    links: dict[int, LogEvent] = field(default_factory=dict)
    logs_loaded: bool = False

    def frame_of(self, event: LogEvent) -> int | None:
        """The frame linked to a log event, or None (a DROPPED event never has one).

        How it works: search the links for this exact event. `is` compares identity:
        the very same LogEvent object, not just an equal one.
        """
        for frame_number, linked in self.links.items():
            if linked is event:
                return frame_number
        return None


# --- Small helpers ------------------------------------------------------------------------


def sender_side(connection: Connection, packet: ProtocolPacket) -> str:
    """Return SIDE_CLIENT if the client sent this packet, otherwise SIDE_SERVER.

    Why both address AND port: on loopback both programs have address 127.0.0.1.
    """
    sent_by_client = packet.src_addr == connection.client_addr and packet.src_port == connection.client_port
    return SIDE_CLIENT if sent_by_client else SIDE_SERVER


def _link_key(side: str, msg_type: str | None, seq: int | None, ack: int | None) -> tuple:
    """The identity used to pair a log "sent" event with a frame.

    How it works:
    1. A DATA or FIN is identified by its sequence number, a DATA-ACK by its ACK number.
    2. The other types (SYN, SYN-ACK, ACK, FIN-ACK) carry no number, so only the side
       and the type identify them; repeated ones are told apart by their order.
    """
    if msg_type in (config.PROTOCOL_TYPE_DATA, config.PROTOCOL_TYPE_FIN):
        return (side, msg_type, seq)
    if msg_type == config.PROTOCOL_TYPE_DATA_ACK:
        return (side, msg_type, ack)
    return (side, msg_type)


def within_capture(connection: Connection, time_epoch: float) -> bool:
    """True when a moment lies inside the recorded part of the connection.

    The span is the connection's first to last frame, widened by LOG_MATCH_TOLERANCE_S,
    because a "sent" event is written just after its frame leaves.
    """
    return (connection.start_time - config.LOG_MATCH_TOLERANCE_S
            <= time_epoch <= connection.end_time + config.LOG_MATCH_TOLERANCE_S)


def events_for_connection(connection: Connection, log_events: list[LogEvent]) -> list[LogEvent]:
    """Keep the log events that happened during this connection (with a margin).

    How it works: an event counts if its time is between the connection's first frame
    minus LOG_CONNECTION_MARGIN_S and its last frame plus the margin. A log from a
    different run therefore gives an empty list, which the caller reports.
    """
    earliest = connection.start_time - config.LOG_CONNECTION_MARGIN_S
    latest = connection.end_time + config.LOG_CONNECTION_MARGIN_S
    return [event for event in log_events if earliest <= event.time_epoch <= latest]


# --- Linking the log to the frames (Section 14, R4) -----------------------------------------


def link_log_to_frames(connection: Connection, log_events: list[LogEvent]) -> tuple[dict[int, LogEvent], LinkReport]:
    """Pair every log "sent" event with the frame it produced.

    Returns:
        (frame number -> linked event, LinkReport).

    How it works:
    1. Only "sent" events can match a frame. "Queued" means the packet entered the
       emulated delay queue and is not on the wire yet; DROPPED never reaches it.
    2. Frames and sent events are grouped by connection side, type and number
       (_link_key). Within one group, the k-th event (in log order) is paired with the
       k-th frame (in capture order): order of appearance, not nearest time.
    3. Time only confirms a pair: if the two times differ by more than
       LOG_MATCH_TOLERANCE_S, the pair is kept but reported as a time mismatch.
    4. Leftover events ("sent" but no frame) and leftover frames of a side whose log is
       loaded (a frame but no "sent" event) are reported, never hidden. A leftover event
       before the first or after the last frame is counted apart (outside_capture): a
       capture that starts or ends in the middle of the connection did not record it.
    5. If the log has sent events but none of them matched, or most links disagree in
       time, the log probably belongs to another run; a note says so.
    Syntax: defaultdict(list) is a dict that creates an empty list the first time a key
    is used, so frames_by_key[key].append(...) needs no "if key not in" check.
    zip(a, b) pairs the items of two lists and stops at the shorter one.
    """
    report = LinkReport(sides_loaded=sorted({event.side for event in log_events}))
    frames_by_key: dict[tuple, list[ProtocolPacket]] = defaultdict(list)
    for packet in connection.packets:
        side = sender_side(connection, packet)
        frames_by_key[_link_key(side, packet.msg_type, packet.seq, packet.ack)].append(packet)

    sent_events = sorted(
        (event for event in log_events if event.kind == KIND_SENT and event.msg_type),
        key=lambda event: (event.time_epoch, event.file_name, event.line_number),
    )
    events_by_key: dict[tuple, list[LogEvent]] = defaultdict(list)
    for event in sent_events:
        events_by_key[_link_key(event.side, event.msg_type, event.seq, event.ack)].append(event)

    links: dict[int, LogEvent] = {}
    for key in set(frames_by_key) | set(events_by_key):
        frames, events = frames_by_key.get(key, []), events_by_key.get(key, [])
        for packet, event in zip(frames, events):
            links[packet.frame_number] = event
            difference = abs(packet.time_epoch - event.time_epoch)
            if difference > config.LOG_MATCH_TOLERANCE_S:
                report.time_mismatches.append((packet.frame_number, event, difference))
        # A leftover event outside the recorded span is not "missing from the capture":
        # the recording simply did not cover that moment.
        for event in events[len(frames):]:
            target = report.unmatched_events if within_capture(connection, event.time_epoch) else report.outside_capture
            target.append(event)
        # A frame without an event is only suspicious if that side's log is loaded.
        if key[0] in report.sides_loaded:
            report.unmatched_frames.extend(frames[len(events):])

    report.matched = len(links)
    report.unmatched_events.sort(key=lambda event: event.time_epoch)
    report.outside_capture.sort(key=lambda event: event.time_epoch)
    report.unmatched_frames.sort(key=lambda packet: packet.frame_number)
    report.time_mismatches.sort(key=lambda item: item[0])
    if sent_events and report.matched == 0:
        report.notes.append("No 'sent' event of the log matches a frame of this connection: "
                            "the log probably comes from a different run.")
    elif report.matched and len(report.time_mismatches) > report.matched / 2:
        report.notes.append("Most linked events are more than "
                            f"{config.LOG_MATCH_TOLERANCE_S} s away from their frames: "
                            "the log may come from a different run.")
    return links, report


# --- Rows ----------------------------------------------------------------------------------------


def _frame_row(connection: Connection, packet: ProtocolPacket, linked: LogEvent | None) -> MessageRow:
    """The message-table row of one decoded frame, with log values when it is linked.

    How it works: the PCAP gives time, frame, direction, type, numbers and sizes. A linked
    "sent" event adds the attempt number (the packets carry none) and its reference, and
    the source becomes "PCAP + Log".
    """
    side = sender_side(connection, packet)
    row = MessageRow(
        time_epoch=packet.time_epoch, frame_number=packet.frame_number,
        direction=DIRECTION_CLIENT_TO_SERVER if side == SIDE_CLIENT else DIRECTION_SERVER_TO_CLIENT,
        msg_type=packet.msg_type, seq=packet.seq, ack=packet.ack,
        payload_size=packet.payload_size, frame_length=packet.frame_length,
    )
    if linked is not None:
        row.source = SOURCE_BOTH
        row.log_reference = linked.reference
        if linked.attempt is not None:
            row.attempt, row.attempt_from_log = linked.attempt, True
    return row


def _log_row(event: LogEvent, msg_type: str, mark: str, note: str = "") -> MessageRow:
    """A row for a log event that has no frame (DROPPED, timeout, sent but not captured)."""
    return MessageRow(
        time_epoch=event.time_epoch, frame_number=None,
        direction=DIRECTION_CLIENT_LOG if event.side == SIDE_CLIENT else DIRECTION_SERVER_LOG,
        msg_type=msg_type, seq=event.seq, ack=event.ack,
        attempt=event.attempt, attempt_from_log=event.attempt is not None,
        marks=[mark], source=SOURCE_LOG, log_reference=event.reference, note=note,
    )


def neighbour_frames_note(connection: Connection, time_epoch: float) -> str:
    """Name the frames just before and just after a moment, e.g. "Between frame 41 and frame 42."

    A DROPPED packet has no frame, so these neighbours show where it belongs in the
    capture.
    """
    before = [packet.frame_number for packet in connection.packets if packet.time_epoch <= time_epoch]
    after = [packet.frame_number for packet in connection.packets if packet.time_epoch > time_epoch]
    before_text = f"frame {before[-1]}" if before else "the start of the capture"
    after_text = f"frame {after[0]}" if after else "the end of the capture"
    return f"Between {before_text} and {after_text}."


# --- Marks ---------------------------------------------------------------------------------------


def _is_client_data(row: MessageRow) -> bool:
    """True for a DATA transmission by the client: a frame, a DROPPED event or a sent event."""
    return row.msg_type == config.PROTOCOL_TYPE_DATA and row.direction in (DIRECTION_CLIENT_TO_SERVER, DIRECTION_CLIENT_LOG)


def mark_retransmissions(rows: list[MessageRow]) -> None:
    """Add MARK_RETRANSMISSION to every client DATA transmission that is not the first.

    How it works:
    1. Walk the client's DATA transmissions in time order: frames, DROPPED events and
       "sent" events without a frame.
    2. With an attempt number (from the log) the rule is exact: attempt > 1.
    3. Without one, the PCAP rule is used: the client already sent this number earlier.
       It cannot see a retransmission whose first attempt was dropped, which is why the
       log is needed for that case.
    """
    sent_before: set[int] = set()
    for row in rows:
        if not _is_client_data(row) or row.seq is None:
            continue
        is_repeat = row.attempt > 1 if row.attempt is not None else row.seq in sent_before
        if is_repeat:
            row.marks.append(config.MARK_RETRANSMISSION)
        sent_before.add(row.seq)


def mark_duplicates(rows: list[MessageRow]) -> None:
    """Add MARK_DUPLICATE to DATA frames whose sequence number the server already received.

    How it works: only frames count, because only frames reached the server (the loss
    emulation drops packets BEFORE sending, so every captured DATA frame was delivered on
    loopback). A number seen in an earlier DATA frame is a duplicate.
    """
    received: set[int] = set()
    for row in rows:
        if row.frame_number is None or row.direction != DIRECTION_CLIENT_TO_SERVER:
            continue
        if row.msg_type != config.PROTOCOL_TYPE_DATA or row.seq is None:
            continue
        if row.seq in received:
            row.marks.append(config.MARK_DUPLICATE)
        received.add(row.seq)


def mark_acks(rows: list[MessageRow]) -> None:
    """Add MARK_DUPLICATE_ACK or MARK_OLD_ACK to the server's DATA-ACK frames.

    How it works:
    1. Keep the highest ACK number the server has sent so far (none before the first).
    2. An ACK equal to it repeats it: a duplicate ACK. This includes -1 repeated before
       segment 0 arrives ("still waiting for segment 0").
    3. An ACK below it goes backwards: an old ACK.
    4. A higher ACK is new and becomes the highest.
    """
    highest: int | None = None
    for row in rows:
        if row.frame_number is None or row.msg_type != config.PROTOCOL_TYPE_DATA_ACK or row.ack is None:
            continue
        if highest is not None and row.ack == highest:
            row.marks.append(config.MARK_DUPLICATE_ACK)
        elif highest is not None and row.ack < highest:
            row.marks.append(config.MARK_OLD_ACK)
        else:
            highest = row.ack


def find_gaps(data_frames: list[ProtocolPacket], first_seq: int) -> list[Gap]:
    """Find every hole in the sequence of DATA frames received by the server.

    Args:
        data_frames: the client's DATA frames, in capture order.
        first_seq: the number the transfer starts at (0, or the first number seen when
            the capture starts in the middle of the transfer).

    How it works:
    1. Keep the set of received numbers and the highest contiguous number
       (`contiguous`: all of first_seq..contiguous have arrived).
    2. When a number arrives above contiguous + 1, the numbers between that have not
       arrived and are not already part of an open gap form a new gap, opened by this
       frame.
    3. After each arrival, every open gap whose missing numbers have all arrived is
       closed by this frame.
    4. A gap still open at the end of the capture keeps closed_frame = None.
    Syntax: all(number in received for number in gap.missing) is True only when every
    missing number has arrived (a generator expression inside all()). The set
    comprehension with two "for" parts flattens the missing lists of all open gaps.
    """
    received: set[int] = set()
    contiguous = first_seq - 1
    gaps: list[Gap] = []
    for packet in data_frames:
        if packet.seq is None or packet.seq in received:
            continue
        already_in_a_gap = {number for gap in gaps if gap.closed_frame is None for number in gap.missing}
        missing = [number for number in range(contiguous + 1, packet.seq)
                   if number not in received and number not in already_in_a_gap]
        if missing:
            gaps.append(Gap(missing=missing, opened_frame=packet.frame_number, opened_time=packet.time_epoch))
        received.add(packet.seq)
        while contiguous + 1 in received:
            contiguous += 1
        for gap in gaps:
            if gap.closed_frame is None and all(number in received for number in gap.missing):
                gap.closed_frame, gap.closed_time = packet.frame_number, packet.time_epoch
    return gaps


def _mark_gaps(rows: list[MessageRow], gaps: list[Gap]) -> None:
    """Write the gap marks on the frames that opened and closed each gap.

    The mark names the missing numbers, e.g. "gap opened (missing 3, 4)", and the
    closing frame says which gap it closed, e.g. "gap closed (3, 4; opened in frame 17)".
    """
    rows_by_frame = {row.frame_number: row for row in rows if row.frame_number is not None}
    for gap in gaps:
        numbers = ", ".join(str(number) for number in gap.missing)
        rows_by_frame[gap.opened_frame].marks.append(f"{config.MARK_GAP_OPENED} (missing {numbers})")
        if gap.closed_frame is not None:
            rows_by_frame[gap.closed_frame].marks.append(
                f"{config.MARK_GAP_CLOSED} ({numbers}; opened in frame {gap.opened_frame})"
            )


def connection_has_syn(connection: Connection) -> bool:
    """True when the capture contains the connection's SYN (it saw the start)."""
    return any(packet.msg_type == config.PROTOCOL_TYPE_SYN for packet in connection.packets)


def first_sequence_number(connection: Connection) -> int:
    """The number the transfer starts at: 0, or the lowest DATA number seen if the capture
    started after the SYN (so segments before the capture are not reported as a gap).
    """
    data_numbers = [packet.seq for packet in connection.packets
                    if packet.msg_type == config.PROTOCOL_TYPE_DATA and packet.seq is not None]
    if connection_has_syn(connection) or not data_numbers:
        return config.PROTOCOL_FIRST_SEQ
    return min(data_numbers)


def client_data_frames(connection: Connection) -> list[ProtocolPacket]:
    """The client's DATA frames, in capture order."""
    return [packet for packet in connection.packets
            if packet.msg_type == config.PROTOCOL_TYPE_DATA and sender_side(connection, packet) == SIDE_CLIENT]


# --- The whole table -----------------------------------------------------------------------------


def build_flow(connection: Connection, log_events: list[LogEvent] | None = None) -> FlowReconstruction:
    """Rebuild the message flow of one connection: rows, marks, gaps and the log link.

    Args:
        connection: from transport_decoder.find_connections().
        log_events: events from transport_log.py (client and/or server), or None.

    How it works:
    1. Keep only the log events within this connection's time span, and link the
       "sent" events to frames.
    2. One row per decoded frame and per undecodable frame.
    3. Log-only rows, within the recorded span: DROPPED packets (with the frames just
       before and after), timeouts, and "sent" events that have no frame.
    4. Sort all rows by time. A row without a frame sorts by its log time; math.inf puts
       it after a frame with the same time.
    5. Add the marks: retransmissions, duplicates, ACK marks, gaps, and the two link
       problems ("sent in log, not in capture", "no sent event in log").
    """
    events = events_for_connection(connection, log_events or [])
    links, link = link_log_to_frames(connection, events)
    if log_events and not events:
        link.notes.append("No log event falls within this connection's time span "
                          f"(±{config.LOG_CONNECTION_MARGIN_S:g} s): the log comes from a different run "
                          "or a different connection, so it was not used.")

    rows = [_frame_row(connection, packet, links.get(packet.frame_number)) for packet in connection.packets]
    rows += [
        MessageRow(time_epoch=frame.time_epoch, frame_number=frame.frame_number, direction="",
                   msg_type=UNDECODABLE_TYPE, marks=[config.MARK_UNDECODABLE], note=frame.problem)
        for frame in connection.undecodable
    ]
    # Log-only rows are shown for the recorded span only; the checks still use every event.
    for event in (event for event in events if within_capture(connection, event.time_epoch)):
        if event.kind == KIND_DROPPED:
            rows.append(_log_row(event, event.msg_type or config.PROTOCOL_TYPE_DATA, config.MARK_DROPPED,
                                 neighbour_frames_note(connection, event.time_epoch)))
        elif event.kind == KIND_TIMEOUT:
            rows.append(_log_row(event, "TIMEOUT", config.MARK_TIMEOUT,
                                 neighbour_frames_note(connection, event.time_epoch)))
    for event in link.unmatched_events:
        rows.append(_log_row(event, event.msg_type or "", config.MARK_NOT_CAPTURED,
                             neighbour_frames_note(connection, event.time_epoch)))
    if link.outside_capture:
        link.notes.append(f"{len(link.outside_capture)} \"sent\" event(s) of the log happened before the first or "
                          "after the last frame of this connection: the capture did not record that part. "
                          "They are used by the checks but not listed in the table.")
    rows.sort(key=lambda row: (row.time_epoch, row.frame_number if row.frame_number is not None else math.inf))

    mark_retransmissions(rows)
    mark_duplicates(rows)
    mark_acks(rows)
    gaps = find_gaps(client_data_frames(connection), first_sequence_number(connection))
    _mark_gaps(rows, gaps)
    unmatched_frame_numbers = {packet.frame_number for packet in link.unmatched_frames}
    for row in rows:
        if row.frame_number in unmatched_frame_numbers:
            row.marks.append(config.MARK_NO_LOG_EVENT)
    return FlowReconstruction(connection=connection, rows=rows, gaps=gaps, link=link,
                              log_events=events, links=links, logs_loaded=bool(log_events))

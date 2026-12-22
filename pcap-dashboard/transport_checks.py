"""The automatic checks of the Assignment 3 run (V3, Section 15).

Three questions, each answered with PASS, WARNING or FAIL, a short explanation, and
the evidence (frames and log events) behind the answer:

A. Do the sequence numbers advance as they should?      check_sequence_numbers
B. Did the client send more than the window allows?      check_window
C. Did a timeout lead to a retransmission as required?   check_timeouts

The meaning of the three results is strict:
* PASS    = verified: the evidence needed for the rule was present and the rule held.
            Never "no data".
* WARNING = not fully verifiable (no log, capture cut short) or a notable event that is
            not a violation; it says what was and was not verified.
* FAIL    = there is evidence of a violation, and the evidence shows where.

Input is a FlowReconstruction from transport_flow.py. Pure functions: no UI, no tshark.
"""

from __future__ import annotations

import math

import config
import transport_flow
from transport_flow import FlowReconstruction
from transport_model import (
    KIND_DROPPED, KIND_QUEUED, KIND_SENT, KIND_TIMEOUT, SIDE_CLIENT, STATUS_FAIL, STATUS_PASS, STATUS_WARNING,
    CheckResult, Evidence, LogEvent, ProtocolPacket,
)

TITLE_SEQUENCE = "A. Do the sequence numbers advance as they should?"
TITLE_WINDOW = "B. Did the client send more than the window allows?"
TITLE_TIMEOUT = "C. Did a timeout lead to a retransmission as required?"



# --- Small helpers ------------------------------------------------------------------------------


def _status(failures: list[Evidence], warnings: list[Evidence], unverified: bool = False) -> str:
    """FAIL if there is any failure, WARNING if any warning or something unverified, else PASS."""
    if failures:
        return STATUS_FAIL
    if warnings or unverified:
        return STATUS_WARNING
    return STATUS_PASS


def _packet_evidence(packet: ProtocolPacket, detail: str, expected: str = "", actual: str = "") -> Evidence:
    """Evidence that points at one captured frame."""
    return Evidence(packet.time_epoch, packet.frame_number, None, detail, expected, actual)


def _event_evidence(flow: FlowReconstruction, event: LogEvent, detail: str,
                    expected: str = "", actual: str = "") -> Evidence:
    """Evidence that points at one log line, and at its frame when it is linked to one."""
    return Evidence(event.time_epoch, flow.frame_of(event), event.reference, detail, expected, actual)


def _client_events(flow: FlowReconstruction) -> list[LogEvent]:
    """The client's log events for this connection, in time order."""
    return [event for event in flow.log_events if event.side == SIDE_CLIENT]


def _data_transmissions(flow: FlowReconstruction) -> list[LogEvent]:
    """Every DATA transmission the client logged: each one ends either "sent" or DROPPED.

    "Queued" events are not counted: a queued packet becomes exactly one of the two, so
    counting it as well would count every transmission twice.
    """
    return [event for event in _client_events(flow)
            if event.kind in (KIND_SENT, KIND_DROPPED) and event.msg_type == config.PROTOCOL_TYPE_DATA]


def _transmission_decisions(flow: FlowReconstruction) -> list[LogEvent]:
    """Every DATA transmission at the moment the client DECIDED it: one event each, in that order.

    How it works:
    1. The Assignment 3 client logs DATA_QUEUED (into the emulated delay queue) or
       DROPPED (by the loss emulation) at the moment it hands a segment to the network.
       DATA_SENT comes later, when the delay is over. So a segment dropped at once can be
       logged BEFORE an earlier segment's DATA_SENT, although it was decided after it.
    2. The order of new segments is the order of these decisions, so it is read from
       DATA_QUEUED + DROPPED.
    3. A log without any "queued" event (no delay queue) falls back to "sent" + DROPPED.
    """
    events = [event for event in _client_events(flow) if event.msg_type == config.PROTOCOL_TYPE_DATA]
    if any(event.kind == KIND_QUEUED for event in events):
        return [event for event in events if event.kind in (KIND_QUEUED, KIND_DROPPED)]
    return [event for event in events if event.kind in (KIND_SENT, KIND_DROPPED)]


def _client_fin(flow: FlowReconstruction) -> ProtocolPacket | None:
    """The last FIN frame of the client, or None. Its seq is the total number of segments."""
    fins = [packet for packet in flow.connection.packets if packet.msg_type == config.PROTOCOL_TYPE_FIN]
    return fins[-1] if fins else None


def _capture_has_connection_end(flow: FlowReconstruction) -> bool:
    """True when the capture contains the closing exchange (a FIN or a FIN-ACK)."""
    return any(packet.msg_type in (config.PROTOCOL_TYPE_FIN, config.PROTOCOL_TYPE_FIN_ACK)
               for packet in flow.connection.packets)


# --- Check A: sequence numbers --------------------------------------------------------------------


def _check_new_segment_order(flow: FlowReconstruction, first_seq: int) -> list[Evidence]:
    """With the client log: every NEW segment (attempt 1) must be the previous one + 1.

    How it works:
    1. Take the client's first transmissions (attempt == 1) in the order it decided them
       (_transmission_decisions: queued or dropped). Retransmissions (attempt > 1) are
       never errors and are skipped.
    2. Each new segment must be the previous one + 1.
    3. The first must be 0 when the capture holds the SYN; when the capture started
       later, counting starts at the first new segment in the log.
    4. A jump or a step back is a failure, with the event, the expected and the actual
       number. After a failure the count continues from the actual number, so one
       mistake is reported once and not on every later segment.
    """
    failures: list[Evidence] = []
    new_segments = [event for event in _transmission_decisions(flow)
                    if event.attempt == 1 and event.seq is not None]
    if not new_segments:
        return failures
    # With the SYN captured the transfer must start at segment 0. Without it, the log may
    # also start later (only events near the capture are used), so its first new segment
    # is the starting point.
    expected = first_seq if transport_flow.connection_has_syn(flow.connection) else new_segments[0].seq
    for event in new_segments:
        if event.seq != expected:
            failures.append(_event_evidence(
                flow, event, f"New segment {event.seq} was sent when segment {expected} was the next new one.",
                expected=f"seq {expected}", actual=f"seq {event.seq}",
            ))
        expected = event.seq + 1
    return failures


def _check_never_captured(flow: FlowReconstruction, expected_numbers: list[int],
                          captured: set[int], has_client_log: bool) -> tuple[list[Evidence], list[Evidence]]:
    """Every segment must eventually reach the network: numbers that never appear in the capture.

    How it works, for each missing number:
    1. Without the client log nothing can explain it: WARNING (the capture may simply have
       started late or ended early).
    2. With the log, a "sent" event with no frame means the capture missed a packet the
       program did send: WARNING (a capture problem, not a protocol one).
    3. With the log and only DROPPED events (or none at all), the segment never reached
       the network: FAIL. If the capture stops before the connection's end, it may have
       arrived later, so it is a WARNING instead.
    """
    failures: list[Evidence] = []
    warnings: list[Evidence] = []
    transmissions = _data_transmissions(flow)
    capture_complete = _capture_has_connection_end(flow)
    for number in expected_numbers:
        if number in captured:
            continue
        detail = f"Segment {number} never appears in the capture."
        expected, actual = f"a DATA frame with seq {number}", "none"
        if not has_client_log:
            warnings.append(Evidence(None, None, None, detail + " Load the client log to see whether it was dropped.",
                                     expected, actual))
            continue
        sent = [event for event in transmissions if event.seq == number and event.kind == KIND_SENT]
        dropped = [event for event in transmissions if event.seq == number and event.kind == KIND_DROPPED]
        if sent and not transport_flow.within_capture(flow.connection, sent[0].time_epoch):
            warnings.append(_event_evidence(flow, sent[0], detail + " The log says it was sent outside the "
                                            "recorded part of the connection.", expected, actual))
        elif sent:
            warnings.append(_event_evidence(flow, sent[0], detail + " The log says it was sent, so the capture "
                                            "missed it.", expected, actual))
        elif not capture_complete:
            warnings.append(Evidence(None, None, None, detail + " The capture ends before the connection does.",
                                     expected, actual))
        elif dropped:
            failures.append(_event_evidence(flow, dropped[-1], detail + f" All {len(dropped)} attempt(s) were "
                                            "dropped and it was never sent again.", expected, actual))
        else:
            failures.append(Evidence(None, None, None, detail + " Nothing in the log explains it.", expected, actual))
    return failures, warnings


def _check_gaps_explained(flow: FlowReconstruction, has_client_log: bool) -> tuple[list[Evidence], list[Evidence]]:
    """A temporary hole in the received sequence must be explained by the loss emulation.

    How it works: for each number missing when a gap opened,
    1. with the client log, a DROPPED event of that number at or before the frame that
       opened the gap explains it (the emulation drops before sending, and the send
       queue is FIFO, so nothing else can make a later segment overtake it): fine;
    2. with the log but no such DROPPED event: FAIL, pointing at the opening frame;
    3. without the log: WARNING, since loss is the likely cause but cannot be proven.
    """
    failures: list[Evidence] = []
    warnings: list[Evidence] = []
    drops = [event for event in _data_transmissions(flow) if event.kind == KIND_DROPPED]
    for gap in flow.gaps:
        closed_text = f"closed by frame {gap.closed_frame}" if gap.closed_frame is not None else "never closed"
        for number in gap.missing:
            explained = any(event.seq == number and event.time_epoch <= gap.opened_time + config.LOG_MATCH_TOLERANCE_S
                            for event in drops)
            if explained:
                continue
            detail = f"Segment {number} was missing when frame {gap.opened_frame} arrived (gap {closed_text})."
            expected, actual = f"seq {number} before later segments", "a later segment first"
            if has_client_log:
                failures.append(Evidence(gap.opened_time, gap.opened_frame, None,
                                         detail + " The log has no DROPPED event for it.", expected, actual))
            else:
                warnings.append(Evidence(gap.opened_time, gap.opened_frame, None,
                                         detail + " Probably the loss emulation; load the client log to verify.",
                                         expected, actual))
    return failures, warnings


def _check_last_ack(flow: FlowReconstruction, last_segment: int) -> tuple[list[Evidence], list[Evidence]]:
    """The last DATA-ACK must cover the last segment (cumulative ACK >= last number).

    How it works: take the highest ACK number of the server's DATA-ACK frames. Below the
    last segment, it is a FAIL when the capture contains the closing exchange (the
    transfer ended without full acknowledgement), and a WARNING when the capture simply
    stops early.
    """
    acks = [packet for packet in flow.connection.packets
            if packet.msg_type == config.PROTOCOL_TYPE_DATA_ACK and packet.ack is not None]
    if acks and max(packet.ack for packet in acks) >= last_segment:
        return [], []
    last_ack = max(acks, key=lambda packet: packet.ack) if acks else None
    actual = f"ACK {last_ack.ack}" if last_ack else "no DATA-ACK"
    detail = f"No DATA-ACK covers the last segment {last_segment}."
    item = (_packet_evidence(last_ack, detail + " This is the highest ACK.", f"ACK ≥ {last_segment}", actual)
            if last_ack else Evidence(None, None, None, detail, f"ACK ≥ {last_segment}", actual))
    if _capture_has_connection_end(flow):
        return [item], []
    return [], [item]


def check_sequence_numbers(flow: FlowReconstruction) -> CheckResult:
    """Check A: new segments advance by one, all reach the network, the last ACK covers the last.

    How it works:
    1. With the client log, new segments (attempt 1) must go first, first + 1, ...
    2. Every number from the first to the last segment must appear in the capture
       (_check_never_captured), and every temporary hole must be explained by a DROPPED
       event (_check_gaps_explained).
    3. The highest DATA-ACK must cover the last segment (_check_last_ack). The last
       segment is FIN's seq - 1 (FIN carries the total number of segments), or the
       highest number seen when the capture has no FIN.
    4. Retransmissions are never errors.
    5. A capture without the SYN starts in the middle of the connection: the earlier
       numbers cannot be verified, so the result is at best WARNING.
    Syntax: a | b is the union of two sets, a & b their intersection.
    """
    connection = flow.connection
    has_client_log = bool(_client_events(flow))
    first_seq = transport_flow.first_sequence_number(connection)
    captured = {packet.seq for packet in transport_flow.client_data_frames(connection) if packet.seq is not None}
    logged = {event.seq for event in _data_transmissions(flow) if event.seq is not None}
    fin = _client_fin(flow)
    total_segments = fin.seq if fin is not None else None

    if total_segments == 0 and not captured:
        return CheckResult(TITLE_SEQUENCE, STATUS_PASS,
                           "The file was empty: FIN announced 0 segments and no DATA was sent.",
                           [_packet_evidence(fin, "FIN with seq 0 (no segments).")])
    if not captured and not logged:
        return CheckResult(TITLE_SEQUENCE, STATUS_WARNING,
                           "No DATA segment in the capture or the log, so nothing could be verified.")

    candidates = captured | logged | ({total_segments - 1} if total_segments else set())
    last_segment = max(candidates)
    expected_numbers = list(range(first_seq, last_segment + 1))

    failures = _check_new_segment_order(flow, first_seq) if has_client_log else []
    order_ok = not failures
    missing_failures, missing_warnings = _check_never_captured(flow, expected_numbers, captured, has_client_log)
    gap_failures, gap_warnings = _check_gaps_explained(flow, has_client_log)
    ack_failures, ack_warnings = _check_last_ack(flow, last_segment)
    failures += missing_failures + gap_failures + ack_failures
    warnings = missing_warnings + gap_warnings + ack_warnings
    starts_late = not transport_flow.connection_has_syn(connection)

    retransmissions = sum(config.MARK_RETRANSMISSION in row.marks for row in flow.rows)
    parts = [f"Segments {first_seq} to {last_segment} ({len(expected_numbers)} segments)."]
    if not has_client_log and not flow.gaps:
        # No gap means every new number arrived as contiguous + 1: the order is verified.
        parts.append("New segments appear in the capture in order, each one more than the previous.")
    elif not has_client_log:
        parts.append("Without the client log, the order of NEW segments and the cause of gaps are not verified.")
    elif order_ok:
        parts.append("New segments advance by exactly one (client log).")
    else:
        parts.append("New segments do NOT always advance by one (client log).")
    parts.append(f"{len(captured & set(expected_numbers))} of {len(expected_numbers)} numbers appear in the capture; "
                 f"{len(flow.gaps)} gap(s) in the received sequence.")
    if not ack_failures and not ack_warnings:
        parts.append(f"The last DATA-ACK covers segment {last_segment}.")
    parts.append(f"{retransmissions} retransmission(s), which are not errors.")
    if not has_client_log:
        parts.append("(Without the log, a retransmission whose first attempt was dropped appears only once "
                     "in the capture and cannot be recognised.)")
    if starts_late:
        parts.append(f"The capture starts after the SYN, so numbers before {first_seq} were not verified.")
    status = _status(failures, warnings, unverified=starts_late)
    return CheckResult(TITLE_SEQUENCE, status, " ".join(parts), failures + warnings)


# --- Check B: window -------------------------------------------------------------------------------


def _configured_window(flow: FlowReconstruction) -> int | None:
    """The client's window_size, from its SYN frame ("window" field), or None without a SYN."""
    for packet in flow.connection.packets:
        window = packet.fields.get("window")
        if packet.msg_type == config.PROTOCOL_TYPE_SYN and isinstance(window, int) and not isinstance(window, bool):
            return window
    return None


def _limit_text(window: int | None, receive_window: int | None) -> str:
    """Name the fixed limit that was used, e.g. "min(window_size 4, rwnd 64) = 4"."""
    if window is not None and receive_window is not None:
        return f"min(window_size {window}, rwnd {receive_window}) = {min(window, receive_window)}"
    if receive_window is not None:
        return f"rwnd {receive_window} (window_size unknown: the capture has no SYN)"
    return f"window_size {window} (rwnd unknown)"


def _check_window_in_capture(flow: FlowReconstruction) -> tuple[list[Evidence], int, str | None]:
    """Independent check from the capture alone: data in flight vs the configured maximum.

    Returns:
        (failures, largest data in flight seen, a text naming the limit used, or None
        when neither window_size nor rwnd is known).

    How it works:
    1. The limit is min(window from the SYN, rwnd), where rwnd is the latest receive
       window the server announced (SYN-ACK, then every DATA-ACK).
    2. Walk the frames in order and keep the highest ACK seen so far (-1 before any).
    3. At each NEW DATA frame (a number not seen before), the segments in flight are
       those from ACK + 1 to this one: seq - highest ACK.
    4. This count can only be SMALLER than what the client itself counted: the client
       decided before the frame left (the emulated delay) and knew at most these ACKs.
       So a count above the limit is certain evidence of a violation: FAIL.
    Retransmissions are skipped: they are not new data.
    """
    window = _configured_window(flow)
    receive_window: int | None = None
    highest_ack = config.PROTOCOL_NO_NUMBER if transport_flow.connection_has_syn(flow.connection) else None
    sent_numbers: set[int] = set()
    failures: list[Evidence] = []
    largest = 0
    for packet in flow.connection.packets:
        rwnd = packet.fields.get("rwnd")
        if packet.msg_type in (config.PROTOCOL_TYPE_SYN_ACK, config.PROTOCOL_TYPE_DATA_ACK) and isinstance(rwnd, int):
            receive_window = rwnd
        if packet.msg_type == config.PROTOCOL_TYPE_DATA_ACK and packet.ack is not None:
            highest_ack = packet.ack if highest_ack is None else max(highest_ack, packet.ack)
        if packet.msg_type != config.PROTOCOL_TYPE_DATA or packet.seq is None or packet.seq in sent_numbers:
            continue
        sent_numbers.add(packet.seq)
        if highest_ack is None:
            continue  # capture started mid-transfer and no ACK seen yet: in-flight unknown
        in_flight = packet.seq - highest_ack
        largest = max(largest, in_flight)
        limits = [value for value in (window, receive_window) if value is not None]
        if limits and in_flight > min(limits):
            failures.append(_packet_evidence(
                packet, f"New segment {packet.seq} was sent while ACK {highest_ack} was the highest: "
                        f"{in_flight} segments in flight.",
                expected=f"at most {min(limits)} in flight (window_size / rwnd)", actual=f"{in_flight} in flight",
            ))
    if window is None and receive_window is None:
        return failures, largest, None
    return failures, largest, _limit_text(window, receive_window)


def window_violated(event: LogEvent) -> bool:
    """True when a logged NEW transmission broke the allowed window.

    The client logs, with every DATA event, the segments in flight and the window
    allowed at that moment (Assignment 3 CLAUDE.md, section 6).
    """
    return event.in_flight is not None and event.allowed_window is not None and event.in_flight > event.allowed_window


def _check_window_in_log(flow: FlowReconstruction) -> tuple[list[Evidence], int]:
    """With the client log: at every NEW transmission, in flight must respect the logged window.

    Returns:
        (failures, number of new transmissions that recorded both values).

    How it works:
    1. Only NEW data is tested (attempt 1). After a loss the window shrinks, and data
       already in flight may then exceed it: that is allowed, and retransmissions are
       never violations.
    2. The allowed window changes during the run, so each event is compared with the
       window logged at that same moment, not with a fixed number.
    3. One event per transmission: DATA_SENT or DROPPED. Both carry the values recorded
       when the segment was queued, which is when the client checked the window; the
       DATA_QUEUED event repeats them and is skipped so nothing is counted twice.
    """
    failures: list[Evidence] = []
    tested = 0
    for event in _data_transmissions(flow):
        if event.attempt != 1:
            continue
        if event.in_flight is None or event.allowed_window is None:
            continue
        tested += 1
        if window_violated(event):
            failures.append(_event_evidence(
                flow, event, f"New segment {event.seq} was sent beyond the allowed window.",
                expected=f"in flight ≤ {event.allowed_window}", actual=f"{event.in_flight} in flight",
            ))
    return failures, tested


def check_window(flow: FlowReconstruction) -> CheckResult:
    """Check B: the client never sent new data beyond the allowed window.

    How it works:
    1. From the capture: data in flight at each new segment vs min(window_size, rwnd).
    2. From the client log: in flight vs the window logged at that moment, for new
       segments only.
    3. Without the log the congestion window is unknown, so the result is at best WARNING.
    """
    capture_failures, largest, limit = _check_window_in_capture(flow)
    has_client_log = bool(_client_events(flow))
    log_failures, tested = _check_window_in_log(flow) if has_client_log else ([], 0)
    failures = log_failures + capture_failures

    parts = []
    if limit is not None:
        parts.append(f"Capture: at most {largest} segment(s) in flight at a new segment; the fixed limit is {limit}.")
    else:
        parts.append(f"Capture: at most {largest} segment(s) in flight; the configured window is unknown "
                     "(the capture has neither the SYN nor an rwnd).")
    if has_client_log and tested:
        parts.append(f"Log: {tested} new segment(s) compared with the window allowed at that moment"
                     f"{'; all within it' if not log_failures else ''}.")
    elif has_client_log:
        parts.append("Log: no DATA event records both the segments in flight and the allowed window, "
                     "so the congestion window was not verified.")
    else:
        parts.append("Without the client log the congestion window is unknown: only the fixed limit was verified.")
    parts.append("Retransmissions, and data left in flight after the window shrank, are not violations.")
    unverified = not (has_client_log and tested) or limit is None
    return CheckResult(TITLE_WINDOW, _status(failures, [], unverified), " ".join(parts), failures)


# --- Check C: timeouts ----------------------------------------------------------------------------


def _is_fast_retransmit(event: LogEvent) -> bool:
    """True when the logged reason says the retransmission came from three duplicate ACKs."""
    return event.reason is not None and any(word in event.reason.lower() for word in config.LOG_FAST_RETRANSMIT_REASON_WORDS)


def _answers_timeout(timeout: LogEvent, event: LogEvent) -> bool:
    """True when `event` is the retransmission that the timeout requires.

    It must be a client transmission of the same packet: the same type, the same
    sequence number for DATA, with attempt > 1, and not a fast retransmit. The
    transmission counts from the moment it enters the emulated network:
    * DATA_QUEUED: it is in the delayed send queue (with a timeout shorter than the
      emulated delay, the next timeout can fire before it reaches the socket);
    * DROPPED: the emulation dropped it, but the client did retransmit;
    * "<TYPE>_SENT": it reached the socket (and the capture).
    """
    if event.kind not in (KIND_QUEUED, KIND_SENT, KIND_DROPPED) or event.msg_type != timeout.msg_type:
        return False
    if timeout.msg_type == config.PROTOCOL_TYPE_DATA and event.seq != timeout.seq:
        return False
    if event.attempt is not None and event.attempt <= 1:
        return False
    return not _is_fast_retransmit(event)


def check_timeouts(flow: FlowReconstruction) -> CheckResult:
    """Check C: each timeout is followed by a retransmission of what timed out, before the next timeout.

    How it works:
    1. Timeouts exist only in the client log. Without it: WARNING. The explanation says
       why there is none: no log loaded, a loaded log of another run (none of its events
       falls within this connection), or only the server log matched.
    2. No timeout in the log: PASS, saying the rule was not exercised in this run.
    3. For each timeout, look for a matching retransmission (_answers_timeout) after it
       and before the next timeout. Found: fine (its frame is linked when it was sent).
    4. Not found: FAIL with the timeout event, the expected retransmission and the
       actual result. The exception: the client gave up (TRANSFER_FAILED, the retry
       limit of the handshake or closing): WARNING, because giving up is the specified
       behaviour, but the run did not complete.
    Syntax: math.inf is "infinity": the last timeout has no next timeout, so any later
    event counts.
    """
    client_events = _client_events(flow)
    if not client_events:
        if not flow.logs_loaded:
            reason = "Timeouts are recorded only in the client log, which is not loaded"
        elif not flow.log_events:
            reason = ("The loaded log was not used: none of its events falls within this connection's time "
                      "span, so it comes from another run. Timeouts are recorded only in the client log")
        else:
            reason = ("No client log event falls within this connection (only the server log matched). "
                      "Timeouts are recorded only in the client log")
        return CheckResult(TITLE_TIMEOUT, STATUS_WARNING,
                           f"{reason}, so this rule was not verified. (The capture cannot show a timer expiring.)")
    timeouts = [event for event in client_events if event.kind == KIND_TIMEOUT and event.msg_type]
    if not timeouts:
        return CheckResult(TITLE_TIMEOUT, STATUS_PASS,
                           "The client log has no timeout in this connection, so the rule was not exercised in "
                           "this run (nothing to verify, nothing violated).")

    failures: list[Evidence] = []
    warnings: list[Evidence] = []
    answered = 0
    for index, timeout in enumerate(timeouts):
        deadline = timeouts[index + 1].time_epoch if index + 1 < len(timeouts) else math.inf
        later = [event for event in client_events if timeout.time_epoch <= event.time_epoch < deadline]
        what = f"{timeout.msg_type} {timeout.seq}" if timeout.msg_type == config.PROTOCOL_TYPE_DATA else timeout.msg_type
        if any(_answers_timeout(timeout, event) for event in later):
            answered += 1
            continue
        fast = [event for event in later if event.kind in (KIND_SENT, KIND_DROPPED) and _is_fast_retransmit(event)
                and event.msg_type == timeout.msg_type and event.seq == timeout.seq]
        gave_up = [event for event in later if event.event == config.LOG_EVENT_TRANSFER_FAILED]
        if gave_up:
            warnings.append(_event_evidence(flow, gave_up[0], f"After the timeout of {what} the client gave up "
                                            f"({gave_up[0].reason or 'retry limit'}).",
                                            expected=f"retransmission of {what} or giving up", actual="gave up"))
            continue
        note = " Only a fast retransmit followed, which answers duplicate ACKs, not the timeout." if fast else ""
        failures.append(_event_evidence(
            flow, timeout, f"Timeout of {what} with no retransmission of it before the next timeout.{note}",
            expected=f"retransmission of {what}", actual="fast retransmit only" if fast else "none",
        ))

    explanation = (f"{len(timeouts)} timeout(s) in the client log; {answered} followed by a retransmission of the "
                   "packet that timed out, before the next timeout. A retransmission dropped by the emulation "
                   "still counts; a fast retransmit after duplicate ACKs does not.")
    return CheckResult(TITLE_TIMEOUT, _status(failures, warnings), explanation, failures + warnings)


def run_all_checks(flow: FlowReconstruction) -> list[CheckResult]:
    """Run the three checks in order A, B, C."""
    return [check_sequence_numbers(flow), check_window(flow), check_timeouts(flow)]

"""Tests for transport_flow.py: message table, marks, gaps and linking the log (V3)."""

from __future__ import annotations

from transport_helpers import connection_from, log_event, packet_bytes

import config  # noqa: E402
import transport_flow  # noqa: E402
from transport_model import KIND_DROPPED, KIND_SENT, KIND_TIMEOUT, SOURCE_BOTH, SOURCE_LOG  # noqa: E402

HANDSHAKE = [
    (1.00, "client", packet_bytes("SYN")),
    (1.01, "server", packet_bytes("SYN-ACK")),
    (1.02, "client", packet_bytes("ACK")),
]


def data(time_epoch: float, seq: int) -> tuple[float, str, bytes]:
    return (time_epoch, "client", packet_bytes("DATA", seq=seq, payload=b"abcd"))


def data_ack(time_epoch: float, ack: int) -> tuple[float, str, bytes]:
    return (time_epoch, "server", packet_bytes("DATA-ACK", ack=ack))


def marks_of(flow, frame_number: int) -> list[str]:
    return next(row.marks for row in flow.rows if row.frame_number == frame_number)


def test_clean_run_has_no_marks() -> None:
    connection = connection_from(HANDSHAKE + [data(1.1, 0), data_ack(1.2, 0), data(1.3, 1), data_ack(1.4, 1)])
    flow = transport_flow.build_flow(connection)
    assert all(row.marks == [] for row in flow.rows)
    assert flow.gaps == []
    assert [row.msg_type for row in flow.rows] == ["SYN", "SYN-ACK", "ACK", "DATA", "DATA-ACK", "DATA", "DATA-ACK"]


def test_pcap_only_retransmission_is_also_a_duplicate() -> None:
    # Frames: 4 DATA 0, 5 DATA 0 again (no log: the PCAP rule decides).
    connection = connection_from(HANDSHAKE + [data(1.1, 0), data(1.5, 0)])
    flow = transport_flow.build_flow(connection)
    assert marks_of(flow, 4) == []
    assert marks_of(flow, 5) == [config.MARK_RETRANSMISSION, config.MARK_DUPLICATE]


def test_attempt_one_dropped_attempt_two_is_retransmission_not_duplicate() -> None:
    # Segment 1's first attempt was dropped by the emulation (log only); attempt 2 is frame 6.
    connection = connection_from(HANDSHAKE + [data(1.10, 0), data(1.11, 2), data(1.60, 1)])
    events = [
        log_event(KIND_SENT, 1.10, line=1, msg_type="DATA", seq=0, attempt=1),
        log_event(KIND_DROPPED, 1.105, line=2, msg_type="DATA", seq=1, attempt=1),
        log_event(KIND_SENT, 1.11, line=3, msg_type="DATA", seq=2, attempt=1),
        log_event(KIND_SENT, 1.60, line=4, msg_type="DATA", seq=1, attempt=2),
    ]
    flow = transport_flow.build_flow(connection, events)
    assert marks_of(flow, 6) == [config.MARK_RETRANSMISSION, f"{config.MARK_GAP_CLOSED} (1; opened in frame 5)"]
    assert config.MARK_DUPLICATE not in marks_of(flow, 6)
    dropped = next(row for row in flow.rows if row.source == SOURCE_LOG)
    assert (dropped.seq, dropped.frame_number, dropped.marks) == (1, None, [config.MARK_DROPPED])
    assert dropped.note == "Between frame 4 and frame 5."
    linked = next(row for row in flow.rows if row.frame_number == 6)
    assert (linked.source, linked.attempt, linked.attempt_from_log) == (SOURCE_BOTH, 2, True)


def test_duplicate_and_old_acks_including_minus_one() -> None:
    connection = connection_from(HANDSHAKE + [
        data_ack(1.1, -1),  # frame 4: first ACK, "segment 0 not yet"
        data_ack(1.2, -1),  # frame 5: duplicate of -1
        data_ack(1.3, 2),   # frame 6: new
        data_ack(1.4, 2),   # frame 7: duplicate
        data_ack(1.5, 1),   # frame 8: old
    ])
    flow = transport_flow.build_flow(connection)
    assert marks_of(flow, 4) == []
    assert marks_of(flow, 5) == [config.MARK_DUPLICATE_ACK]
    assert marks_of(flow, 6) == []
    assert marks_of(flow, 7) == [config.MARK_DUPLICATE_ACK]
    assert marks_of(flow, 8) == [config.MARK_OLD_ACK]


def test_gap_lists_missing_numbers_and_opening_and_closing_frames() -> None:
    # Frames 4..8: DATA 0, 3, 4, 1, 2 -> gap (1, 2) opened by frame 5, closed by frame 8.
    connection = connection_from(HANDSHAKE + [data(1.1, 0), data(1.2, 3), data(1.3, 4), data(1.4, 1), data(1.5, 2)])
    flow = transport_flow.build_flow(connection)
    [gap] = flow.gaps
    assert (gap.missing, gap.opened_frame, gap.closed_frame) == ([1, 2], 5, 8)
    assert marks_of(flow, 5) == [f"{config.MARK_GAP_OPENED} (missing 1, 2)"]
    assert marks_of(flow, 8) == [f"{config.MARK_GAP_CLOSED} (1, 2; opened in frame 5)"]


def test_gap_never_closed_and_capture_starting_mid_transfer() -> None:
    # No SYN: the transfer is seen from segment 10, so 0..9 are not a gap. 12 is never filled.
    connection = connection_from([data(1.0, 10), data(1.1, 11), data(1.2, 13)])
    flow = transport_flow.build_flow(connection)
    [gap] = flow.gaps
    assert (gap.missing, gap.opened_frame, gap.closed_frame) == ([12], 3, None)


def test_linking_uses_order_not_nearest_time_and_reports_leftovers() -> None:
    # Two transmissions of DATA 0 (frames 4 and 5). The log has three "sent" events for it.
    connection = connection_from(HANDSHAKE + [data(1.10, 0), data(1.20, 0)])
    events = [
        log_event(KIND_SENT, 1.10, line=1, msg_type="DATA", seq=0, attempt=1),
        log_event(KIND_SENT, 1.20, line=2, msg_type="DATA", seq=0, attempt=2),
        log_event(KIND_SENT, 1.30, line=3, msg_type="DATA", seq=0, attempt=3),
    ]
    flow = transport_flow.build_flow(connection, events)
    assert flow.link.matched == 2
    assert [event.line_number for event in flow.link.unmatched_events] == [3]
    not_captured = next(row for row in flow.rows if config.MARK_NOT_CAPTURED in row.marks)
    assert not_captured.frame_number is None and not_captured.attempt == 3
    # The client log is loaded but has no "sent" event for the SYN and ACK frames.
    assert [packet.frame_number for packet in flow.link.unmatched_frames] == [1, 3]
    assert config.MARK_NO_LOG_EVENT in marks_of(flow, 1)


def test_time_mismatch_is_reported_and_log_of_other_run_is_ignored() -> None:
    connection = connection_from(HANDSHAKE + [data(1.10, 0)])
    late = [log_event(KIND_SENT, 1.10 + 5, msg_type="DATA", seq=0, attempt=1)]
    flow = transport_flow.build_flow(connection, late)
    assert [item[0] for item in flow.link.time_mismatches] == [4]
    other_run = [log_event(KIND_SENT, 5000.0, msg_type="DATA", seq=0, attempt=1)]
    flow = transport_flow.build_flow(connection, other_run)
    assert flow.link.matched == 0 and flow.log_events == []
    assert any("different run" in note for note in flow.link.notes)


def test_timeout_row_is_placed_at_its_time_between_frames() -> None:
    connection = connection_from(HANDSHAKE + [data(1.10, 0), data(2.10, 0)])
    flow = transport_flow.build_flow(connection, [log_event(KIND_TIMEOUT, 2.05, seq=0)])
    timeout = next(row for row in flow.rows if row.msg_type == "TIMEOUT")
    assert timeout.note == "Between frame 4 and frame 5."
    assert [row.frame_number for row in flow.rows][-2:] == [None, 5]

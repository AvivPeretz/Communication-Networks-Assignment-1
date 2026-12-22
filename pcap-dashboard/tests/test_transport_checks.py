"""Tests for transport_checks.py: the three automatic checks of Section 15 (V3).

Each check is tested with a correct run, a broken run (synthetic data that violates
the rule, where FAIL must point at the exact frame or log event) and a run without log.
"""

from __future__ import annotations

from transport_helpers import connection_from, log_event, packet_bytes

import transport_checks  # noqa: E402
import transport_flow  # noqa: E402
from transport_model import (  # noqa: E402
    KIND_DROPPED, KIND_SENT, KIND_TIMEOUT, STATUS_FAIL, STATUS_PASS, STATUS_WARNING,
)

HANDSHAKE = [
    (1.00, "client", packet_bytes("SYN", window=4)),
    (1.01, "server", packet_bytes("SYN-ACK", rwnd=64)),
    (1.02, "client", packet_bytes("ACK")),
]


def data(time_epoch: float, seq: int) -> tuple[float, str, bytes]:
    return (time_epoch, "client", packet_bytes("DATA", seq=seq, payload=b"abcd"))


def data_ack(time_epoch: float, ack: int) -> tuple[float, str, bytes]:
    return (time_epoch, "server", packet_bytes("DATA-ACK", ack=ack))


def closing(time_epoch: float, total: int) -> list[tuple[float, str, bytes]]:
    return [(time_epoch, "client", packet_bytes("FIN", seq=total, total_segments=total)),
            (time_epoch + 0.01, "server", packet_bytes("FIN-ACK"))]


def sent(time_epoch: float, seq: int, attempt: int = 1, line: int = 1, **values):
    return log_event(KIND_SENT, time_epoch, line=line, msg_type="DATA", seq=seq, attempt=attempt, **values)


# Frames 4..11: DATA 0, 1, ACKs, DATA 2, 3, ACKs; then FIN / FIN-ACK (frames 12, 13).
CLEAN = HANDSHAKE + [data(1.10, 0), data(1.11, 1), data_ack(1.20, 0), data_ack(1.21, 1),
                     data(1.30, 2), data(1.31, 3), data_ack(1.40, 2), data_ack(1.41, 3)] + closing(1.5, 4)
CLEAN_LOG = [sent(1.10, 0, line=1, in_flight=0, allowed_window=2), sent(1.11, 1, line=2, in_flight=1, allowed_window=2),
             sent(1.30, 2, line=3, in_flight=0, allowed_window=2), sent(1.31, 3, line=4, in_flight=1, allowed_window=2)]


def run(rows, events=None):
    return transport_checks.run_all_checks(transport_flow.build_flow(connection_from(rows), events))


# --- Check A -----------------------------------------------------------------------------------


def test_sequence_clean_run_with_log_passes() -> None:
    result = run(CLEAN, CLEAN_LOG)[0]
    assert result.status == STATUS_PASS, result.explanation
    assert result.evidence == []


def test_sequence_clean_run_without_log_passes_from_capture_alone() -> None:
    assert run(CLEAN)[0].status == STATUS_PASS


def test_sequence_skipped_number_fails_at_the_exact_event() -> None:
    # The client sends 0, 1, then jumps to 3: segment 2 is never sent at all.
    rows = HANDSHAKE + [data(1.10, 0), data(1.11, 1), data(1.12, 3), data_ack(1.2, 1), data_ack(1.21, 1)] + closing(1.5, 4)
    events = [sent(1.10, 0, line=1), sent(1.11, 1, line=2), sent(1.12, 3, line=3)]
    result = run(rows, events)[0]
    assert result.status == STATUS_FAIL
    jump = next(item for item in result.evidence if item.log_reference == "client.jsonl line 3 (SENT)")
    assert (jump.frame_number, jump.expected, jump.actual) == (6, "seq 2", "seq 3")
    assert any("Segment 2 never appears" in item.detail for item in result.evidence)
    gap = next(item for item in result.evidence if item.detail.startswith("Segment 2 was missing"))
    assert gap.frame_number == 6
    last_ack = next(item for item in result.evidence if "covers the last segment" in item.detail)
    assert (last_ack.frame_number, last_ack.actual) == (7, "ACK 1")


def test_sequence_gap_explained_by_dropped_event_passes() -> None:
    # Segment 1 attempt 1 is dropped; it arrives later as attempt 2 (frame 7).
    rows = HANDSHAKE + [data(1.10, 0), data(1.12, 2), data(1.60, 1), data_ack(1.61, 2)] + closing(1.7, 3)
    events = [sent(1.10, 0, line=1), log_event(KIND_DROPPED, 1.11, line=2, msg_type="DATA", seq=1, attempt=1),
              sent(1.12, 2, line=3), sent(1.60, 1, attempt=2, line=4)]
    assert run(rows, events)[0].status == STATUS_PASS


def test_sequence_unexplained_gap_without_log_is_a_warning_with_the_frame() -> None:
    rows = HANDSHAKE + [data(1.10, 0), data(1.12, 2), data(1.60, 1), data_ack(1.61, 2)] + closing(1.7, 3)
    result = run(rows)[0]
    assert result.status == STATUS_WARNING
    assert [item.frame_number for item in result.evidence] == [5]


def test_sequence_capture_starting_mid_connection_is_a_warning() -> None:
    rows = [data(1.10, 5), data(1.11, 6), data_ack(1.2, 6)]
    result = run(rows)[0]
    assert result.status == STATUS_WARNING
    assert "starts after the SYN" in result.explanation


# --- Check B -----------------------------------------------------------------------------------


def test_window_clean_run_with_log_passes() -> None:
    result = run(CLEAN, CLEAN_LOG)[1]
    assert result.status == STATUS_PASS, result.explanation


def test_window_without_log_is_never_a_full_pass() -> None:
    result = run(CLEAN)[1]
    assert result.status == STATUS_WARNING
    assert "congestion window is unknown" in result.explanation


def test_window_new_data_beyond_logged_window_fails_at_the_event() -> None:
    events = CLEAN_LOG[:3] + [sent(1.31, 3, line=4, in_flight=3, allowed_window=2)]
    result = run(CLEAN, events)[1]
    assert result.status == STATUS_FAIL
    [item] = result.evidence
    assert (item.log_reference, item.frame_number, item.actual) == ("client.jsonl line 4 (SENT)", 9, "3 in flight")


def test_window_beyond_configured_window_in_capture_fails_at_the_frame() -> None:
    # window_size is 4 (from the SYN); the client sends 0..4 with no ACK: 5 in flight at frame 8.
    rows = HANDSHAKE + [data(1.1 + index / 100, index) for index in range(5)]
    result = run(rows)[1]
    assert result.status == STATUS_FAIL
    [item] = result.evidence
    assert (item.frame_number, item.actual) == (8, "5 in flight")


def test_window_reduction_with_data_left_in_flight_is_not_a_failure() -> None:
    # 2 segments in flight, then the window shrinks to 1 (a loss): segment 1 is retransmitted
    # with 2 in flight > 1 allowed. Not new data, so not a violation. New data waits.
    rows = HANDSHAKE + [data(1.10, 0), data(1.11, 1), data(1.50, 1), data_ack(1.6, 1), data(1.7, 2), data_ack(1.8, 2)] + closing(1.9, 3)
    events = [sent(1.10, 0, line=1, in_flight=0, allowed_window=2), sent(1.11, 1, line=2, in_flight=1, allowed_window=2),
              sent(1.50, 1, attempt=2, line=3, in_flight=2, allowed_window=1),
              sent(1.70, 2, line=4, in_flight=0, allowed_window=1)]
    result = run(rows, events)[1]
    assert result.status == STATUS_PASS, result.explanation


# --- Check C -----------------------------------------------------------------------------------


def test_timeout_without_log_is_a_warning() -> None:
    assert run(CLEAN)[2].status == STATUS_WARNING


def test_no_timeout_in_log_passes_as_not_exercised() -> None:
    result = run(CLEAN, CLEAN_LOG)[2]
    assert result.status == STATUS_PASS
    assert "not exercised" in result.explanation


def test_timeout_followed_by_retransmission_passes_even_if_dropped_again() -> None:
    rows = HANDSHAKE + [data(1.10, 0), data(3.20, 0), data_ack(3.3, 0)] + closing(3.4, 1)
    events = [sent(1.10, 0, line=1),
              log_event(KIND_TIMEOUT, 2.10, line=2, msg_type="DATA", seq=0),
              log_event(KIND_DROPPED, 2.11, line=3, msg_type="DATA", seq=0, attempt=2),
              log_event(KIND_TIMEOUT, 3.11, line=4, msg_type="DATA", seq=0),
              sent(3.20, 0, attempt=3, line=5)]
    assert run(rows, events)[2].status == STATUS_PASS


def test_timeout_without_retransmission_fails_at_the_timeout_event() -> None:
    rows = HANDSHAKE + [data(1.10, 0), data(1.11, 1)]
    events = [sent(1.10, 0, line=1), sent(1.11, 1, line=2),
              log_event(KIND_TIMEOUT, 2.10, line=3, msg_type="DATA", seq=0),
              sent(2.20, 1, attempt=2, line=4)]  # retransmits the wrong segment
    result = run(rows, events)[2]
    assert result.status == STATUS_FAIL
    [item] = result.evidence
    assert (item.log_reference, item.expected, item.actual) == ("client.jsonl line 3 (TIMEOUT)", "retransmission of DATA 0", "none")


def test_fast_retransmit_does_not_answer_a_timeout() -> None:
    rows = HANDSHAKE + [data(1.10, 0)]
    events = [sent(1.10, 0, line=1),
              log_event(KIND_TIMEOUT, 2.10, line=2, msg_type="DATA", seq=0),
              sent(2.20, 0, attempt=2, line=3, reason="fast_retransmit")]
    result = run(rows, events)[2]
    assert result.status == STATUS_FAIL
    assert result.evidence[0].actual == "fast retransmit only"


def test_queued_retransmission_answers_a_timeout_before_it_reaches_the_socket() -> None:
    # Timeout 0.01 s, delay 50 ms: the second timeout fires while attempt 2 is still queued.
    rows = HANDSHAKE + [data(1.10, 0), data(1.20, 0)]
    events = [sent(1.10, 0, line=1),
              log_event(KIND_TIMEOUT, 1.15, line=2, msg_type="DATA", seq=0),
              log_event("queued", 1.15, line=3, msg_type="DATA", seq=0, attempt=2),
              log_event(KIND_TIMEOUT, 1.16, line=4, msg_type="DATA", seq=0),
              log_event("queued", 1.16, line=5, msg_type="DATA", seq=0, attempt=3),
              sent(1.20, 0, attempt=2, line=6)]
    assert run(rows, events)[2].status == STATUS_PASS


def test_order_of_new_segments_uses_decision_time_not_send_time() -> None:
    # Real pattern from the controlled-loss run: segment 1 is queued (sent 50 ms later),
    # segment 2 is dropped at once. By log time DROPPED 2 comes before DATA_SENT 1, but
    # the client decided 1 first: the order is 0, 1, 2 and must PASS.
    rows = HANDSHAKE + [data(1.15, 0), data(1.16, 1), data(1.70, 2), data_ack(1.71, 2)] + closing(1.8, 3)
    events = [log_event("queued", 1.10, line=1, msg_type="DATA", seq=0, attempt=1),
              log_event("queued", 1.11, line=2, msg_type="DATA", seq=1, attempt=1),
              log_event(KIND_DROPPED, 1.12, line=3, msg_type="DATA", seq=2, attempt=1),
              sent(1.15, 0, line=4), sent(1.16, 1, line=5),
              log_event("queued", 1.65, line=6, msg_type="DATA", seq=2, attempt=2),
              sent(1.70, 2, attempt=2, line=7)]
    result = run(rows, events)[0]
    assert result.status == STATUS_PASS, [item.detail for item in result.evidence]


def test_capture_cut_mid_connection_with_full_log_is_a_warning_not_a_failure() -> None:
    # Real pattern (a capture cut with editcap): the recording holds only DATA 2..3, while
    # the log holds the whole run. Segments 0 and 1 were sent before the capture began,
    # and segment 4 after it ended: neither is a protocol error.
    rows = [data(5.0, 2), data(5.01, 3), data_ack(5.1, 3)]
    events = [sent(1.0, 0, line=1), sent(1.1, 1, line=2), sent(5.0, 2, line=3), sent(5.01, 3, line=4),
              sent(9.0, 4, line=5)]
    flow = transport_flow.build_flow(connection_from(rows), events)
    result = transport_checks.run_all_checks(flow)[0]
    assert result.status == STATUS_WARNING, result.explanation
    assert not any("was sent when" in item.detail for item in result.evidence)
    assert [event.seq for event in flow.link.outside_capture] == [0, 1, 4]
    assert flow.link.unmatched_events == []

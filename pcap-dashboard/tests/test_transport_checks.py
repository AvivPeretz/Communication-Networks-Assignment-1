"""Tests for transport_checks.py: the three automatic checks of Section 15 (V3).

Each check is tested with a correct run, a broken run (synthetic data that violates
the rule, where FAIL must point at the exact frame or log event) and a run without log.
"""

from __future__ import annotations

import json

from transport_helpers import connection_from, log_event, packet_bytes

import transport_checks  # noqa: E402
import transport_flow  # noqa: E402
import transport_log  # noqa: E402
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


# --- Handshake and closing timeouts, giving up, empty file, server log only -------------------
# These use real log lines, read by transport_log.py, in the format the Assignment 3
# programs write (client.py: "<TYPE>_SENT" with attempt, HANDSHAKE_TIMEOUT, CLOSE_TIMEOUT,
# TRANSFER_FAILED; server.py: "<TYPE>_SENT" with the packet header).


def log_lines(file_name: str, *records: dict) -> list:
    """Parse JSON log records exactly as an uploaded log file would be read."""
    events, problems = transport_log.parse_log_text("\n".join(json.dumps(record) for record in records), file_name)
    assert problems == []
    return events


def client_record(time_epoch: float, event: str, **values) -> dict:
    return {"ts": time_epoch, "role": "client", "event": event, **values}


def control_sent(time_epoch: float, message_type: str, attempt: int, **values) -> dict:
    """A control packet as client.py logs it: "<TYPE>_SENT" with the header and the attempt."""
    return client_record(time_epoch, f"{message_type}_SENT", type=message_type, seq=values.pop("seq", -1),
                         ack=-1, size=0, attempt=attempt, **values)


RETRIED_SYN = [(0.99, "client", packet_bytes("SYN", window=4)), (1.50, "client", packet_bytes("SYN", window=4)),
               (1.51, "server", packet_bytes("SYN-ACK", rwnd=64)), (1.52, "client", packet_bytes("ACK")),
               data(1.60, 0), data_ack(1.70, 0)] + closing(1.80, 1)


def test_handshake_timeout_answered_by_a_second_syn_passes() -> None:
    events = log_lines("client.jsonl",
                       control_sent(0.99, "SYN", 1),
                       client_record(1.49, "HANDSHAKE_TIMEOUT", attempt=1, waiting_for="SYN-ACK"),
                       control_sent(1.50, "SYN", 2))
    result = run(RETRIED_SYN, events)[2]
    assert result.status == STATUS_PASS, [item.detail for item in result.evidence]
    assert result.explanation.startswith("1 timeout(s)")


def test_handshake_timeout_without_a_second_syn_fails_at_the_timeout_line() -> None:
    events = log_lines("client.jsonl",
                       control_sent(0.99, "SYN", 1),
                       client_record(1.49, "HANDSHAKE_TIMEOUT", attempt=1, waiting_for="SYN-ACK"))
    result = run(RETRIED_SYN, events)[2]
    assert result.status == STATUS_FAIL
    assert result.evidence[0].log_reference == "client.jsonl line 2 (HANDSHAKE_TIMEOUT)"
    assert result.evidence[0].expected == "retransmission of SYN"


RETRIED_FIN = HANDSHAKE + [data(1.10, 0), data_ack(1.20, 0),
                           (1.30, "client", packet_bytes("FIN", seq=1, total_segments=1)),
                           (1.81, "client", packet_bytes("FIN", seq=1, total_segments=1)),
                           (1.82, "server", packet_bytes("FIN-ACK"))]


def test_closing_timeout_answered_by_a_second_fin_passes_and_a_missing_one_fails() -> None:
    first_fin = control_sent(1.30, "FIN", 1, seq=1, total_segments=1)
    timeout = client_record(1.80, "CLOSE_TIMEOUT", attempt=1, waiting_for="FIN-ACK")
    second_fin = control_sent(1.81, "FIN", 2, seq=1, total_segments=1)

    answered = run(RETRIED_FIN, log_lines("client.jsonl", first_fin, timeout, second_fin))[2]
    assert answered.status == STATUS_PASS, [item.detail for item in answered.evidence]

    unanswered = run(RETRIED_FIN, log_lines("client.jsonl", first_fin, timeout))[2]
    assert unanswered.status == STATUS_FAIL
    assert unanswered.evidence[0].log_reference == "client.jsonl line 2 (CLOSE_TIMEOUT)"
    assert unanswered.evidence[0].expected == "retransmission of FIN"


def test_giving_up_after_a_timeout_is_a_warning_with_the_transfer_failed_line() -> None:
    # Two SYNs and no SYN-ACK: the first timeout is answered by SYN 2, after the second
    # one the client gives up. Giving up is specified behaviour, so not a FAIL.
    rows = [(0.99, "client", packet_bytes("SYN", window=4)), (1.50, "client", packet_bytes("SYN", window=4))]
    events = log_lines("client.jsonl",
                       control_sent(0.99, "SYN", 1),
                       client_record(1.49, "HANDSHAKE_TIMEOUT", attempt=1, waiting_for="SYN-ACK"),
                       control_sent(1.50, "SYN", 2),
                       client_record(2.00, "HANDSHAKE_TIMEOUT", attempt=2, waiting_for="SYN-ACK"),
                       client_record(2.00, "TRANSFER_FAILED", reason="no SYN-ACK after 2 attempts"))
    result = run(rows, events)[2]
    assert result.status == STATUS_WARNING
    [evidence] = result.evidence
    assert evidence.log_reference == "client.jsonl line 5 (TRANSFER_FAILED)"
    assert "no SYN-ACK after 2 attempts" in evidence.detail


def test_empty_file_passes_the_sequence_check_with_the_fin_frame() -> None:
    rows = HANDSHAKE + [(1.10, "client", packet_bytes("FIN", seq=0, total_segments=0, total_bytes=0)),
                        (1.11, "server", packet_bytes("FIN-ACK", received_bytes=0))]
    result = run(rows)[0]
    assert result.status == STATUS_PASS
    assert "empty" in result.explanation
    assert [item.frame_number for item in result.evidence] == [4]


def test_server_log_only_links_server_frames_and_leaves_client_checks_unverified() -> None:
    def server_sent(time_epoch: float, message_type: str, ack: int = -1) -> dict:
        return {"ts": time_epoch, "role": "server", "event": f"{message_type}_SENT", "type": message_type,
                "seq": -1, "ack": ack, "size": 0}

    events = log_lines("server.jsonl",
                       server_sent(1.01, "SYN-ACK"),
                       server_sent(1.20, "DATA-ACK", 0), server_sent(1.21, "DATA-ACK", 1),
                       server_sent(1.40, "DATA-ACK", 2), server_sent(1.41, "DATA-ACK", 3),
                       server_sent(1.51, "FIN-ACK"))
    flow = transport_flow.build_flow(connection_from(CLEAN), events)

    # Every server frame is linked; client frames are not reported as missing a "sent"
    # event, because the client log is not loaded.
    assert flow.link.sides_loaded == ["server"]
    assert flow.link.matched == 6
    assert flow.link.unmatched_events == [] and flow.link.unmatched_frames == []
    sequence, window, timeout = transport_checks.run_all_checks(flow)
    assert sequence.status == STATUS_PASS  # no gap: the order is verified from the capture
    assert window.status == STATUS_WARNING  # the congestion window is only in the client log
    assert timeout.status == STATUS_WARNING  # timeouts are only in the client log
    assert "only the server log" in timeout.explanation
    assert "not loaded" not in timeout.explanation


def test_timeout_wording_without_log_and_with_a_log_of_another_run() -> None:
    # No log at all: "not loaded". A log whose events all fall outside this connection's
    # time span was loaded but rejected: the explanation must say so, not "not loaded".
    # Both stay WARNING: the decision is the same, only the reason differs.
    without_log = run(CLEAN)[2]
    assert without_log.status == STATUS_WARNING
    assert "not loaded" in without_log.explanation

    other_run = [sent(5000.0, 0, line=1), log_event(KIND_TIMEOUT, 5001.0, line=2, msg_type="DATA", seq=0)]
    rejected = run(CLEAN, other_run)[2]
    assert rejected.status == STATUS_WARNING
    assert "not loaded" not in rejected.explanation
    assert "another run" in rejected.explanation

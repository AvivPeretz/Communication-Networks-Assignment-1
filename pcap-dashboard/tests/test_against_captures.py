"""Cross-check the dashboard against tshark itself on the real captures in captures/.

These tests are skipped automatically when captures/ has no capture files, or when
tshark is not installed, so the suite still runs on a machine without them.
"""

from __future__ import annotations

import glob
import os
import subprocess
import sys

import pytest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

import analysis  # noqa: E402
import pcap_parser  # noqa: E402

CAPTURE_FILES = sorted(
    path for pattern in ("*.pcap", "*.pcapng", "*.cap")
    for path in glob.glob(os.path.join(PROJECT_DIR, "captures", pattern))
)
TSHARK_PATH = pcap_parser.find_tshark()

pytestmark = [
    pytest.mark.skipif(not CAPTURE_FILES, reason="captures/ contains no capture files"),
    pytest.mark.skipif(TSHARK_PATH is None, reason="tshark is not installed"),
]


def tshark_frame_epochs(capture_path: str) -> list[str]:
    """Ask tshark directly for every frame's epoch time (one line per frame)."""
    completed = subprocess.run(
        [TSHARK_PATH, "-r", capture_path, "-T", "fields", "-e", "frame.time_epoch"],
        capture_output=True, text=True, check=True, timeout=120,
    )
    return completed.stdout.splitlines()


@pytest.fixture(scope="module", params=CAPTURE_FILES, ids=os.path.basename)
def capture_and_path(request: pytest.FixtureRequest) -> tuple[pcap_parser.ParsedCapture, str]:
    """Parse each capture once and share it between the tests below."""
    capture_path = request.param
    return pcap_parser.parse_capture(capture_path, os.path.basename(capture_path), TSHARK_PATH), capture_path


def test_packet_count_equals_tshark(capture_and_path) -> None:
    capture, capture_path = capture_and_path
    assert len(capture.packets) == len(tshark_frame_epochs(capture_path))


def test_first_and_last_timestamps_match_tshark(capture_and_path) -> None:
    capture, capture_path = capture_and_path
    epochs = tshark_frame_epochs(capture_path)
    if not epochs:
        pytest.skip("empty capture")
    assert capture.packets["time_epoch"].iloc[0] == pytest.approx(float(epochs[0]), abs=1e-6)
    assert capture.packets["time_epoch"].iloc[-1] == pytest.approx(float(epochs[-1]), abs=1e-6)


def test_every_matched_transaction_agrees_with_wireshark(capture_and_path) -> None:
    capture, _ = capture_and_path
    transactions = analysis.match_transactions(capture.http_packets)
    matched = transactions[transactions["label"] == ""]
    assert (matched["matches_wireshark"] == "Yes").all(), matched.to_string()

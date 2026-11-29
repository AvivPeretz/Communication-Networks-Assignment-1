"""Tests for the citation check: which frame numbers an AI answer cites (Section 8.4)."""

from __future__ import annotations

import os
import sys

import pytest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

import ai_assistant  # noqa: E402


@pytest.mark.parametrize(("answer", "expected"), [
    ("See frame 12.", [12]),
    ("(frames 12, 15)", [12, 15]),
    ("frames 12, 15 and 18", [12, 15, 18]),
    # V2: both ends of a range are cited, whatever dash the model writes.
    ("evidence frames 282-289, 287-294", [282, 289, 287, 294]),
    ("(frames 3091‑3539)", [3091, 3539]),   # non-breaking hyphen, as gpt-oss writes it
    ("frames 10 – 20", [10, 20]),           # en dash with spaces
])
def test_extract_cited_frames(answer: str, expected: list[int]) -> None:
    assert ai_assistant.extract_cited_frames(answer) == expected


def test_range_end_outside_evidence_is_flagged() -> None:
    evidence = [{"frame": 282, "detail": "request"}]
    # Before V2 only 282 was read from "282-289", so 289 was never checked.
    assert ai_assistant.find_unverified_frames("frames 282-289", evidence) == [289]

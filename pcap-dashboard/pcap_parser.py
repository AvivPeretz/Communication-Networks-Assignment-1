"""Run tshark on a capture file and turn its output into pandas DataFrames.

This is the only module that executes tshark. Using tshark (Wireshark's own
dissection engine) guarantees that frame numbers, TCP reassembly and HTTP parsing
are identical to what the user saw in Wireshark when answering Parts A and B.

Three read-only passes are made over the file (Section 5 of the specification):
  1. every packet, as tab-separated fields  -> ParsedCapture.packets
     (V2 adds the TCP flags and payload columns used for flow analysis)
  2. HTTP messages, as JSON (two-pass)      -> ParsedCapture.http_packets
  3. TLS records and handshakes, as JSON    -> ParsedCapture.tls_packets
"""

from __future__ import annotations

import csv
import io
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import pandas as pd

import config

INVALID_CAPTURE_MESSAGE = "This file could not be read as a PCAP or PCAPNG capture."
TRUNCATED_CAPTURE_WARNING = (
    "The capture file appears to have been cut short. "
    "All complete packets were read; the last packet may be missing."
)


class CaptureParseError(RuntimeError):
    """Raised when tshark cannot read the file; the message is safe to show to the user."""


class TsharkNotFoundError(RuntimeError):
    """Raised when no tshark executable can be found on this machine."""


@dataclass
class ParsedCapture:
    """Everything extracted from one capture file.

    Attributes:
        file_name: The original name of the uploaded file (for display only).
        packets: One row per frame (Pass 1).
        http_packets: One row per HTTP request or response frame (Pass 2).
        tls_packets: One row per frame that carries TLS (Pass 3).
        warnings: Non-blocking problems to show the user, such as a truncated file.
    """

    file_name: str
    packets: pd.DataFrame
    http_packets: pd.DataFrame
    tls_packets: pd.DataFrame
    warnings: list[str] = field(default_factory=list)


# --- tshark discovery -----------------------------------------------------------------


def find_tshark() -> str | None:
    """Return the path of the tshark executable, or None if it is not installed.

    The search order follows Section 3.1: the TSHARK_PATH variable, the shell PATH,
    then the usual macOS install locations (Wireshark.app, Homebrew on Apple Silicon,
    Homebrew on Intel).
    """
    configured_path = os.environ.get(config.TSHARK_ENV_VAR, "").strip()
    candidates: list[str | None] = [configured_path or None, shutil.which("tshark")]
    candidates.extend(config.TSHARK_FALLBACK_PATHS)
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def get_tshark_version(tshark_path: str) -> str:
    """Return a short version label such as "TShark 4.6.9" for the sidebar footer."""
    completed = subprocess.run(
        [tshark_path, "--version"],
        capture_output=True, text=True, timeout=config.TSHARK_TIMEOUT_SECONDS,
    )
    # The first line looks like: "TShark (Wireshark) 4.6.9 (v4.6.9-0-g2d548b197c75)."
    first_line = completed.stdout.splitlines()[0] if completed.stdout else ""
    parts = first_line.split()
    version_number = parts[2] if len(parts) >= 3 else "unknown version"
    return f"TShark {version_number}"


def _require_tshark(tshark_path: str | None) -> str:
    """Return the given tshark path, or discover it, or raise TsharkNotFoundError."""
    resolved_path = tshark_path or find_tshark()
    if resolved_path is None:
        raise TsharkNotFoundError("tshark was not found on this machine.")
    return resolved_path


# --- Running tshark -------------------------------------------------------------------


def _run_tshark(tshark_path: str, arguments: list[str]) -> tuple[str, list[str]]:
    """Run tshark with the reassembly preferences and return (stdout, warnings).

    Arguments are passed as a list, never through a shell, so a file name can never be
    interpreted as a command. A file that tshark reports as "cut short" still produces
    usable output, so it becomes a warning instead of an error (Section 5.4).
    """
    command = [tshark_path, *config.TSHARK_REASSEMBLY_PREFS, *arguments]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True,
            timeout=config.TSHARK_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise CaptureParseError(
            f"Reading the capture took longer than {config.TSHARK_TIMEOUT_SECONDS} seconds."
        ) from error

    warnings: list[str] = []
    if "cut short" in completed.stderr:
        warnings.append(TRUNCATED_CAPTURE_WARNING)
    elif completed.returncode != 0:
        # tshark explains the problem on stderr; we keep it short and readable.
        if "isn't a capture file" in completed.stderr or "unknown file format" in completed.stderr:
            raise CaptureParseError(INVALID_CAPTURE_MESSAGE)
        first_error_line = completed.stderr.strip().splitlines()[0] if completed.stderr.strip() else ""
        raise CaptureParseError(f"{INVALID_CAPTURE_MESSAGE} ({first_error_line})")
    return completed.stdout, warnings


def _field_arguments(field_names: list[str]) -> list[str]:
    """Turn ["a", "b"] into ["-e", "a", "-e", "b"] for tshark."""
    arguments: list[str] = []
    for field_name in field_names:
        arguments.extend(["-e", field_name])
    return arguments


# --- Small value converters -----------------------------------------------------------


def _local_timezone() -> tzinfo:
    """Return the machine's local timezone, including its daylight-saving rules.

    Wireshark shows times in local time. A fixed UTC offset would be wrong for
    captures taken on the other side of a daylight-saving change, so we prefer the
    named zone that macOS links from /etc/localtime (e.g. "Asia/Jerusalem").
    """
    zone_name = os.environ.get("TZ", "")
    if not zone_name:
        localtime_target = os.path.realpath("/etc/localtime")
        if "zoneinfo/" in localtime_target:
            zone_name = localtime_target.split("zoneinfo/", 1)[1]
    if zone_name:
        try:
            return ZoneInfo(zone_name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    fallback_zone = datetime.now().astimezone().tzinfo
    assert fallback_zone is not None
    return fallback_zone


def _epoch_strings_to_local_datetimes(epoch_strings: pd.Series) -> pd.Series:
    """Convert tshark epoch strings ("1793711401.975303000") to local datetimes.

    The conversion goes through integer nanoseconds instead of float seconds, because
    a float cannot hold ten integer digits plus nine decimals exactly and the
    displayed microseconds would otherwise be off by one in some rows.
    """
    def to_nanoseconds(epoch_text: str) -> int:
        """Split "seconds.fraction" and combine both parts as whole nanoseconds."""
        whole_seconds, _, fraction = epoch_text.partition(".")
        return int(whole_seconds) * 1_000_000_000 + int(fraction.ljust(9, "0")[:9] or "0")

    nanoseconds = epoch_strings.map(to_nanoseconds)
    utc_times = pd.to_datetime(nanoseconds, unit="ns", utc=True)
    return utc_times.dt.tz_convert(_local_timezone())


def _to_nullable_int(values: pd.Series) -> pd.Series:
    """Convert strings to a nullable integer column (empty string becomes <NA>)."""
    return pd.to_numeric(values.replace("", None), errors="coerce").astype("Int64")


def _to_float(values: pd.Series) -> pd.Series:
    """Convert strings to floats (empty string becomes NaN)."""
    return pd.to_numeric(values.replace("", None), errors="coerce").astype("float64")


def _hex_to_nullable_int(values: pd.Series) -> pd.Series:
    """Convert hex strings such as "0x0012" to a nullable integer column ("" becomes <NA>)."""
    return values.map(lambda text: int(text, 16) if text else None).astype("Int64")


def _hex_to_bytes(hex_text: str) -> bytes:
    """Convert tshark's hex dump of a payload ("7b226d...0a") to raw bytes (b"" if empty)."""
    try:
        return bytes.fromhex(hex_text)
    except ValueError:
        # Defensive: an unexpected format is treated as "no payload" rather than crashing.
        return b""


def _first_non_empty(*columns: pd.Series) -> pd.Series:
    """Row by row, take the first column that has a value (used for IPv4/IPv6/MAC)."""
    result = columns[0].copy()
    for fallback in columns[1:]:
        result = result.where(result != "", fallback)
    return result


def _protocol_from_frame_protocols(frame_protocols: str) -> str:
    """Derive a protocol name from "eth:ethertype:ip:tcp:http:data-text-lines".

    Used only if `_ws.col.protocol` is empty. Payload tokens such as "data" are skipped
    so that the result names the protocol rather than the content type (Section 5.1).
    """
    for token in reversed(frame_protocols.split(":")):
        if token in config.IGNORED_PROTOCOL_TOKENS:
            continue
        if token.startswith(config.IGNORED_PROTOCOL_PREFIXES):
            continue
        return token.upper()
    return "UNKNOWN"


def decode_http_body(hex_body: str) -> tuple[str, bool, int]:
    """Decode tshark's hex-encoded `http.file_data` into a printable preview.

    Returns:
        (preview_text, was_truncated, body_size_in_bytes). Bodies that are not valid
        UTF-8 text are shown as "<binary, N bytes>" rather than as unreadable bytes.
    """
    if not hex_body:
        return "", False, 0
    try:
        body_bytes = bytes.fromhex(hex_body)
    except ValueError:
        # Older tshark versions emit the body as text instead of hex.
        body_bytes = hex_body.encode("utf-8", errors="replace")

    try:
        body_text = body_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return f"<binary, {len(body_bytes)} bytes>", False, len(body_bytes)
    if "\x00" in body_text:
        return f"<binary, {len(body_bytes)} bytes>", False, len(body_bytes)

    was_truncated = len(body_text) > config.BODY_PREVIEW_MAX_CHARS
    return body_text[: config.BODY_PREVIEW_MAX_CHARS], was_truncated, len(body_bytes)


# --- Reading tshark output ------------------------------------------------------------


def _read_fields_output(tsv_text: str, field_names: list[str]) -> pd.DataFrame:
    """Read `-T fields` output into a DataFrame where every cell is a string."""
    if not tsv_text.strip():
        return pd.DataFrame(columns=field_names, dtype=str)
    raw = pd.read_csv(
        io.StringIO(tsv_text), sep="\t", dtype=str, keep_default_na=False,
        quoting=csv.QUOTE_NONE,
    )
    # Guarantee every requested column exists even if tshark omitted it.
    for field_name in field_names:
        if field_name not in raw.columns:
            raw[field_name] = ""
    return raw[field_names]


def _read_json_output(
    json_text: str, field_names: list[str], multi_value_fields: frozenset[str],
) -> pd.DataFrame:
    """Read `-T json -e ...` output into a DataFrame.

    tshark wraps every field in a list. Fields that can repeat in a frame are kept as
    lists; every other field is reduced to its first value (Section 5.2). Missing
    fields become "" (or [] for list fields), so later code never has to check for None.
    """
    stripped = json_text.strip()
    packets_json = json.loads(stripped) if stripped else []
    rows: list[dict[str, object]] = []
    for packet in packets_json:
        layers: dict[str, list[str]] = packet.get("_source", {}).get("layers", {})
        row: dict[str, object] = {}
        for field_name in field_names:
            values = layers.get(field_name, [])
            if field_name in multi_value_fields:
                row[field_name] = list(values)
            else:
                row[field_name] = values[0] if values else ""
        rows.append(row)
    return pd.DataFrame(rows, columns=field_names)


# --- Building the three DataFrames ----------------------------------------------------


def _build_packets_frame(raw: pd.DataFrame) -> pd.DataFrame:
    """Turn raw Pass 1 strings into the typed `packets` DataFrame (Section 5.1)."""
    packets = pd.DataFrame({
        "frame_number": _to_nullable_int(raw["frame.number"]),
        "time_epoch": _to_float(raw["frame.time_epoch"]),
        "time_relative": _to_float(raw["frame.time_relative"]),
        "timestamp": _epoch_strings_to_local_datetimes(raw["frame.time_epoch"]),
        "length": _to_nullable_int(raw["frame.len"]),
        "frame_protocols": raw["frame.protocols"],
        # IPv4 first, then IPv6, then MAC for non-IP frames such as ARP.
        "src_addr": _first_non_empty(raw["ip.src"], raw["ipv6.src"], raw["eth.src"]),
        "dst_addr": _first_non_empty(raw["ip.dst"], raw["ipv6.dst"], raw["eth.dst"]),
        "src_port": _to_nullable_int(_first_non_empty(raw["tcp.srcport"], raw["udp.srcport"])),
        "dst_port": _to_nullable_int(_first_non_empty(raw["tcp.dstport"], raw["udp.dstport"])),
        "tcp_stream": _to_nullable_int(raw["tcp.stream"]),
        "udp_stream": _to_nullable_int(raw["udp.stream"]),
        # V2 columns for flow analysis (all <NA> / 0 / b"" for non-TCP frames):
        # tcp_flags is the flag byte as an int (see config.TCP_FLAG_*),
        # tcp_payload_len is the number of application bytes in the segment,
        # tcp_payload holds those bytes (for our system, the JSON messages).
        "tcp_flags": _hex_to_nullable_int(raw["tcp.flags"]),
        "tcp_payload_len": _to_nullable_int(raw["tcp.len"]).fillna(0),
        "tcp_payload": raw["tcp.payload"].map(_hex_to_bytes),
    })
    column_protocol = raw["_ws.col.protocol"]
    derived_protocol = raw["frame.protocols"].map(_protocol_from_frame_protocols)
    packets["protocol"] = column_protocol.where(column_protocol != "", derived_protocol)
    return packets


def _build_http_frame(raw: pd.DataFrame) -> pd.DataFrame:
    """Turn raw Pass 2 values into the typed `http_packets` DataFrame (Section 5.2)."""
    body_previews = raw["http.file_data"].map(decode_http_body)
    is_request = raw["http.request"] != ""
    # A frame holds request headers or response headers, never both.
    header_lines = [
        [line.rstrip("\r\n") for line in (request_lines if requested else response_lines)]
        for requested, request_lines, response_lines in zip(
            is_request, raw["http.request.line"], raw["http.response.line"],
        )
    ]
    return pd.DataFrame({
        "frame_number": _to_nullable_int(raw["frame.number"]),
        "time_epoch": _to_float(raw["frame.time_epoch"]),
        "time_relative": _to_float(raw["frame.time_relative"]),
        "timestamp": _epoch_strings_to_local_datetimes(raw["frame.time_epoch"]),
        "src_addr": _first_non_empty(raw["ip.src"], raw["ipv6.src"]),
        "dst_addr": _first_non_empty(raw["ip.dst"], raw["ipv6.dst"]),
        "src_port": _to_nullable_int(raw["tcp.srcport"]),
        "dst_port": _to_nullable_int(raw["tcp.dstport"]),
        "tcp_stream": _to_nullable_int(raw["tcp.stream"]),
        "tcp_segments": [[int(frame) for frame in frames] for frames in raw["tcp.segment"]],
        "tcp_segment_count": _to_nullable_int(raw["tcp.segment.count"]),
        "is_request": is_request,
        "is_response": raw["http.response"] != "",
        "method": raw["http.request.method"],
        "uri": raw["http.request.uri"],
        "full_uri": raw["http.request.full_uri"],
        "request_version": raw["http.request.version"],
        "host": raw["http.host"],
        "user_agent": raw["http.user_agent"],
        "header_lines": header_lines,
        "status_code": _to_nullable_int(raw["http.response.code"]),
        "status_phrase": raw["http.response.phrase"],
        "response_version": raw["http.response.version"],
        "server": raw["http.server"],
        "content_type": raw["http.content_type"],
        "content_length": _to_nullable_int(raw["http.content_length_header"]),
        "wireshark_http_time": _to_float(raw["http.time"]),
        "wireshark_response_in": _to_nullable_int(raw["http.response_in"]),
        "wireshark_request_in": _to_nullable_int(raw["http.request_in"]),
        "form_keys": raw["urlencoded-form.key"],
        "form_values": raw["urlencoded-form.value"],
        "body_preview": [preview for preview, _, _ in body_previews],
        "body_truncated": [truncated for _, truncated, _ in body_previews],
        "body_size": [size for _, _, size in body_previews],
    })


def _build_tls_frame(raw: pd.DataFrame) -> pd.DataFrame:
    """Turn raw Pass 3 values into the typed `tls_packets` DataFrame (Section 5.3)."""
    def to_int_list(values: list[str]) -> list[int]:
        """Convert tshark's number strings, decimal or hex such as "0x0303", to ints."""
        return [int(value, 0) for value in values if value]

    return pd.DataFrame({
        "frame_number": _to_nullable_int(raw["frame.number"]),
        "time_epoch": _to_float(raw["frame.time_epoch"]),
        "timestamp": _epoch_strings_to_local_datetimes(raw["frame.time_epoch"]),
        "length": _to_nullable_int(raw["frame.len"]),
        "src_addr": _first_non_empty(raw["ip.src"], raw["ipv6.src"]),
        "dst_addr": _first_non_empty(raw["ip.dst"], raw["ipv6.dst"]),
        "src_port": _to_nullable_int(raw["tcp.srcport"]),
        "dst_port": _to_nullable_int(raw["tcp.dstport"]),
        "tcp_stream": _to_nullable_int(raw["tcp.stream"]),
        "handshake_types": raw["tls.handshake.type"].map(to_int_list),
        "server_name": raw["tls.handshake.extensions_server_name"],
        "handshake_versions": raw["tls.handshake.version"].map(to_int_list),
        "supported_versions": raw["tls.handshake.extensions.supported_version"].map(to_int_list),
        "record_content_types": raw["tls.record.content_type"].map(to_int_list),
        "record_lengths": raw["tls.record.length"].map(to_int_list),
    })


# --- Public entry points --------------------------------------------------------------


def parse_capture(file_path: str, file_name: str, tshark_path: str | None = None) -> ParsedCapture:
    """Parse a capture file with the three tshark passes and return typed DataFrames.

    Args:
        file_path: Path of the capture on disk (a temporary copy of the upload).
        file_name: Original file name, kept for display.
        tshark_path: Explicit tshark path; discovered automatically when omitted.

    Raises:
        TsharkNotFoundError: tshark is not installed.
        CaptureParseError: the file is not a readable capture.
    """
    tshark = _require_tshark(tshark_path)
    warnings: list[str] = []

    packet_text, packet_warnings = _run_tshark(tshark, [
        "-r", file_path, "-T", "fields",
        "-E", "header=y", "-E", "separator=/t", "-E", "quote=n", "-E", "occurrence=f",
        *_field_arguments(config.PACKET_FIELDS),
    ])
    warnings.extend(packet_warnings)
    packets = _build_packets_frame(_read_fields_output(packet_text, config.PACKET_FIELDS))

    # "-2" (two-pass analysis) is what fills in http.response_in / http.request_in.
    http_text, _ = _run_tshark(tshark, [
        "-r", file_path, "-2", "-Y", "http", "-T", "json",
        *_field_arguments(config.HTTP_FIELDS),
    ])
    http_packets = _build_http_frame(
        _read_json_output(http_text, config.HTTP_FIELDS, config.HTTP_MULTI_VALUE_FIELDS)
    )

    tls_text, _ = _run_tshark(tshark, [
        "-r", file_path, "-Y", "tls", "-T", "json",
        *_field_arguments(config.TLS_FIELDS),
    ])
    tls_packets = _build_tls_frame(
        _read_json_output(tls_text, config.TLS_FIELDS, config.TLS_MULTI_VALUE_FIELDS)
    )

    return ParsedCapture(
        file_name=file_name, packets=packets, http_packets=http_packets,
        tls_packets=tls_packets, warnings=warnings,
    )


def follow_http_stream(file_path: str, stream_id: int, tshark_path: str | None = None) -> str:
    """Return tshark's "Follow HTTP Stream" text for one TCP stream (Section 6.6).

    This is the command-line equivalent of Wireshark's Analyze > Follow > HTTP Stream.
    """
    tshark = _require_tshark(tshark_path)
    output, _ = _run_tshark(tshark, [
        "-r", file_path, "-q", "-z", f"follow,http,ascii,{int(stream_id)}",
    ])
    return output

"""Tests for the V2 AI tools (flow_queries.py and their wiring in ai_assistant.py).

No model is called: the tools are run through ai_assistant.execute_tool exactly as the
tool loop runs them, and their JSON results are checked against the captures.
"""

from __future__ import annotations

import json
import os
import sys

import pytest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

import ai_assistant  # noqa: E402
import analysis  # noqa: E402
import flow_queries  # noqa: E402
import pcap_parser  # noqa: E402

TSHARK_PATH = pcap_parser.find_tshark()


def make_context(file_name: str) -> ai_assistant.AnalysisContext:
    """Parse a capture from captures/ into an AnalysisContext, or skip if not possible."""
    path = os.path.join(PROJECT_DIR, "captures", file_name)
    if TSHARK_PATH is None or not os.path.exists(path):
        pytest.skip(f"needs tshark and captures/{file_name}")
    capture = pcap_parser.parse_capture(path, file_name, TSHARK_PATH)
    return ai_assistant.AnalysisContext(capture=capture, transactions=analysis.match_transactions(capture.http_packets))


@pytest.fixture(scope="module")
def scenario2() -> ai_assistant.AnalysisContext:
    return make_context("scenario2_server_proxy.pcapng")


@pytest.fixture(scope="module")
def scenario3() -> ai_assistant.AnalysisContext:
    return make_context("scenario3_server_down.pcapng")


def run_tool(name: str, arguments: dict, context: ai_assistant.AnalysisContext) -> dict:
    """Run a tool the way the tool loop does and check its result is valid JSON."""
    _, result = ai_assistant.execute_tool(name, json.dumps(arguments), context)
    json.dumps(result)  # must not raise: the result is sent to the model as JSON
    return result


def test_new_tools_have_schemas_and_functions() -> None:
    schema_names = {schema["function"]["name"] for schema in ai_assistant.TOOL_SCHEMAS}
    assert {"list_flows", "get_flow_features"} <= schema_names
    assert schema_names == set(ai_assistant.TOOL_FUNCTIONS)


@pytest.mark.parametrize(("raw", "expected"), [("TCP-6", "TCP-6"), ("tcp 6", "TCP-6"), ("6", "TCP-6"), (6, "TCP-6"), ("udp-3", "UDP-3")])
def test_normalize_flow_id(raw: object, expected: str) -> None:
    assert flow_queries.normalize_flow_id(raw) == expected


def test_list_flows_defaults_to_system_flows_with_roles(scenario2: ai_assistant.AnalysisContext) -> None:
    result = run_tool("list_flows", {}, scenario2)
    flows_by_id = {flow["flow_id"]: flow for flow in result["result"]["flows"]}
    assert list(flows_by_id) == ["TCP-6", "TCP-7", "TCP-8"]
    assert flows_by_id["TCP-6"]["system_role"] == "client <-> proxy"
    assert flows_by_id["TCP-7"]["system_role"].startswith("proxy <-> server")
    assert flows_by_id["TCP-6"]["cache_hits"]["proxy_cache_hits"] == 1
    # Evidence: the first frame of every listed flow.
    assert [item["frame"] for item in result["evidence"]] == [811, 1188, 1287]


def test_list_flows_all_udp(scenario2: ai_assistant.AnalysisContext) -> None:
    result = run_tool("list_flows", {"only_system": "false", "transport": "udp"}, scenario2)
    assert result["result"]["matching_flows"] == 12
    assert all(flow["flow_id"].startswith("UDP-") for flow in result["result"]["flows"])


def test_flow_features_and_evidence(scenario3: ai_assistant.AnalysisContext) -> None:
    result = run_tool("get_flow_features", {"flow_id": "tcp-10"}, scenario3)
    features = result["result"]
    assert features["summary"]["system_role"] == "client <-> proxy"
    assert features["basic_features"]["bytes_per_direction"] == {"client_to_server": 588, "server_to_client": 806}
    assert features["extra_features"]["error_responses"]["error_codes"] == {"SERVER_UNAVAILABLE": 1}
    details = {item["frame"]: item["detail"] for item in result["evidence"]}
    assert "SERVER_UNAVAILABLE" in details[5388]
    assert "proxy_cache\": true" in details[4972]  # the cache-hit proof must not be cut off


def test_unknown_or_missing_flow_id(scenario3: ai_assistant.AnalysisContext) -> None:
    unknown = run_tool("get_flow_features", {"flow_id": "TCP-999"}, scenario3)
    assert "does not exist" in unknown["result"]["note"] and unknown["evidence"] == []
    missing = run_tool("get_flow_features", {}, scenario3)
    assert "error" in missing["result"]

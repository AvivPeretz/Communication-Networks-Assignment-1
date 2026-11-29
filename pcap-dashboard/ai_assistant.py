"""Answer free-text questions about a capture with a Groq model and deterministic tools.

The model never sees the capture file, packet bytes or the packet table. It can only
call the tools defined here; each tool runs a pure query function from analysis.py
(V2 flow tools: flow_queries.py) and returns JSON containing a `result` and the `evidence` frames it was derived from.
The Evidence table shown to the user is built from those tool results, not from the
model's text, and every frame number the model cites is checked against it.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable

import groq
import pandas as pd
from dotenv import load_dotenv

import analysis
import config
import flow_queries
import report
from pcap_parser import ParsedCapture

# Read the project's .env once at import so GROQ_API_KEY / GROQ_MODEL are available as
# environment variables, wherever the app is started from. The key itself is never
# printed, logged or stored anywhere else.
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

# Section 8.3: rules 1-7 are the V1 prompt, verbatim; rules 8-10 were added in V2 for flows.
# Rule 10 was added after a test where "Which request failed?" on scenario 3 was answered
# from unrelated HTTP background traffic instead of the Assignment 2 flows.
SYSTEM_PROMPT = """You are a network traffic analyst assistant inside a PCAP dashboard.
You answer questions about ONE loaded capture file, using ONLY the data returned by the provided tools.

Rules:
1. Always call at least one tool before answering. Never answer from general knowledge about the capture.
2. Base every factual statement on tool results. If the tools return no relevant data, say so explicitly.
3. Cite evidence in the answer as frame numbers, e.g. "(frames 12, 15)". Cite only frame numbers that appear in tool results.
4. Report times exactly as returned. Response times are in milliseconds unless stated otherwise.
5. Be concise: a direct answer first, then at most three short supporting sentences.
6. If the question is ambiguous (e.g., which stream or which host), state the assumption you made.
7. Answer in English.
8. For questions about flows, connections, clients and servers, packet directions or flow features (sizes, IAT, bytes per direction, requests, cache hits, errors, how a connection ended), use list_flows and get_flow_features.
9. Ports 5554 (proxy) and 5555 (server) belong to the Assignment 2 system; other flows are unrelated background traffic.
10. If the capture has flows on ports 5554/5555, questions about requests, responses, errors, failures or the cache refer to the Assignment 2 JSON protocol: answer them with list_flows and get_flow_features. HTTP transactions in such a capture are unrelated background traffic; mention them only if the user asks about HTTP."""

STEP_LIMIT_MESSAGE = "The question could not be answered within the allowed number of steps."
MISSING_KEY_MESSAGE = "Add GROQ_API_KEY to the .env file to enable questions."

# Section 8.4: finds "frame 12", "frames 12, 15" and "frames 12, 15 and 18".
# V2: also ranges such as "frames 282-289" or "frames 3091‑3539" (any hyphen or dash,
# ‐-―), so that BOTH ends of a range are checked, not only the first number.
FRAME_CITATION_PATTERN = re.compile(r"\bframes?\s+([\d,\s\-‐-―]+(?:and\s+\d+)?)", re.IGNORECASE)


# --- Context and records ----------------------------------------------------------------


@dataclass
class AnalysisContext:
    """The data the tools are allowed to read for the current question.

    Attributes:
        capture: The loaded capture.
        transactions: Its matched HTTP transactions (from analysis.match_transactions).
        comparison_capture: The optional second capture from the HTTP vs HTTPS tab.

    In plain English: everything a tool is allowed to read, bundled into one object and
    passed to every tool call.
    """

    capture: ParsedCapture
    transactions: pd.DataFrame
    comparison_capture: ParsedCapture | None = None


@dataclass
class ToolCallRecord:
    """One tool call made while answering a question (shown in the "Tool calls" expander).

    In plain English: a record of one tool call (name, arguments, result), shown under each
    answer so the user can see how it was found.
    """

    name: str
    arguments: dict[str, Any]
    result: dict[str, Any]


@dataclass
class AssistantAnswer:
    """Everything the UI needs to show one answer and how it was derived.

    In plain English: what answer_question() returns: the text, the tool calls, the evidence
    table, any unverified frame numbers, and whether it is an error message.
    """

    text: str
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    unverified_frames: list[int] = field(default_factory=list)
    is_error: bool = False


# --- Tool definitions (JSON Schema mirrors Section 6.7 exactly) ---------------------------


def _function_schema(name: str, description: str, properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    """Wrap one tool in the OpenAI-compatible format that Groq expects.

    In plain English: describes one tool to the model: its name, what it does and which
    arguments it takes (in JSON Schema format). The model reads these descriptions to decide
    which tool to call.
    """
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {"type": "object", "properties": properties, "required": required},
        },
    }


TOOL_SCHEMAS: list[dict[str, Any]] = [
    _function_schema(
        "get_capture_summary",
        "Packet count, start time, end time, duration, total bytes, top protocols and top endpoints of the capture.",
        {}, [],
    ),
    _function_schema(
        "list_transactions",
        "List HTTP transactions (request + matched response), optionally filtered. "
        "Each has method, host, URI, addresses, ports, status code, response time (ms) and frame numbers.",
        {
            "host": {"type": ["string", "null"], "description": "Host header to match, case-insensitive, port ignored."},
            "method": {"type": ["string", "null"], "description": "HTTP method, e.g. GET or POST."},
            "status_code": {"type": ["integer", "null"], "description": "HTTP status code, e.g. 200."},
        },
        [],
    ),
    _function_schema(
        "get_slowest_transactions",
        "HTTP transactions sorted by response time, slowest first.",
        {"limit": {"type": "integer", "description": "How many to return (default 1).", "default": 1}},
        [],
    ),
    _function_schema(
        "get_status_code_counts",
        "Number of HTTP responses per status code, with the transaction IDs for each code.",
        {}, [],
    ),
    _function_schema(
        "count_requests_by_host",
        "Number of HTTP requests per Host header, or for one host only.",
        {"host": {"type": ["string", "null"], "description": "Host to count; omit or null for all hosts."}},
        [],
    ),
    _function_schema(
        "get_transaction_details",
        "Full details of one HTTP transaction: request line, headers, User-Agent, parameters and their "
        "location (query string or form body), response status, Server, Content-Type, Content-Length, "
        "TCP reassembly and a body preview.",
        {"transaction_id": {"type": "integer", "description": "Transaction ID as shown in the table (1-based)."}},
        ["transaction_id"],
    ),
    _function_schema(
        "get_stream_summary",
        "What happened in one TCP stream: endpoints, packet count, first and last frame, duration, "
        "total bytes and its HTTP transactions in order.",
        {"stream_id": {"type": "integer", "description": "TCP stream index (Wireshark's tcp.stream)."}},
        ["stream_id"],
    ),
    _function_schema(
        "get_http_vs_https_visibility",
        "What an observer can and cannot see in the loaded capture(s): addresses, ports, sizes, timing, "
        "server name (Host or TLS SNI), TLS version, and whether HTTP method, URI, headers and body are visible.",
        {}, [],
    ),
    # --- V2: flow analysis (Assignment 2, Sections 11-13) ---
    _function_schema(
        "list_flows",
        "List the flows (connections) of the capture: flow ID, client and server address:port, start and end "
        "time, duration, packets, bytes, and per flow the number of JSON requests/responses, cache hits, "
        "error responses and how the connection ended. By default only flows of the Assignment 2 system "
        "(ports 5554/5555) are listed when the capture has any.",
        {
            "only_system": {"type": ["boolean", "null"], "description": "true = only ports 5554/5555; false = all flows; null = automatic."},
            "transport": {"type": ["string", "null"], "description": "TCP or UDP."},
            "port": {"type": ["integer", "null"], "description": "Only flows where the client or the server uses this port."},
        },
        [],
    ),
    _function_schema(
        "get_flow_features",
        "All features of one flow: summary (client, server, times, packets, bytes); basic features of the first "
        "30 packets (packet sizes, directions +1/-1, inter-arrival times, packets and bytes per direction, "
        "duration); extra features of the whole flow (JSON message counts, repeated requests, proxy/server "
        "cache hits, error responses and codes, direction changes, connection end).",
        {"flow_id": {"type": "string", "description": "Flow ID as returned by list_flows, e.g. 'TCP-6'."}},
        ["flow_id"],
    ),
]


def _optional_text(value: Any) -> str | None:
    """Accept a string argument from the model, treating "" and null as "not given".

    Why: the model sometimes sends "" or null for "not given"; both become None.
    """
    return str(value) if value not in (None, "") else None


def _optional_integer(value: Any) -> int | None:
    """Accept an integer argument from the model, which sometimes sends it as a string.

    Example: "5" -> 5, 5 -> 5, "" or null -> None.
    """
    return int(value) if value not in (None, "") else None


def _optional_bool(value: Any) -> bool | None:
    """Accept a boolean argument from the model, which sometimes sends "true"/"false" as text.

    Example: "true" -> True, "false" -> False, true -> True, "" or null -> None.
    """
    if value in (None, ""):
        return None
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return bool(value)


# Maps each tool name to the analysis function that implements it.
TOOL_FUNCTIONS: dict[str, Callable[[AnalysisContext, dict[str, Any]], dict[str, Any]]] = {
    "get_capture_summary": lambda context, arguments: analysis.query_capture_summary(context.capture),
    "list_transactions": lambda context, arguments: analysis.query_list_transactions(
        context.capture, context.transactions,
        host=_optional_text(arguments.get("host")),
        method=_optional_text(arguments.get("method")),
        status_code=_optional_integer(arguments.get("status_code")),
    ),
    "get_slowest_transactions": lambda context, arguments: analysis.query_slowest_transactions(
        context.capture, context.transactions, limit=_optional_integer(arguments.get("limit")) or 1,
    ),
    "get_status_code_counts": lambda context, arguments: analysis.query_status_code_counts(
        context.capture, context.transactions,
    ),
    "count_requests_by_host": lambda context, arguments: analysis.query_count_requests_by_host(
        context.capture, context.transactions, host=_optional_text(arguments.get("host")),
    ),
    "get_transaction_details": lambda context, arguments: analysis.query_transaction_details(
        context.capture, context.transactions, int(arguments["transaction_id"]),
    ),
    "get_stream_summary": lambda context, arguments: analysis.query_stream_summary(
        context.capture, context.transactions, int(arguments["stream_id"]),
    ),
    "get_http_vs_https_visibility": lambda context, arguments: analysis.query_http_vs_https_visibility(
        context.capture, context.comparison_capture,
    ),
    # V2: flow analysis
    "list_flows": lambda context, arguments: flow_queries.query_list_flows(
        context.capture,
        only_system=_optional_bool(arguments.get("only_system")),
        transport=_optional_text(arguments.get("transport")),
        port=_optional_integer(arguments.get("port")),
    ),
    "get_flow_features": lambda context, arguments: flow_queries.query_flow_features(
        context.capture, arguments["flow_id"],
    ),
}


def execute_tool(name: str, raw_arguments: str | None, context: AnalysisContext) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run one tool call requested by the model.

    Bad input from the model (unknown tool, invalid JSON, missing argument) is returned
    as an error result instead of raising, so the model can correct itself.

    Returns:
        (parsed arguments, tool result with "result" and "evidence")

    How it works:
    1. json.loads() turns the model's argument text into a dict.
    2. TOOL_FUNCTIONS[name] finds the Python function for this tool name.
    3. Call it with the context and the arguments.
    4. Any problem (bad JSON, unknown tool, wrong argument) returns an error dict instead of
       crashing. The model sees the error and can try again.
    """
    try:
        arguments = json.loads(raw_arguments) if raw_arguments else {}
        if not isinstance(arguments, dict):
            raise ValueError("arguments must be a JSON object")
    except (json.JSONDecodeError, ValueError) as error:
        return {}, {"result": {"error": f"Invalid tool arguments: {error}"}, "evidence": []}

    tool_function = TOOL_FUNCTIONS.get(name)
    if tool_function is None:
        return arguments, {"result": {"error": f"Unknown tool '{name}'."}, "evidence": []}
    try:
        return arguments, tool_function(context, arguments)
    except (KeyError, TypeError, ValueError) as error:
        return arguments, {"result": {"error": f"Invalid arguments for {name}: {error}"}, "evidence": []}


# --- Evidence and citation check (Section 8.4) ------------------------------------------


def collect_evidence(tool_calls: list[ToolCallRecord]) -> list[dict[str, Any]]:
    """Union of the evidence of every tool call in this turn, de-duplicated, sorted by frame.

    How it works: go over the result of every tool call; setdefault() with the key (frame,
    detail) keeps one copy of each item; then sort by frame.
    Quiz tip: the Evidence table is built by the PROGRAM from tool results, not from the
    model's text, so the model cannot invent evidence.
    """
    unique_items: dict[tuple[int, str], dict[str, Any]] = {}
    for call in tool_calls:
        for item in call.result.get("evidence", []):
            unique_items.setdefault((item["frame"], item["detail"]), item)
    return sorted(unique_items.values(), key=lambda item: (item["frame"], item["detail"]))


def extract_cited_frames(answer_text: str) -> list[int]:
    """Return every frame number the answer cites, in order of first appearance.

    How it works:
    1. The regular expression FRAME_CITATION_PATTERN finds "frame" or "frames" followed by
       numbers, commas, dashes and "and".
    2. re.findall() then picks every number out of that text.
    3. Each number is added once, in the order it first appears.
    Example: "(frames 282-289, 300)" -> [282, 289, 300]. Since V2 both ends of a range are
    read.
    """
    cited: list[int] = []
    for match in FRAME_CITATION_PATTERN.finditer(answer_text):
        for number in re.findall(r"\d+", match.group(1)):
            if int(number) not in cited:
                cited.append(int(number))
    return cited


def find_unverified_frames(answer_text: str, evidence: list[dict[str, Any]]) -> list[int]:
    """Frames cited by the model that no tool returned as evidence (possible hallucination).

    How it works: make a set of the frames in the evidence, then return every cited frame
    that is not in it. The app shows each one as "Unverified reference: frame N".
    Quiz tip: this is our protection against hallucination; a frame number the model made up
    is flagged on screen.
    """
    evidence_frames = {item["frame"] for item in evidence}
    return [frame for frame in extract_cited_frames(answer_text) if frame not in evidence_frames]


# --- Groq client and the tool loop ------------------------------------------------------


def is_configured() -> bool:
    """True when a Groq API key is available (the key value itself is never exposed).

    In plain English: True when GROQ_API_KEY is set (read from .env at startup).
    """
    return bool(os.environ.get(config.GROQ_API_KEY_ENV_VAR, "").strip())


def get_model_name() -> str:
    """The Groq model to use: GROQ_MODEL from .env, or the default from config.

    In plain English: the model from GROQ_MODEL in .env, or openai/gpt-oss-120b by default.
    """
    return os.environ.get(config.GROQ_MODEL_ENV_VAR, "").strip() or config.DEFAULT_GROQ_MODEL


def describe_api_error(error: Exception, model: str) -> str:
    """Turn a Groq SDK exception into one readable sentence (never including the key).

    How it works: isinstance() checks which kind of error Groq raised (wrong key, rate
    limit, unknown model, no internet, bad request) and returns a matching sentence.
    """
    if isinstance(error, groq.AuthenticationError):
        return "The Groq API key was rejected. Check GROQ_API_KEY in the .env file."
    if isinstance(error, groq.RateLimitError):
        return "Groq's rate limit was reached. Wait a minute and ask again."
    if isinstance(error, groq.NotFoundError):
        return (f"The model '{model}' is not available on Groq. Set GROQ_MODEL in the .env file "
                f"(for example {config.FALLBACK_GROQ_MODEL}).")
    if isinstance(error, (groq.APIConnectionError, groq.APITimeoutError)):
        return "Groq could not be reached. Check the internet connection and try again."
    if isinstance(error, groq.BadRequestError):
        return "Groq could not process this request. Try rephrasing the question."
    return "The AI service returned an error. Try again in a moment."


def _assistant_message_with_tool_calls(message: Any) -> dict[str, Any]:
    """Convert the SDK's assistant message into the dict format sent back to Groq.

    Why: the API needs the conversation to contain the model's own tool request before the
    tool results that answer it. This turns the SDK's message object into that plain dict.
    """
    return {
        "role": "assistant",
        "content": message.content or "",
        "tool_calls": [
            {
                "id": tool_call.id,
                "type": "function",
                "function": {"name": tool_call.function.name, "arguments": tool_call.function.arguments},
            }
            for tool_call in message.tool_calls
        ],
    }


def answer_question(
    question: str,
    context: AnalysisContext,
    history: list[dict[str, str]] | None = None,
    client: Any | None = None,
) -> AssistantAnswer:
    """Answer one question, letting the model call tools for at most MAX_TOOL_ROUNDS rounds.

    Args:
        question: The user's free-text question.
        context: The capture data the tools may read.
        history: Earlier {"role", "content"} turns for this file (text only, no tool data).
        client: A Groq client; created from GROQ_API_KEY when omitted (tests pass a fake).

    How it works (the tool loop):
    1. Create the Groq client from the API key.
    2. messages = the system prompt + the earlier chat (text only) + the new question.
    3. Send the messages and the list of tools to Groq. temperature=0 makes the answers as
       repeatable as possible.
    4. If the model answers with text only (no tool calls), we are done: collect the
       evidence, run the citation check, return.
    5. Otherwise run every tool it asked for, add each result to the messages as a "tool"
       message (with the matching tool_call_id), and go around the loop again so the model
       can read the results.
    6. At most 5 tool rounds; after that the step-limit message is returned. Groq errors
       become a readable sentence.
    Quiz tip: the model never receives the capture file or packets, only the JSON results of
    our own deterministic functions.
    """
    model = get_model_name()
    if client is None:
        if not is_configured():
            return AssistantAnswer(text=MISSING_KEY_MESSAGE, is_error=True)
        client = groq.Groq(api_key=os.environ[config.GROQ_API_KEY_ENV_VAR])

    messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
    messages.extend(history or [])
    messages.append({"role": "user", "content": question})
    tool_calls: list[ToolCallRecord] = []

    try:
        # One extra iteration lets the model write its answer after the last tool round.
        for round_number in range(config.MAX_TOOL_ROUNDS + 1):
            completion = client.chat.completions.create(
                model=model, messages=messages, tools=TOOL_SCHEMAS,
                tool_choice="auto", temperature=0,
            )
            message = completion.choices[0].message
            if not message.tool_calls:
                answer_text = (message.content or "").strip()
                evidence = collect_evidence(tool_calls)
                return AssistantAnswer(
                    text=answer_text, tool_calls=tool_calls, evidence=evidence,
                    unverified_frames=find_unverified_frames(answer_text, evidence),
                )
            if round_number == config.MAX_TOOL_ROUNDS:
                break  # the model still wants tools after the last allowed round

            messages.append(_assistant_message_with_tool_calls(message))
            for requested_call in message.tool_calls:
                arguments, result = execute_tool(
                    requested_call.function.name, requested_call.function.arguments, context,
                )
                tool_calls.append(ToolCallRecord(requested_call.function.name, arguments, result))
                messages.append({
                    "role": "tool",
                    "tool_call_id": requested_call.id,
                    "content": json.dumps(result, default=str),
                })
    except groq.APIError as error:
        return AssistantAnswer(text=describe_api_error(error, model), tool_calls=tool_calls, is_error=True)

    return AssistantAnswer(
        text=STEP_LIMIT_MESSAGE, tool_calls=tool_calls,
        evidence=collect_evidence(tool_calls), is_error=True,
    )


# --- Capture report: optional plain-language summary --------------------------------------

# Used verbatim.
NARRATIVE_SYSTEM_PROMPT = """You write a short plain-language summary of a network capture for a non-expert reader.
You receive a JSON object of facts that were extracted deterministically from the capture. It is your ONLY source of information.

Rules:
1. Use only facts present in the JSON. Do not add facts, numbers, protocols or interpretations that are not supported by it.
2. Explain what happened in the capture as a short story: who communicated, what was requested, what came back, and what an observer could see.
3. Cite evidence as frame numbers, e.g. "(frame 45)". Cite only frame numbers present in the JSON.
4. If something is an inference (e.g., which device is the user's), say so explicitly.
5. Maximum 150 words. No headings, no bullet lists, no emojis. Answer in English."""

MISSING_KEY_SUMMARY_MESSAGE = "Add GROQ_API_KEY to the .env file to enable the AI summary."
# A 150-word summary cannot use more; the cap keeps busy captures within Groq's request limits.
MAX_TRANSACTIONS_FOR_MODEL = 20


@dataclass
class NarrativeResult:
    """The AI summary of a Capture report, with the evidence it cites and the citation check.

    In plain English: the AI summary of the Capture report, the evidence behind the frames
    it cites, and the unverified frames.
    """

    text: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    unverified_frames: list[int] = field(default_factory=list)
    is_error: bool = False


def facts_for_model(facts: dict[str, Any]) -> dict[str, Any]:
    """A compact copy of the report facts for the model: the same facts and frames.

    Evidence keeps only its frame number and description (timestamps add many tokens
    and are not needed to cite a frame), the term glossary, which contains no capture
    data, is left out, and at most MAX_TRANSACTIONS_FOR_MODEL transactions are listed,
    with a note giving the total. No facts are added.

    How it works: compact() copies the facts but trims each evidence item to its frame and
    detail and leaves out the glossary. Then at most 20 transactions are kept, with a note
    giving the total. The facts themselves are not changed.
    """
    def compact(node: Any) -> Any:
        """Copy dicts and lists, trimming every evidence item to frame and detail.

        It is recursive: it calls itself for every value inside a dict or list, so it
        reaches evidence lists at any depth.
        """
        if isinstance(node, dict):
            return {
                key: ([{"frame": item["frame"], "detail": item["detail"]} for item in value]
                      if key == "evidence" else compact(value))
                for key, value in node.items() if key != "glossary"
            }
        if isinstance(node, list):
            return [compact(value) for value in node]
        return node

    model_facts = compact(facts)
    http = model_facts.get("http", {})
    transactions = http.get("transactions", [])
    if len(transactions) > MAX_TRANSACTIONS_FOR_MODEL:
        http["transactions"] = transactions[:MAX_TRANSACTIONS_FOR_MODEL]
        http["note"] = (f"Only the first {MAX_TRANSACTIONS_FOR_MODEL} of {http['total_transactions']} "
                        "transactions are listed here.")
    return model_facts


def generate_report_narrative(facts: dict[str, Any], client: Any | None = None) -> NarrativeResult:
    """Write a short grounded summary of a Capture report from its facts JSON only.

    No tools are offered: the facts JSON is the model's only input. Every frame the
    summary cites is checked against the frames in the facts, exactly like the Ask AI
    citation check, and unknown frames are returned as unverified.

    Args:
        facts: The output of report.build_report_facts().
        client: A Groq client; created from GROQ_API_KEY when omitted (tests pass a fake).

    How it works:
    1. Send ONE request without tools: the summary system prompt + the facts JSON (written
       without spaces, to use fewer tokens).
    2. Run the same citation check as the Ask AI tab, against every frame in the facts.
    3. Return the text, the evidence for the frames it cites, and any unverified frames.
    """
    model = get_model_name()
    if client is None:
        if not is_configured():
            return NarrativeResult(text=MISSING_KEY_SUMMARY_MESSAGE, is_error=True)
        client = groq.Groq(api_key=os.environ[config.GROQ_API_KEY_ENV_VAR])

    messages = [
        {"role": "system", "content": NARRATIVE_SYSTEM_PROMPT},
        {"role": "user", "content": "Facts JSON:\n" + json.dumps(facts_for_model(facts), separators=(",", ":"))},
    ]
    try:
        completion = client.chat.completions.create(model=model, messages=messages, temperature=0)
    except groq.APIError as error:
        return NarrativeResult(text=describe_api_error(error, model), is_error=True)

    text = (completion.choices[0].message.content or "").strip()
    all_evidence = report.collect_evidence(facts)
    cited_frames = set(extract_cited_frames(text))
    return NarrativeResult(
        text=text,
        # The Evidence expander shows the facts behind the frames the summary cites.
        evidence=[item for item in all_evidence if item["frame"] in cited_frames],
        unverified_frames=find_unverified_frames(text, all_evidence),
    )

# AI usage

This file documents how AI is used in the project: by the dashboard at run time
(the Ask AI tab), and as a development tool while writing the code.

## 1. AI inside the dashboard

- Provider: Groq, through the official `groq` Python SDK, with tool (function) calling.
- Model: `openai/gpt-oss-120b` by default, configurable with `GROQ_MODEL` in `.env`.
  Documented fallback: `llama-3.3-70b-versatile`.
- Settings: `temperature=0`, `tool_choice="auto"`, at most 5 tool-call rounds per question.
- Grounding: the model receives only the JSON returned by the tools below. It never
  receives the capture file, packet bytes or the packet table.

### System prompt (used verbatim, defined in `ai_assistant.py`)

Rules 1–7 are the Version 1 prompt. Rules 8–9 were added in Version 2, so the model
uses the flow tools and knows which ports belong to the Assignment 2 system.

```
You are a network traffic analyst assistant inside a PCAP dashboard.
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
```

### Tools available to the model

Each tool runs a deterministic function in `analysis.py` (V2 flow tools: `flow_queries.py`) and returns
`{"result": ..., "evidence": [{"frame", "timestamp", "relative_time_s", "detail"}, ...]}`.

| Tool | Arguments | Returns |
|---|---|---|
| `get_capture_summary` | none | Packet count, start/end time, duration, total bytes, top protocols and endpoints. Evidence: first and last frame. |
| `list_transactions` | `host`, `method`, `status_code` (all optional) | Matching HTTP transactions with all table fields (at most 50 listed). |
| `get_slowest_transactions` | `limit` (default 1) | Transactions sorted by response time, slowest first. |
| `get_status_code_counts` | none | Count per status code, with the transaction IDs for each. |
| `count_requests_by_host` | `host` (optional) | Requests per Host header (case-insensitive, port ignored). |
| `get_transaction_details` | `transaction_id` | Request line, headers, User-Agent, parameters and their location, response status, Server, Content-Type, Content-Length, TCP reassembly, body preview. |
| `get_stream_summary` | `stream_id` | Endpoints, packet count, first/last frame, duration, bytes and the stream's transactions. |
| `get_http_vs_https_visibility` | none | The HTTP vs HTTPS visibility report for the loaded capture(s). |
| `list_flows` (V2) | `only_system`, `transport`, `port` (all optional) | The capture's flows (at most 20 listed). Each has client, server, times, packets, bytes, its role in the system (client ↔ proxy, proxy ↔ server, client ↔ server), JSON message counts, cache hits, errors and how it ended. Evidence: the first frame of each flow. |
| `get_flow_features` (V2) | `flow_id` (e.g. `TCP-6`) | One flow's summary, basic features (first 30 packets) and extra features, with the feature descriptions. Evidence: the SYN, every packet carrying a JSON message (with a preview), FIN/RST packets, and the first and last frame. |

The V2 flow results also include short definitions (what a flow is, how the client is
decided, the direction convention and the padding), so answers can explain how a number
was obtained. During development, a live test showed the model calling the proxy → server
connections "client → server", because the data did not say who port 65121 is. The
`system_role` field was added so it can tell the proxy and the client apart.

### Evidence and citation check

- The Evidence table is the de-duplicated union of the `evidence` lists of all tool
  calls for a question, sorted by frame. It is built by the program, not by the model.
- Every frame number the answer cites (pattern `\bframes?\s+([\d,\s]+(?:and\s+\d+)?)`)
  is compared with the evidence. A frame that no tool returned is shown as
  "Unverified reference: frame N".

### Capture report: plain-language summary

The Capture report tab can add a short AI-written summary. It is generated only when
**Generate plain-language summary** is clicked, and is kept for that file (by its
SHA-256) so the same file never triggers a second call.

System prompt (used verbatim, defined in `ai_assistant.py` as `NARRATIVE_SYSTEM_PROMPT`):

```text
You write a short plain-language summary of a network capture for a non-expert reader.
You receive a JSON object of facts that were extracted deterministically from the capture. It is your ONLY source of information.

Rules:
1. Use only facts present in the JSON. Do not add facts, numbers, protocols or interpretations that are not supported by it.
2. Explain what happened in the capture as a short story: who communicated, what was requested, what came back, and what an observer could see.
3. Cite evidence as frame numbers, e.g. "(frame 45)". Cite only frame numbers present in the JSON.
4. If something is an inference (e.g., which device is the user's), say so explicitly.
5. Maximum 150 words. No headings, no bullet lists, no emojis. Answer in English.
```

How it is grounded:

- The model's only input is the report's facts JSON (`report.build_report_facts()`),
  sent as one user message. It receives no packets, no capture file and no tools.
- To keep the request small, the copy sent to the model (`facts_for_model()`) trims each
  evidence item to its frame number and description and leaves out the term glossary.
  The facts and frame numbers are otherwise identical.
- `temperature=0`. API errors are shown as one readable sentence.
- Every frame number the summary cites is checked against all frames in the facts, with
  the same citation check as the Ask AI tab. A frame that is not in the facts is shown as
  "Unverified reference: frame N". The summary's Evidence expander lists the facts behind
  the frames it cites.

## 2. AI used during development

The code was written with Claude Code (Anthropic), following the specification in
`Network Course Implementation Instructions.md`. Every line was reviewed and can be explained.

### Main development prompts

<!-- Add the main prompts you used, in order. For example: -->

1. *(Add the prompt that started the implementation.)*
2. *(Add any follow-up prompts, corrections or reviews.)*

Version 2 (Assignment 2, Part C):

1. *(Add the prompt that started Version 2, e.g. reading the context file and confirming the proposals.)*
2. *(Add the prompts that set the decisions: flow definition, client rule, padding, the 6 extra features.)*
3. *(Add the prompts for each implementation step and any corrections.)*

### What was checked by hand

<!-- For example: which dashboard values you compared with Wireshark, and how. -->

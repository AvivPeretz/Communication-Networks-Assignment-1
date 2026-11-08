# IMPLEMENTATION_INSTRUCTIONS — PCAP Dashboard V1

**Document type:** Product and engineering specification
**Audience:** Claude Code, acting as the sole implementing engineer
**Status:** Approved for implementation
**Project:** Communication Networks course, Assignment 1, Part C ("Dashboard — first version")

---

## 0. How to Use This Document

1. Read this entire document before writing any code.
2. Treat every statement that contains **MUST**, **MUST NOT**, **SHALL** or **REQUIRED** as a binding requirement. **SHOULD** marks a strong recommendation. **MAY** marks an optional choice.
3. Implement in the order defined in Section 12 (Milestones). Complete the verification step of each milestone before you start the next one.
4. If any requirement is ambiguous or cannot be met as written, **stop and ask the user**. Do not guess, do not invent behavior, and do not silently substitute a different approach.
5. Do not add features beyond this specification. The target is a working, accurate, minimal MVP that satisfies every requirement of Part C. Enhancements will be scoped separately after the MVP is accepted.
6. Before any UI work, invoke the `/apple-design` skill and follow it as the design authority (see Section 9). After the UI is complete, invoke it again to review the result against Section 9.

---

## 1. Context

### 1.1 The assignment

The assignment, "Introduction to Wireshark and HTTP, and Use of AI", has three parts:

- **Part A — Introduction to Wireshark.** Already completed manually by the user. The user captured live traffic and applied display filters by destination IP, source port and protocol. They saved the capture (pcapng format), exported three distinct packets with *Export Specified Packets*, and explained Promiscuous Mode.
- **Part B — HTTP.** Already completed manually by the user, against `http://httpbin.org/forms/post`. It covered:
  - Identifying an HTTP request and its matching response.
  - For a chosen request: Method, HTTP version, Host, path, IP addresses, source and destination ports, and client details (for example, User-Agent).
  - For the matching response: frame number, request-to-response time, Status Code, server IP, `Server` header, `Content-Type`, `Content-Length`, and whether the response was reassembled from multiple TCP segments (and how many).
  - Submitting the form, which produces an HTTP `POST` to `/post`, identifying the parameters sent and where they appear, and reasoning about client-side versus server-side processing.
  - *Follow HTTP Stream*: what the client sent and what the server returned.
  - **HTTP versus HTTPS:** a separate capture of an HTTPS site, covering what Wireshark can still see (addresses, ports, sizes, timings, TLS handshake details such as SNI) and what is no longer visible (method, URI, headers, body).
- **Part C — Dashboard.** **This is the subject of this document.** The dashboard MUST reproduce, automatically and from the capture file alone, the answers the user obtained manually in Parts A and B.

**You MUST NOT solve, rewrite or document Parts A and B.** They are provided only so you understand what the dashboard must be able to show.

### 1.2 Inputs available

- The user's capture files (`.pcapng`) from Parts A and B are stored on the user's MacBook. One known file name is `Assignment_1_PacketRecording1_PartA_Q2.pcapng`. The user will place the capture files in the project's `captures/` directory. Ask the user for the files if they are missing when you need them for verification.
- The user will create a Groq API key and add it manually to `.env`. You MUST NOT request, print, log or hard-code the key.

### 1.3 Longevity

The assignment states that this dashboard will be reused and extended in the next assignment. The codebase MUST therefore be modular, with a clean separation between parsing, analysis, AI and UI (see Section 4). Do not, however, build abstractions for hypothetical future protocols.

---

## 2. Part C Requirements (verbatim scope, translated from the assignment)

> **Part C: Dashboard — first version (keep it, it will be relevant to the next assignment).**
> Now we will build a tool that receives a PCAP or PCAPNG file and makes it possible to reach the same answers you obtained manually. Any suitable library for PCAP analysis may be used. There is no obligation to use a specific library to load the PCAP, as long as understanding is demonstrated and the code can run in the environment defined in the course. AI tools may be used to help write the code, provided you know every line that is written.
>
> **General goal:** the dashboard receives the same capture, extracts the information from it automatically, and uses AI to answer questions and explain the traffic. The dashboard must not be just a nice interface over Wireshark. It must read the PCAP, extract the data itself, and show where every answer came from.

| ID | Requirement |
|---|---|
| **R23** | Allow the user to select a PCAP or PCAPNG file. |
| **R24** | Display the number of packets, the start time, the end time and the capture duration. |
| **R25** | Display the main endpoint addresses and the main protocols found. |
| **R26** | Add at least one visualization, for example traffic volume over time or protocol distribution. |
| **R27** | Automatically locate HTTP requests and their matching responses. |
| **R28** | For each transaction (request and response) display at least: Method, Host or URI if present, source and destination addresses, ports, Status Code, response time, and the frame numbers of the request and of the response. |
| **R29** | Allow the user to select a transaction and view its details. |
| **R30** | Provide a place where the user can write a question in free language. |
| **R31** | Support questions such as: which request was the slowest, which Status Code was returned, how many requests were sent to a specific Host, and what happened in a selected Stream. |
| **R32** | The answer MUST also display the evidence it is based on, for example frames or timestamps. |
| **R33** | Test at least five questions whose answers are already known from the manual part, and compare the results. |
| **R34** | Document one case in which the AI was wrong, inaccurate or misunderstood the data, and describe how the system or the prompt was fixed. |
| **R35** (Creativity) | Beyond the base requirements, add at least one capability that genuinely helps the user understand the capture. **Selected by the user: HTTP versus HTTPS comparison** (Section 7.4). |

**AI constraint (binding):** The AI MUST receive information already extracted from the capture. You MUST NOT build a system that sends the PCAP file, or its raw bytes, to the model and asks it to answer.

**Assignment-wide constraints (binding):**
- No API keys, passwords or personal information may be committed or included in the submission.
- The code MUST have clear output, comments and meaningful variable names. Code quality and readability are graded (40% of the grade).
- The user must be able to explain every line. Prefer plain, readable code over clever code.

**Required deliverables (relevant to the code):** full Dashboard V1 source code; a `README.md` with installation and run instructions; the capture files used; documentation of AI usage and the main prompts.

---

## 3. Technical Decisions (fixed, do not substitute)

| Area | Decision | Rationale |
|---|---|---|
| Runtime | Python 3.11 or later, local execution on macOS (Apple Silicon or Intel) | The user's machine. |
| UI framework | Streamlit (>= 1.40) | Simple, local, interactive. |
| Packet dissection | **`tshark` (the Wireshark CLI), invoked through `subprocess`** | Uses the same dissectors as Wireshark, so frame numbers, TCP reassembly and HTTP parsing are **identical** to the manual answers. This is the decisive accuracy requirement. |
| Data handling | pandas (>= 2.2) | Tabular analysis. |
| Charts | Plotly (>= 5.24), template `simple_white` | Interactive, clean on a white background. |
| LLM provider | Groq Python SDK (`groq`), tool (function) calling | User's choice. |
| Default model | `openai/gpt-oss-120b`, configurable through the `GROQ_MODEL` environment variable. Documented fallback: `llama-3.3-70b-versatile`. | Both are Groq production models with tool-use support. Before finalizing, verify that the default model ID is active, by calling `https://api.groq.com/openai/v1/models` with the user's key or by asking the user to check the Groq console. |
| Secrets | `python-dotenv`, reading `.env` | Keeps the key out of the code. |
| Tests | `pytest` | Unit tests for deterministic logic. |

**Explicitly rejected alternatives. You MUST NOT use them:**
- **`pyshark`:** asyncio event-loop conflicts with Streamlit.
- **`scapy` as the primary parser:** no TCP reassembly, so frame attribution diverges from Wireshark.
- **Any approach that hands the capture to the LLM.**

### 3.1 Locating `tshark`

Resolve the `tshark` executable in this order and use the first one that exists:

1. The `TSHARK_PATH` environment variable.
2. `shutil.which("tshark")`.
3. `/Applications/Wireshark.app/Contents/MacOS/tshark`.
4. `/opt/homebrew/bin/tshark`.
5. `/usr/local/bin/tshark`.

If none is found, the UI MUST show a clear, non-technical message with install instructions (install Wireshark from wireshark.org, or run `brew install --cask wireshark`), and the app MUST NOT crash. Log the detected version with `tshark --version` once at startup and show it in the sidebar footer, for example "Parser: TShark 4.x".

### 3.2 Field-name verification (anti-hallucination guard)

Field names differ slightly between Wireshark versions. Before relying on any field in Section 5, you MUST verify that it exists on the installed version:

```bash
tshark -G fields | awk -F'\t' '{print $3}' | grep -x '<field.name>'
```

If a field does not exist, stop and report it to the user with the closest valid alternative found in `tshark -G fields`. Do not invent field names.

---

## 4. Architecture

### 4.1 Component diagram

```
┌──────────────────────────────────────────────────────────────────┐
│                        app.py  (Streamlit UI)                    │
│  Sidebar: file upload · capture info     Tabs: Overview │ HTTP   │
│                                          transactions │ Ask AI │ │
│                                          HTTP vs HTTPS           │
└──────────┬───────────────────────┬────────────────────┬──────────┘
           │                       │                    │
           ▼                       ▼                    ▼
┌────────────────────┐  ┌───────────────────────┐  ┌─────────────────────┐
│ pcap_parser.py     │  │ analysis.py           │  │ ai_assistant.py     │
│ tshark subprocess  │─▶│ summary, endpoints,   │◀─│ Groq client, tool   │
│ → pandas frames    │  │ protocols, timeline,  │  │ schemas, tool loop, │
│ (packets, http,    │  │ transaction matching, │  │ evidence collection │
│  tls)              │  │ query functions,      │  │                     │
│                    │  │ HTTP vs HTTPS report  │  │                     │
└────────────────────┘  └───────────────────────┘  └─────────────────────┘
           ▲
           │ subprocess (read-only)
   ┌───────┴────────┐
   │ tshark binary  │
   └────────────────┘
```

### 4.2 Data flow

1. The user uploads a file. `app.py` writes the bytes to a temporary file (`tempfile.NamedTemporaryFile`, suffix preserved) and computes its SHA-256.
2. `pcap_parser.parse_capture(path)` runs the tshark passes (Section 5) and returns a `ParsedCapture` dataclass holding three DataFrames: `packets`, `http_packets` and `tls_packets`.
3. `analysis.py` derives everything shown in the UI from those DataFrames. All of it is pure functions: no I/O and no Streamlit calls.
4. `ai_assistant.py` exposes a fixed set of tools that call `analysis.py` query functions and return JSON with evidence. The LLM only ever sees these tool outputs.
5. Parsing results are cached with `@st.cache_data` keyed on the file's SHA-256, so the same file is never re-parsed.

### 4.3 Project layout (MUST match)

```
pcap-dashboard/
├── app.py                     # Streamlit entry point (UI only, no parsing logic)
├── pcap_parser.py             # tshark invocation and DataFrame construction
├── analysis.py                # Deterministic analytics and query functions
├── ai_assistant.py            # Groq integration, tools, prompt, evidence
├── config.py                  # Constants: field lists, model default, limits
├── .streamlit/
│   └── config.toml            # Light theme (Section 9.2)
├── captures/                  # User's .pcap/.pcapng files (Parts A and B)
├── docs/
│   ├── AI_EVALUATION.md       # R33 and R34 template (Section 10)
│   └── AI_USAGE.md            # Main prompts and AI usage log
├── tests/
│   ├── test_matching.py       # Transaction-matching unit tests (synthetic DataFrames)
│   └── test_against_captures.py  # Cross-checks against tshark on real captures (skipped if none)
├── requirements.txt
├── .env.example               # GROQ_API_KEY=  and  GROQ_MODEL=openai/gpt-oss-120b
├── .gitignore                 # MUST include .env, __pycache__/, .venv/, .pytest_cache/
└── README.md
```

Every module MUST start with a short docstring that describes its responsibility. Every public function MUST have a docstring and type hints.

---

## 5. Parsing Specification (`pcap_parser.py`)

All tshark calls MUST:
- Pass arguments as a list (never `shell=True`).
- Use a timeout of 120 seconds.
- Capture stderr and raise a typed `CaptureParseError` with a readable message if the return code is non-zero.
- Include these preferences, to match Wireshark's default reassembly behavior explicitly: `-o tcp.desegment_tcp_streams:TRUE -o http.desegment_headers:TRUE -o http.desegment_body:TRUE`.

### 5.1 Pass 1: all packets (fields output)

```
tshark -r <file> -T fields -E header=y -E separator=/t -E quote=n -E occurrence=f
  -e frame.number -e frame.time_epoch -e frame.time_relative -e frame.len
  -e frame.protocols -e _ws.col.protocol
  -e eth.src -e eth.dst
  -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst
  -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport
  -e tcp.stream -e udp.stream
```

Build the `packets` DataFrame with these columns and derivations:
- `src_addr` / `dst_addr`: IPv4 if present, else IPv6, else MAC address (for non-IP frames such as ARP).
- `src_port` / `dst_port`: the TCP value if present, else the UDP value, else null (nullable `Int64`).
- `protocol`: the value of `_ws.col.protocol`. This is the same "Protocol" column Wireshark shows. If that field is unavailable on the installed version (see Section 3.2), fall back to the last token of `frame.protocols`, ignoring the tokens `data`, `media`, `urlencoded-form`, `data-text-lines`, `xml`, `json` and `image-*`.
- `timestamp`: `frame.time_epoch` converted to a timezone-aware datetime in the machine's local timezone (Wireshark displays local time).

### 5.2 Pass 2: HTTP packets (JSON output, two-pass analysis)

```
tshark -r <file> -2 -Y http -T json
  -e frame.number -e frame.time_epoch -e frame.time_relative
  -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst
  -e tcp.srcport -e tcp.dstport -e tcp.stream
  -e tcp.segment -e tcp.segment.count
  -e http.request -e http.response
  -e http.request.method -e http.request.uri -e http.request.full_uri -e http.request.version
  -e http.host -e http.user_agent -e http.request.line
  -e http.response.code -e http.response.phrase -e http.response.version -e http.response.line
  -e http.server -e http.content_type -e http.content_length_header
  -e http.time -e http.response_in -e http.request_in
  -e urlencoded-form.key -e urlencoded-form.value
  -e http.file_data
```

- With `-T json -e`, each field arrives as a list of strings under `_source.layers`. Multi-valued fields (`http.request.line`, `http.response.line`, `tcp.segment`, `urlencoded-form.*`) MUST be kept as lists. All other fields take their first element.
- Each row is either a request (`http.request` present) or a response (`http.response` present).
- `http.file_data` MUST be truncated to 4,096 characters for display and AI use, with a visible "truncated" indicator. Binary bodies MUST be shown as `<binary, N bytes>`.
- `-2` is REQUIRED so that `http.response_in` and `http.request_in` are populated.

### 5.3 Pass 3: TLS handshake metadata (JSON output) — used only by the HTTP vs HTTPS feature

```
tshark -r <file> -Y "tls" -T json
  -e frame.number -e frame.time_epoch -e frame.len
  -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e tcp.srcport -e tcp.dstport -e tcp.stream
  -e tls.handshake.type -e tls.handshake.extensions_server_name
  -e tls.handshake.version -e tls.handshake.extensions.supported_version
  -e tls.record.content_type -e tls.record.length
```

### 5.4 Error handling

| Condition | Required behavior |
|---|---|
| File is not a valid capture | Show "This file could not be read as a PCAP or PCAPNG capture." Do not show a stack trace. |
| Capture is valid but empty | Show the Overview with zero values, and an informational note. |
| No HTTP traffic | The Transactions tab shows "No HTTP traffic was found in this capture. HTTP is detected on standard ports by Wireshark's dissectors." The AI tools return an empty result with that explanation. |
| tshark missing | See Section 3.1. |
| Truncated or partially corrupt capture | Parse what tshark returns. If tshark reports "cut short", show a non-blocking warning. |

---

## 6. Analysis Specification (`analysis.py`)

All functions are pure and deterministic, and operate on `ParsedCapture`.

### 6.1 Capture summary (R24)

Compute the packet count, the start time (first `frame.time_epoch`), the end time (last), the duration in seconds (end − start, three decimal places), the total bytes, and the file name. Display times as `YYYY-MM-DD HH:MM:SS.ffffff` in local time. These values MUST equal Wireshark's *Statistics → Capture File Properties* for the same file.

### 6.2 Endpoints and protocols (R25)

- **Top endpoints:** the top 10 addresses by packet count, counted as either source or destination, with columns `Address`, `Packets`, `Bytes`, `Packets sent`, `Packets received`.
- **Top conversations:** the top 10 address pairs (direction-agnostic), with `Packets` and `Bytes`.
- **Protocols:** the count of packets and bytes per `protocol`, sorted descending, with a percentage of the total packets.

### 6.3 Visualizations (R26)

1. **Traffic over time:** bytes per time bucket, as a stacked area chart by protocol (top 5 protocols plus "Other"). The bucket size adapts to duration: 0.1 s if the duration is 10 s or less, 1 s if it is 300 s or less, otherwise 10 s. Label the axes ("Time", "Bytes").
2. **Protocol distribution:** a horizontal bar chart of packet counts per protocol (top 10).

### 6.4 Transaction matching (R27), implemented in this project

The matching MUST be implemented by this project's code, not copied from Wireshark's `http.response_in`:

1. Group the HTTP rows by `tcp.stream`.
2. Within each stream, iterate in ascending `frame.number`. Maintain a FIFO queue of unmatched requests. On each response, pop the oldest unmatched request in the same stream and pair them. This is HTTP/1.1 ordering semantics, including pipelining.
3. Requests left without a response produce a transaction with `status_code = null` and the label "No response captured".
4. A response with no queued request is recorded as an orphan response and shown with the label "Response without captured request".
5. `response_time_s = response.frame.time_epoch − request.frame.time_epoch`, with six decimal places. Display it in milliseconds with three decimal places.
6. **Cross-validation column `Matches Wireshark`:** "Yes" if `request.http.response_in == response.frame.number` (and, equivalently, `response.http.request_in == request.frame.number`), otherwise "No". This column demonstrates that the project's own logic agrees with Wireshark. If any row shows "No", surface it in the UI. Do not hide it.

The frame numbers used are the frames in which tshark completed HTTP reassembly. These are exactly the frames Wireshark shows as the "HTTP" request and response lines.

### 6.5 Transaction table (R28)

Columns, in this order: `ID` (1-based, by request frame), `Stream`, `Method`, `Host`, `URI`, `Source`, `Src port`, `Destination`, `Dst port`, `Status`, `Response time (ms)`, `Request frame`, `Response frame`, `Matches Wireshark`.

### 6.6 Transaction details (R29)

For the selected transaction, provide:

- **Request:** request line (`METHOD URI VERSION`), frame number, timestamp, relative time, addresses and ports, TCP stream, all request header lines, and User-Agent.
- **Parameters:** a table of `Name`, `Value`, `Location`, where Location is either "Query string (URI)" (parsed with `urllib.parse.parse_qsl` from the URI) or "Request body (application/x-www-form-urlencoded)" (from `urlencoded-form.key/value`).
- **Response:** status line, frame number, timestamp, `Server`, `Content-Type`, `Content-Length` (or "Not present"), and all response header lines.
- **TCP reassembly:** "Reassembled from N TCP segments (frames: a, b, c)" from `tcp.segment.count` and `tcp.segment` on the response frame. If these are absent, show "Single TCP segment".
- **Body preview:** `http.file_data` (truncated per Section 5.2).
- **Follow HTTP stream:** an expander that runs `tshark -r <file> -q -z follow,http,ascii,<stream>` and shows the output in a monospace block. It is cached per file and stream. This reproduces Wireshark's *Follow HTTP Stream*.

### 6.7 Query functions used by the AI (R31)

Each function returns a JSON-serializable dict containing `result` and `evidence`. `evidence` is a list of `{ "frame": int, "timestamp": str, "relative_time_s": float, "detail": str }` objects. **No function may return data without evidence**, except the capture-wide aggregates, where the evidence is the first and last frame.

| Function | Signature | Returns |
|---|---|---|
| `get_capture_summary` | `()` | R24 values plus the top protocols and top endpoints |
| `list_transactions` | `(host: str \| None, method: str \| None, status_code: int \| None)` | Matching transactions (all R28 fields) |
| `get_slowest_transactions` | `(limit: int = 1)` | Transactions sorted by response time, descending |
| `get_status_code_counts` | `()` | Count per status code, with the transactions for each |
| `count_requests_by_host` | `(host: str \| None)` | Count per host (case-insensitive exact match, port stripped) |
| `get_transaction_details` | `(transaction_id: int)` | The full Section 6.6 data, excluding the raw follow-stream output |
| `get_stream_summary` | `(stream_id: int)` | An ordered list of the stream's transactions, the packet count, first and last frame, duration, and total bytes |
| `get_http_vs_https_visibility` | `()` | The Section 7.4 report for the loaded capture(s) |

---

## 7. User Interface Specification (`app.py`)

### 7.1 Global layout

- `st.set_page_config(page_title="PCAP Dashboard", layout="wide")`.
- **Sidebar:**
  - App title "PCAP Dashboard" and the subtitle "Version 1".
  - **File upload control (R23):** `st.file_uploader("Upload capture", type=["pcap", "pcapng", "cap"])`. This renders a clickable "Browse files" button with drag-and-drop support.
  - Below the upload control, the loaded file's name, size and SHA-256 (first 12 characters).
  - The footer shows the parser version (Section 3.1).
- **Main area:** an empty state until a file is loaded ("Upload a PCAP or PCAPNG file to begin."), then four tabs in this exact order: **Overview**, **HTTP transactions**, **Ask AI**, **HTTP vs HTTPS**.
- Parsing runs inside `st.spinner("Reading capture…")`.
- Uploading a new file clears the AI conversation and the selection state (`st.session_state`).

### 7.2 Tab: Overview (R24 to R26)

1. A row of four metrics (`st.metric`): Packets, Start time, End time, Duration.
2. Two columns: **Top endpoints** (table), and **Protocols** (table with counts and percentages).
3. **Top conversations** (table).
4. **Traffic over time** chart (full width).
5. **Protocol distribution** chart.

### 7.3 Tab: HTTP transactions (R27 to R29)

1. A summary line: "N transactions · M requests without response · K orphan responses".
2. The transaction table (Section 6.5) rendered with `st.dataframe(..., on_select="rerun", selection_mode="single-row", hide_index=True)`.
3. When a row is selected, show the transaction details (Section 6.6) below the table, in clearly titled sections: Request, Parameters, Response, TCP reassembly, Body preview, and Follow HTTP stream (expander).
4. If no row is selected, show "Select a transaction to view its details."

### 7.4 Tab: HTTP vs HTTPS (R35, creativity)

**Purpose:** make visible, from the user's own captures, what an observer can and cannot see in HTTP versus HTTPS. This mirrors Part B, questions 19–22.

- The tab offers a **second, optional** `st.file_uploader("Upload a second capture for comparison", type=["pcap", "pcapng", "cap"])`. The two captures are shown side by side as "Capture 1" and "Capture 2", labeled with their file names. With one capture, the same report is shown for that capture only.
- For each capture, compute a **visibility report** from the parsed data. Every row MUST cite evidence frames:

| Item | HTTP evidence | HTTPS evidence |
|---|---|---|
| IP addresses and ports | from `packets` | from `packets` |
| Packet sizes and timings | from `packets` | from `packets` |
| Server name | `Host` header (`http.host`) | SNI (`tls.handshake.extensions_server_name`), if present |
| TLS version | n/a | from handshake fields |
| HTTP method, URI, headers | Visible: count and example frame | "Not visible (encrypted)": the number of TLS Application Data records (`tls.record.content_type == 23`) is shown instead |
| Form parameters and body | Visible: example frame | Not visible (encrypted) |

- Present the report as a table with the columns `Item`, `Capture 1`, `Capture 2`, `Evidence frames`.
- Add one short, static, factual explanatory sentence under the table: "Encryption hides the content of the request and response, but addresses, ports, sizes, timing and the server name (SNI) remain observable and can reveal the nature of the activity."
- Port-based classification: traffic on TCP 443 or with TLS records is classed as HTTPS. Traffic recognized by the HTTP dissector is classed as HTTP.

### 7.5 Tab: Ask AI (R30 to R32)

See Section 8. The UI MUST be the simplest possible question-and-answer format:
- `st.chat_input("Ask a question about this capture")`.
- The conversation history (for the current file only) is rendered with `st.chat_message`.
- Under each answer, an expander titled **"Evidence"** shows a table (`Frame`, `Timestamp`, `Relative time (s)`, `Detail`) built **deterministically from the tool results** (Section 8.4). The model's own text is not the source of this table.
- If `GROQ_API_KEY` is missing, the tab shows "Add GROQ_API_KEY to the .env file to enable questions." The rest of the dashboard MUST remain fully functional.

---

## 8. AI Specification (`ai_assistant.py`)

### 8.1 Principle

The model is a natural-language interface over deterministic query functions. It **never** receives the capture file, raw packet bytes, or the full packet table. It receives only the JSON returned by the tools in Section 6.7.

### 8.2 Client configuration

- `Groq(api_key=os.environ["GROQ_API_KEY"])`, with the model from `GROQ_MODEL` (default per Section 3).
- `temperature=0`, `tool_choice="auto"`, and at most **5 tool-call rounds** per question. If the limit is exceeded, return "The question could not be answered within the allowed number of steps."
- API errors (authentication, rate limits, network) are caught and shown as a single readable message. They never cause a crash.
- Tool schemas are defined in JSON Schema and mirror the signatures in Section 6.7 exactly.

### 8.3 System prompt (use verbatim; record it in `docs/AI_USAGE.md`)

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
```

### 8.4 Evidence handling (R32)

1. During each question, the assistant records every tool call (name, arguments, result).
2. The **Evidence** table is the de-duplicated union of the `evidence` arrays from all tool results in that turn, sorted by frame.
3. **Citation check:** extract every frame number cited in the model's answer (regex `\bframes?\s+([\d,\s]+(?:and\s+\d+)?)`). Any cited frame that does not appear in the turn's tool evidence is flagged under the answer as "Unverified reference: frame N". This guard is deterministic and directly supports R34.
4. An expander titled **"Tool calls"** shows each call's name and arguments, so the user can see how the answer was derived.

### 8.5 Evaluation support (R33, R34)

- The R33 test questions are run manually by the user through the UI. The results are recorded in `docs/AI_EVALUATION.md` (Section 10).
- When an AI error is observed during development or testing, record it immediately in `docs/AI_EVALUATION.md`: the question, the wrong answer, the root cause, and the fix (prompt change or tool change), with before and after.

---

## 9. Visual Design Specification

### 9.1 Authority

Invoke the `/apple-design` skill before building the UI and use it as the design authority for typography, spacing, hierarchy, accessibility and content. The constraints below are product decisions and override any conflicting suggestion.

### 9.2 Binding visual constraints

- **Background: pure white (`#FFFFFF`). Text: black (`#000000`).** Secondary text MAY use a neutral gray with at least 4.5:1 contrast on white (for example `#6E6E73`). Borders and dividers MAY use `#E5E5EA`.
- **No accent colors** anywhere in the UI chrome: buttons, tabs, metrics, tables, links and highlights are all black, white or gray. **Color is permitted only inside charts.**
- `.streamlit/config.toml`:

```toml
[theme]
base = "light"
backgroundColor = "#FFFFFF"
secondaryBackgroundColor = "#F5F5F7"
textColor = "#000000"
primaryColor = "#000000"
font = "sans serif"

[client]
toolbarMode = "minimal"

[server]
maxUploadSize = 200
```

- Charts: Plotly template `simple_white` with one restrained categorical palette used consistently across all charts. No 3D, no gradients, no chart titles that duplicate the section heading.
- Typography: the system sans-serif font stack. Use sentence case for all labels and headings. Use a clear hierarchy through size and weight only.
- Layout: generous whitespace, consistent spacing, left-aligned content, and no decorative icons or emojis.
- Minimal custom CSS (one `st.markdown(..., unsafe_allow_html=True)` block at most), used only to hide the Streamlit footer and to adjust spacing. Do not restyle Streamlit components into custom widgets.

### 9.3 Inspiration (not a template)

The user referenced the A-Packets web analyzer: a clean light layout, a left navigation sidebar, a "network traffic by protocol over time" chart, and summary cards with counts. Use it only as a reference for clarity and information hierarchy. Do not copy it, and do not add its out-of-scope modules (credentials, DNS map, SMB, and so on).

---

## 10. Documentation Deliverables

### 10.1 `README.md` (REQUIRED, in English)

The README must cover:
- Purpose.
- Requirements: macOS, Python 3.11+, and Wireshark/tshark, with an install command.
- Setup: create a venv, `pip install -r requirements.txt`, copy `.env.example` to `.env` and add the key.
- Run: `streamlit run app.py`.
- Usage per tab.
- Architecture: the diagram from Section 4.1 and module responsibilities.
- How request/response matching works.
- How the AI is grounded and how evidence is produced.
- Limitations: HTTP is detected on standard ports only; HTTP/2 and HTTP/3 are out of scope; very large captures parse slowly.
- A security note: the API key is never committed.

### 10.2 `docs/AI_EVALUATION.md` (template to be filled in by the user)

- **Section A — R33:** a table with the columns `#`, `Question`, `Manual answer (Parts A/B)`, `Dashboard AI answer`, `Evidence frames`, `Match (Yes/No)`, `Notes`, prefilled with these five questions:
  1. "How many packets are in the capture and how long is it?"
  2. "Which HTTP request was the slowest, and what was its response time?"
  3. "What status code was returned for the request to /forms/post?"
  4. "How many requests were sent to httpbin.org?"
  5. "What parameters were sent in the POST request, and where do they appear?"
  6. Optional: "What happened in stream N?"
- **Section B — R34:** the headings `Question`, `AI answer (incorrect)`, `Correct answer and evidence`, `Root cause`, `Fix applied (prompt / tool / code)`, `Result after fix`.

### 10.3 `docs/AI_USAGE.md`

The system prompt, the tool definitions summary, and the main development prompts used with Claude Code (the user will add their own).

---

## 11. Testing and Verification

### 11.1 Unit tests (`tests/test_matching.py`)

Use synthetic DataFrames with no capture files. The tests MUST cover:
- A single request and response.
- Two pipelined requests on one stream, matched in FIFO order.
- Requests on two different streams.
- A request with no response.
- An orphan response.
- The response-time computation.

### 11.2 Real-capture cross-checks (`tests/test_against_captures.py`)

These tests are skipped automatically if `captures/` is empty. For each capture they assert:
- The packet count equals `tshark -r <file> -T fields -e frame.number | wc -l`.
- The first and last `frame.time_epoch` match.
- Every matched transaction has `Matches Wireshark == "Yes"`.

### 11.3 Manual acceptance (performed with the user's Part B capture)

The dashboard values MUST equal the user's manual answers for: request frame, response frame, method, host, URI, IPs, ports, status code, `Server`, `Content-Type`, `Content-Length`, number of TCP segments, response time, and the POST parameters and their location.

---

## 12. Milestones (implement in order; verify each before proceeding)

| # | Milestone | Done when |
|---|---|---|
| M1 | Scaffold: project layout, `requirements.txt`, `.gitignore`, `.env.example`, theme config, tshark discovery | `streamlit run app.py` shows an empty white app with the sidebar upload control and the parser version |
| M2 | `pcap_parser.py` (passes 1–3) and field verification (Section 3.2) | Parsing the user's capture returns DataFrames; the packet count matches tshark |
| M3 | Overview tab (R24–R26) | The metrics match Wireshark's Capture File Properties; both charts render |
| M4 | Transaction matching and table (R27, R28), plus unit tests | All `test_matching.py` tests pass; the "Matches Wireshark" column is "Yes" for all rows on the user's Part B capture |
| M5 | Transaction details and Follow HTTP stream (R29) | Details for the POST transaction show the form parameters with their location, plus the segment count |
| M6 | AI assistant (R30–R32) | The five Section 10.2 questions return answers with an Evidence table and citation check |
| M7 | HTTP vs HTTPS tab (R35) | With the HTTP and HTTPS captures loaded, the report shows SNI and encrypted-record counts with evidence frames |
| M8 | Design pass with `/apple-design`, README, `docs/` templates, final test run | The checklist in Section 13 is fully satisfied |

After each milestone, give the user a brief summary: what was built, how it was verified, and any open question.

---

## 13. Definition of Done

- [ ] R23–R32 and R35 are implemented exactly as specified. R33 and R34 have templates ready for the user.
- [ ] No capture data reaches the LLM other than tool outputs. No API key is in the code, the logs or the repository.
- [ ] The UI is white with black text and has no accent colors outside the charts.
- [ ] All tests pass, and the real-capture tests pass on the user's files.
- [ ] Every module and public function has a docstring and type hints. Names are meaningful, and comments explain the *why*.
- [ ] The README allows a fresh setup on macOS in under 10 minutes.
- [ ] Out-of-scope items (Section 14) are not implemented.

## 14. Out of Scope (MUST NOT implement in V1)

User accounts, persistence or databases, live capture, decryption of TLS, HTTP/2 or HTTP/3 parsing, protocol modules beyond HTTP and TLS metadata (DNS, SMB, credentials, maps), PDF or report export, dark mode, deployment or hosting, multi-file batch analysis beyond the two-capture comparison, and any decorative features.

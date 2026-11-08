# PCAP Dashboard (Version 1)

A local dashboard that reads a PCAP or PCAPNG capture file, extracts the traffic
details itself, and reproduces the answers to Parts A and B of the assignment
automatically. It also includes an AI assistant that answers free-text questions
using only data extracted from the capture, and shows the frames each answer is
based on.

Communication Networks course, Assignment 1, Part C.

## Requirements

- macOS (Apple Silicon or Intel)
- Python 3.11 or later
- Wireshark, which provides the `tshark` command-line tool:
  - download it from <https://www.wireshark.org/download.html>, or
  - run `brew install --cask wireshark`
- A Groq API key, needed only for the Ask AI tab: <https://console.groq.com/keys>

## Setup

```bash
cd pcap-dashboard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Open `.env` and paste your Groq key after `GROQ_API_KEY=`:

```
GROQ_API_KEY=your_key_here
GROQ_MODEL=openai/gpt-oss-120b
```

If `tshark` is installed in an unusual location, add its full path to `.env` or
your shell, for example `TSHARK_PATH=/Applications/Wireshark.app/Contents/MacOS/tshark`.
The dashboard otherwise looks for tshark on your `PATH`, then in `Wireshark.app`,
`/opt/homebrew/bin` and `/usr/local/bin`.

## Run

```bash
source .venv/bin/activate
streamlit run app.py
```

The dashboard opens in your browser at <http://localhost:8501>.

Run the tests with:

```bash
pytest
```

## Usage

Upload a `.pcap`, `.pcapng` or `.cap` file with **Browse files** in the sidebar. The
captures used for the assignment are in `captures/`.

| Tab | What it shows |
|---|---|
| **Overview** | Packet count, start and end time, duration, top endpoints, protocols, top conversations, traffic over time by protocol, and protocol distribution. |
| **HTTP transactions** | Every HTTP request matched with its response: method, host, URI, addresses, ports, status, response time and frame numbers. Select a row to see the request and response headers, the parameters and where they were sent, TCP reassembly, the body, and Wireshark's Follow HTTP Stream output. |
| **Ask AI** | Ask a question in plain English, for example "Which request was the slowest?". Under each answer, **Evidence** lists the frames the answer is based on, and **Tool calls** shows how it was derived. |
| **HTTP vs HTTPS** | What an observer can and cannot see. Optionally upload a second capture (for example an HTTPS capture) to compare them side by side. Every statement cites evidence frames. |
| **Capture report** | A plain-language report of the whole capture, in nine sections: at a glance, an optional AI summary, who communicated with whom, protocols and what they do, a timeline of activity, every HTTP transaction explained, encrypted traffic, notable findings, and a glossary. Each section has an **Evidence** expander with the frames it is based on. The report works without an API key; with a key, **Generate plain-language summary** adds a short AI-written overview. |

## Architecture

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

| Module | Responsibility |
|---|---|
| `app.py` | Streamlit UI only: layout, widgets, charts. No parsing or analysis logic. |
| `pcap_parser.py` | The only module that runs tshark. Three read-only passes produce three DataFrames: all packets, HTTP messages, and TLS records. |
| `analysis.py` | Pure functions (no file access, no UI): summary, endpoints, protocols, charts data, request/response matching, transaction details, the AI query functions and the HTTP vs HTTPS report. |
| `ai_assistant.py` | Groq client, tool definitions, the tool-calling loop, the Evidence table and the citation check. Also writes the Capture report's optional AI summary. |
| `report.py` | The Capture report: pure functions that collect the report's facts (with evidence) from `analysis.py`, a protocol glossary, and fixed sentence templates that turn the facts into readable text. No parsing of its own. |
| `config.py` | Constants: tshark field lists, display limits, chart palette, model defaults. |

**Why tshark?** tshark uses the same dissectors as Wireshark, so frame numbers,
TCP reassembly and HTTP parsing are identical to what was seen manually in
Wireshark. The parsing itself (reading the output, building tables, matching,
counting) is done by this project's code.

## How request/response matching works

1. HTTP messages are grouped by TCP connection (`tcp.stream`).
2. Within each connection, messages are read in frame order. Requests wait in a
   first-in, first-out queue. Each response is paired with the oldest waiting
   request. HTTP/1.1 requires servers to answer in request order, even when
   several requests are sent before the first response (pipelining).
3. A request still waiting when the connection ends is shown as "No response
   captured". A response with no waiting request is shown as "Response without
   captured request".
4. Response time = response frame time − request frame time.
5. **Matches Wireshark:** after matching, each pair is compared with Wireshark's
   own pairing (`http.response_in` / `http.request_in`). "Yes" means this project's
   logic and Wireshark agree. Any "No" is reported above the table.

The frame numbers are the frames in which the HTTP message was completely
reassembled. These are the frames Wireshark labels as HTTP.

## How the AI is grounded and how evidence is produced

- The model **never** receives the capture file, packet bytes or the packet table.
  It can only call eight tools (for example `get_slowest_transactions` or
  `get_stream_summary`). Each tool runs a deterministic function in `analysis.py`
  and returns JSON with a `result` and an `evidence` list of frames, timestamps and
  short descriptions.
- The **Evidence** table under each answer is built by the program from those tool
  results, not from the model's text.
- **Citation check:** every frame number the model mentions in its answer is
  compared with the evidence frames. A frame that no tool returned is flagged as
  "Unverified reference: frame N".
- The model runs with `temperature=0` and at most 5 tool-call rounds per question.
  The system prompt is recorded in `docs/AI_USAGE.md`.

## Creativity (R35)

Two features go beyond the base requirements.

**HTTP vs HTTPS comparison.** This tab shows, from your own captures, what an observer
can and cannot see when traffic is encrypted. Every statement cites evidence frames.

**Capture report.** The other tabs answer specific questions, but they assume the
reader already knows what to look for and what the terms mean. The Capture report was
added to give a non-expert a complete picture of a capture in plain English: what
happened, who talked to whom, what each protocol does, how each HTTP request unfolded,
and what an observer could learn. It is built only from data the dashboard has already
extracted, every sentence cites the frames it comes from, and it works without any AI.
The optional AI summary is limited to the report's own facts, and any frame it cites
that is not in those facts is flagged, so the report stays verifiable rather than just
readable.

How the report is built:

- `report.build_report_facts()` collects the facts of every section from the same
  functions the other tabs use, so its numbers always match them. Each fact carries its
  evidence frames.
- Fixed sentence templates (`report.render_report_markdown()`) turn the facts into text.
  The "most likely your device" statement is labeled as an inference: it is the single
  (unicast) address with the most conversations. A tie is broken by preferring a
  private (home or office) address, and the text says when that happened.
- The timeline groups packets into kinds of activity (name lookups, TCP, TLS, HTTP...).
  A burst continues while that activity's packets are less than 1 second apart. The 15
  largest bursts are shown in time order; the rest are summarized as "Other activity".
- Notable findings are fixed rules: the slowest transaction, HTTP errors (4xx/5xx),
  requests without a response, orphan responses, rows that do not match Wireshark,
  reassembled responses, and form data sent in plaintext.

## Limitations

- HTTP is detected on standard ports only, by Wireshark's dissectors. HTTP on
  unusual ports is not recognized.
- HTTP/2 and HTTP/3 are out of scope. Encrypted HTTPS content is never decrypted.
- If one TCP segment carries two HTTP messages (rare), only the first is listed.
- The transaction table has 14 columns. On narrow windows it scrolls sideways.
- Very large captures parse slowly, because tshark reads the file three times.
  Each tshark call has a 120-second limit.
- Times are shown in this computer's local time zone, as Wireshark does.

## Security

The Groq API key is read from `.env`, which is listed in `.gitignore`. The key is
never committed, printed or logged. Do not include `.env` in the submission.

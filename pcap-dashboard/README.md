# PCAP Dashboard (Version 3)

A local dashboard that reads a PCAP or PCAPNG capture file, extracts the traffic
details itself, and reproduces the answers to Parts A and B of the assignment
automatically. It also includes an AI assistant that answers free-text questions
using only data extracted from the capture, and shows the frames each answer is
based on.

Communication Networks course. Version 1 was Assignment 1, Part C (git tag `v1`).
Version 2 is Assignment 2, Part C: it adds general traffic analysis. Any capture
can be split into flows, and features are extracted from each flow (see
[Flow analysis (V2)](#flow-analysis-v2)). Everything from Version 1 still works
unchanged. `git diff v1` shows exactly what Version 2 added.

Version 3 is Assignment 3, Part 2. It adds one tab, **Transport protocol**, for the
reliable protocol built over UDP in Assignment 3, Part 1: it rebuilds the protocol's
message flow from the capture, links it to the client and server logs, marks
retransmissions, duplicates, duplicate ACKs and gaps, and runs three automatic checks
(see [Transport protocol (V3)](#transport-protocol-v3)). Versions 1 and 2 are unchanged.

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
captures used for the assignments are in `captures/`: `Assignment_1_*` for
Version 1, and `scenario1_server_only`, `scenario2_server_proxy` and
`scenario3_server_down` (the Assignment 2 Part B recordings) for Version 2.
For Version 3, record a run of the Assignment 3 programs (for example with Wireshark on
the loopback interface) and upload it, then upload `client.jsonl` and `server.jsonl` from
the run's log folder in the Transport protocol tab.

| Tab | What it shows |
|---|---|
| **Overview** | Packet count, start and end time, duration, top endpoints, protocols, top conversations, traffic over time by protocol, and protocol distribution. |
| **HTTP transactions** | Every HTTP request matched with its response: method, host, URI, addresses, ports, status, response time and frame numbers. Select a row to see the request and response headers, the parameters and where they were sent, TCP reassembly, the body, and Wireshark's Follow HTTP Stream output. |
| **Flows** (V2) | Every flow (connection) of the capture: client and server address and port, start and end time, duration, packets and bytes. By default it shows only the flows of the Assignment 2 system (ports 5554 and 5555). Select a flow to see its basic features (first 30 packets, with a chart of packet sizes by direction) and its extra features, with the application data they were read from. |
| **Transport protocol** (V3) | The Assignment 3 protocol: optional upload of the client and server logs, a connection selector, the three automatic checks (PASS / WARNING / FAIL, an explanation and the evidence frames or log lines), and the message table in time order with filters by type and by mark. |
| **Ask AI** | Ask a question in plain English, for example "Which request was the slowest?" or "In which flow did the proxy answer from its cache?". Under each answer, **Evidence** lists the frames the answer is based on, and **Tool calls** shows how it was derived. |
| **HTTP vs HTTPS** | What an observer can and cannot see. Optionally upload a second capture (for example an HTTPS capture) to compare them side by side. Every statement cites evidence frames. |
| **Capture report** | A plain-language report of the whole capture, in nine sections: at a glance, an optional AI summary, who communicated with whom, protocols and what they do, a timeline of activity, every HTTP transaction explained, encrypted traffic, notable findings, and a glossary. Each section has an **Evidence** expander with the frames it is based on. The report works without an API key; with a key, **Generate plain-language summary** adds a short AI-written overview. |

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        app.py  (Streamlit UI)                    │
│  Sidebar: file upload · capture info     Tabs: Overview │ HTTP   │
│                                          transactions │ Flows │  │
│                                          Ask AI │ HTTP vs HTTPS  │
│                                          │ Capture report        │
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
| `config.py` | Constants: tshark field lists, display limits, chart palette, model defaults, (V2) TCP flag bits, system ports and the 30-packet window, and (V3) the Assignment 3 packet and log formats, the mark names and the two linking tolerances. |
| `flows.py` (V2) | Splits the packets into flows, decides the client and server of each flow, and adds each packet's direction. Builds the flow table. |
| `features.py` (V2) | The flow features: basic (Section 12) and extra (Section 13). Pure functions over one flow's packets. |
| `flow_queries.py` (V2) | The two AI query functions for flows (`list_flows`, `get_flow_features`), in the same result + evidence format as `analysis.py`. |
| `transport_model.py` (V3) | The records shared by the V3 modules: a decoded packet, a log event, a connection, a table row, a gap, a check result and its evidence. Data definitions only. |
| `transport_decoder.py` (V3) | Decodes UDP payloads as Assignment 3 packets and groups them into connections (one per UDP stream); decides the client (the sender of the protocol's SYN). |
| `transport_log.py` (V3) | Reads the client and server JSON Lines logs; gives every event a kind (sent, queued, dropped, timeout, ...) and reports malformed lines. |
| `transport_flow.py` (V3) | Links log "sent" events to frames, builds the message table, and computes the marks and the gaps. |
| `transport_checks.py` (V3) | The three automatic checks of Section 15, each with PASS / WARNING / FAIL, an explanation and evidence. |

In Version 2 the parser's packet pass also extracts `tcp.flags`, `tcp.len` and
`tcp.payload`. They are added as three new columns, so no Version 1 column changed.
The UI calls `flows.py` and `features.py` from a new **Flows** tab. Both the UI and
the AI read the same feature functions, so their numbers always match.

In Version 3 the packet pass also extracts `udp.length` and `udp.payload`, added as two
new columns (`udp_payload_len`, `udp_payload`). No earlier column changed. The four
`transport_*.py` modules are pure functions (no UI, no tshark); `app.py` only displays
their results in the **Transport protocol** tab.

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
  It can only call ten tools (for example `get_slowest_transactions`,
  `get_stream_summary`, or in V2 `list_flows` and `get_flow_features`). Each tool runs
  a deterministic function in `analysis.py` or `flow_queries.py` and returns JSON with a `result` and an `evidence` list of frames, timestamps and
  short descriptions.
- The **Evidence** table under each answer is built by the program from those tool
  results, not from the model's text.
- **Citation check:** every frame number the model mentions in its answer is
  compared with the evidence frames. A frame that no tool returned is flagged as
  "Unverified reference: frame N".
- The model runs with `temperature=0` and at most 5 tool-call rounds per question.
  The system prompt is `SYSTEM_PROMPT` in `ai_assistant.py`.

## Flow analysis (V2)

Version 2 analyzes any traffic, not only HTTP. It was built for the Assignment 2
captures: a JSON-over-TCP client, caching proxy (port 5554) and server (port 5555),
recorded on a loopback interface together with unrelated background traffic.

### Flows, clients and direction (Section 11)

- **Flow:** one TCP stream or one UDP stream, as numbered by Wireshark (`tcp.stream`,
  `udp.stream`). Wireshark builds these from the 5-tuple (addresses, ports,
  protocol). It also starts a new stream when a closed connection is reopened with
  the same ports, which a plain 5-tuple cannot tell apart. In `scenario3` the proxy's
  five refused attempts all reuse client port 49688, and they are five separate flows.
  Flow IDs look like `TCP-6`.
- **Client and server**, decided by the first rule that applies (shown in the table
  as "Client decided by"):
  1. **SYN sender:** the side that sent a SYN without ACK opened the connection.
  2. **Port numbers:** without a handshake in the capture, the server is the side with
     the lower port. Servers listen on fixed low ports, clients get high random ports.
  3. **First sender:** with equal ports (for example mDNS 5353 ↔ 5353), the side that
     sent the first packet.
- **Direction:** Client → Server = **+1**, Server → Client = **−1**.
- **Finding the system's flows:** a busy capture has dozens of flows. The Flows tab
  shows only flows on ports 5554/5555 by default, and filters by TCP/UDP. Any column
  can be sorted.

### Basic features (Section 12)

Computed on the **first 30 packets** of the flow:

| Feature | Definition |
|---|---|
| Packet sizes | Frame length of each packet (link-layer header included; 4 bytes on a loopback capture). |
| Directions | +1 / −1 for each packet. |
| IAT | Seconds since the previous packet; 0 for the first packet. |
| Packets per direction | Count of +1 and −1 packets. |
| Bytes per direction | Sum of frame lengths per direction. |
| Duration | Time of the last packet minus the first, within the 30 packets. |

**Fewer than 30 packets:** the three per-packet vectors are padded with **0** up to
length 30, so every flow has vectors of the same length. 0 can never be a real size
or direction (±1), so padding is easy to recognize. The real number of packets is
kept as `window_packet_count`.

### Extra features (Section 13)

Computed on the **whole flow**, because they describe the whole conversation: a
long connection's end, or a late repeated request, would be missed in the first 30
packets. The four application-layer features read the JSON messages (one per line,
ending with `\n`) of the Assignment 2 protocol. This works because that traffic is
not encrypted. On encrypted or other traffic no line parses as JSON, so they are 0,
and the two metadata features (5 and 6) still apply.

| # | Feature | What it describes | Why it helps classify traffic |
|---|---|---|---|
| 1 | Application messages per direction | Number of JSON requests and responses. Packets with no data (handshake, ACK, FIN) are not counted. | Separates one-shot connections (proxy → server: 1 request) from long interactive sessions (client → proxy: several). |
| 2 | Repeated requests | Requests identical to an earlier one in the flow, using the proxy's cache key (mode + stripped expression or prompt). | Repetitive traffic is typical of automated or polling clients, and it is what makes caching worthwhile. |
| 3 | Cache hits | Responses with `proxy_cache: true` (answered by the proxy) or `from_cache: true` (answered from the server's own cache). | Shows whether a proxy saved a trip to the server. Cached answers are faster and look different from computed ones. |
| 4 | Error responses and codes | Responses with `"ok": false`, counted per error code. | Separates healthy flows from failing ones and names the cause, e.g. `SERVER_UNAVAILABLE` in scenario 3. |
| 5 | Direction changes | How often the sender switches between client and server, packet by packet. | Request/response protocols switch often; downloads and streaming rarely. It is pure metadata, so it also works on encrypted traffic. |
| 6 | Connection end | Normal close (FIN), reset (RST), refused (SYN answered by RST), still open, or not TCP. | Refused connections reveal a server that is down (scenario 3). Resets often indicate errors. |

The **Application data** expander under the features lists every packet's JSON
payload, so each application feature can be checked against the capture.

## Transport protocol (V3)

Version 3 analyzes the reliable transfer protocol of Assignment 3, Part 1: a client and
a server that implement a TCP-like protocol (handshake, segments, sliding window,
cumulative ACK, timeout, retransmission) in the application layer, over UDP. Its packet
and log formats are defined in that repository's `protocol.md`; the field names used
here are in `config.py` (`PROTOCOL_*`, `LOG_FIELD_*` and the two `LOG_*` values check C reads:
the fast-retransmit reason words and the `TRANSFER_FAILED` event).

### What was added

- **Parser:** two new columns from the packet pass, `udp_payload_len` and `udp_payload`
  (`udp.length`, `udp.payload`, checked with `tshark -G fields`).
- **Four modules** of pure functions: `transport_decoder.py`, `transport_log.py`,
  `transport_flow.py`, `transport_checks.py`, plus `transport_model.py` for their shared
  records.
- **One tab**, Transport protocol, after Flows. Nothing that Versions 1 and 2 show or
  compute changed.

### Finding the protocol in a capture

- Every packet of the protocol is **one JSON object in one UDP datagram**, with the
  fields `type`, `seq`, `ack`, `size` and `payload` (base64), plus fixed extra fields per
  type. There are seven types: `SYN`, `SYN-ACK`, `ACK` (handshake step 3 only), `DATA`,
  `DATA-ACK` (the acknowledgement of data), `FIN`, `FIN-ACK`.
- A UDP payload **decodes** when it is such an object with the five common fields and a
  known type. A UDP stream with at least one decoded frame is a **protocol connection**.
  Ports are never used, so the programs can run on any port, and unrelated UDP traffic
  (DNS, mDNS, SSDP) is never mistaken for the protocol.
- A frame of a protocol connection that does not decode is listed with the mark
  `undecodable` and the reason. A packet that decodes but breaks the documented format
  (an extra or missing field, a `size` that does not match the payload) is listed under
  "Packets that break the documented format".
- **Client:** the side that sent the protocol's own SYN. Without a SYN in the capture,
  the side that sent DATA, ACK or FIN (types only the client sends). The V2 rule for UDP
  (port numbers) is not used here, and it is unchanged for the Flows tab.
- In the packets, `-1` means "no number". The one exception is the ACK of a DATA-ACK,
  where `-1` is a real value: "segment 0 has not arrived yet". The table shows it.

### The message table

One row per protocol frame, plus one row per log event that has no frame, in time order:
time, frame, direction, type, sequence number, ACK, attempt, payload size, frame length,
marks, source and the linked log line.

- **Source:** `PCAP` (the frame only), `Log` (a log event without a frame: DROPPED, a
  timeout, or a "sent" event the capture does not contain), or `PCAP + Log` (a frame
  linked to the log's "sent" event).
- **Attempt (log):** the packets carry no attempt number, so this column always comes
  from the client log, and is empty without it.
- A DROPPED or timeout row has no frame. Its note names the frames just before and just
  after it, for example "Between frame 41 and frame 42".

### Marks

| Mark | Rule |
|---|---|
| retransmission | The **client** sent this sequence number again. With the log: attempt > 1. Without it: the number already appeared from the client. Only the log can show a retransmission whose first attempt was dropped, because the capture then contains the segment once. |
| duplicate message | The **server** received a number it already had: a DATA frame whose number appeared in an earlier DATA frame. If attempt 1 was dropped, attempt 2 is a retransmission but **not** a duplicate. |
| duplicate ACK | A DATA-ACK that repeats the current highest ACK number, including `-1` repeated before segment 0 arrives. |
| old ACK | A DATA-ACK lower than the highest ACK number already sent. |
| gap opened (missing …) | A segment arrived while earlier numbers were missing. The mark lists the missing numbers. |
| gap closed (…; opened in frame N) | The frame that delivered the last missing number of a gap. The list of gaps (missing numbers, opening and closing frame) is under the table. |
| dropped by emulation | Log only: the loss emulation dropped the packet before `send`, so it has no frame. |
| timeout | Log only: the client's retransmission timer expired. |
| sent in log, not in capture / no sent event in log | The two kinds of disagreement between the log and the capture. Both are always shown. |

### Using the logs

Upload the client log, the server log, or both (JSON Lines, one event per line, with
`ts` in epoch seconds, `role` and `event`). Without logs, the table and the checks use
the capture only and say what could not be verified.

- **Linking:** only "sent" events (`<TYPE>_SENT`, for example `DATA_SENT`,
  `DATA-ACK_SENT`) can match a frame. `DATA_QUEUED` means the packet entered the
  emulated delay queue and is not on the wire yet; `DROPPED` never reaches it. A sent
  event is matched to a frame by **connection side, message type, number and order of
  appearance**: the k-th `DATA_SENT` of segment 7 is the k-th DATA frame with seq 7. The
  time only confirms the match: a pair more than 0.5 s apart is listed as a time
  mismatch.
- Events outside the connection's time span (±30 s) are not used for it. If no event
  falls in that span, or no sent event matches a frame, the tab says the log probably
  comes from a different run.
- A malformed line is listed with its file and line number and skipped; the rest of the
  file is still used.

### The automatic checks

Each check shows PASS, WARNING or FAIL **in text**, a short explanation, and its evidence
(frame, time, log line, what was wrong, expected and actual values). PASS means
"verified", never "no data". FAIL means there is evidence of a violation.

**A. Do the sequence numbers advance as they should?**
- New segments (attempt 1) must go 0, 1, 2, … in the order the client **decided** them
  (`DATA_QUEUED` or `DROPPED`, logged when the segment enters the emulated network).
  `DATA_SENT` is logged after the emulated delay, so a dropped segment can appear in the
  log before an earlier segment's `DATA_SENT`. Retransmissions are never errors.
- Every number from 0 to the last segment (FIN's `seq` − 1) must appear in the capture.
- Every gap must be explained by a `DROPPED` event of the missing number before the gap
  opened. With the log, an unexplained gap or a number that never reached the network is
  FAIL. Without the log it is WARNING (loss is likely but not proven).
- The highest DATA-ACK must cover the last segment.
- A capture that starts after the SYN is at best WARNING: earlier numbers were not seen.

**B. Did the client send more than the window allows?**
- From the client log: at each **new** segment, the logged `in_flight` (counted after
  adding this segment) must not exceed the logged `allowed_window`, which is the window
  at that moment (`min(window_size, rwnd, congestion window)`). Retransmissions, and data
  left in flight after the window shrank, are not violations.
- From the capture alone, as an independent check: at each new DATA frame, in flight =
  seq − highest ACK seen so far, compared with min(`window` from the SYN, `rwnd` from the
  server). This count can only be lower than the client's own count (the client decided
  before the emulated delay and knew at most these ACKs), so exceeding the limit is
  certain evidence.
- Without the log the congestion window is unknown: WARNING at best.

**C. Did a timeout lead to a retransmission as required?**
- Timeouts exist only in the client log (`TIMEOUT` for data, `HANDSHAKE_TIMEOUT` for the
  SYN, `CLOSE_TIMEOUT` for the FIN). Without it: WARNING. No timeout in the log: PASS,
  with the note that the rule was not exercised.
- Each timeout must be followed, before the next timeout, by a retransmission of the
  packet that timed out (same type, same seq for DATA, attempt > 1). It counts from the
  moment it enters the emulated network (queued), even if the emulation then drops it.
- A retransmission whose logged reason is a fast retransmit (three duplicate ACKs) does
  not answer a timeout.
- If the client gave up after the timeout (`TRANSFER_FAILED`, the retry limit), the
  result is WARNING: giving up is specified behaviour, but the run did not complete.

### Tested on real runs

The tests in `tests/test_transport_*.py` cover the two UDP columns of the parser (on a
small capture the test writes itself), decoding every type, rejecting unrelated UDP,
every mark (including attempt 1 dropped and attempt 2 sent), and each check with a
correct run, a broken run and no log. They also cover a window reduction that leaves too
much data in flight (which must not FAIL), handshake and closing timeouts, a client that
gives up (`TRANSFER_FAILED`, a WARNING), an empty file, and a server log loaded alone.
There are 44 test functions; pytest reports 55 tests, because two decoder tests run once
per case (7 message types, 6 kinds of unrelated payload).

The tab was also run on loopback captures of the Assignment 3 programs (recorded with
`dumpcap`, kept out of git). Results with both logs loaded:

| Run | Conditions | Frames | A | B | C | Without logs (A / B / C) |
|---|---|---|---|---|---|---|
| No loss | 7,500 bytes, 19 segments, window 4 | 43 | PASS | PASS | PASS (not exercised) | PASS / WARNING / WARNING |
| Controlled loss | segments 0, 9, 17, 17, 18 dropped, timeout 0.5 s | 43 + 5 dropped | PASS | PASS | PASS (2 timeouts) | WARNING / WARNING / WARNING |
| Small size, small window | max message 5 bytes, window 1, 300 bytes | 125 | PASS | PASS | PASS (not exercised) | PASS / WARNING / WARNING |
| Small window with random loss | max 10 bytes, window 2, loss 2 %, 490 segments | 985 | PASS | PASS | PASS (7 timeouts) | WARNING / WARNING / WARNING |
| Dynamic message size | max 200, window 8, dynamic, loss 2 % | 131 | PASS | PASS | PASS (1 timeout) | WARNING / WARNING / WARNING |
| CUBIC | 100,000 bytes, max 200, window 64, loss 2 %, delay 50 ms, seed 11 | 1,005 + 12 dropped | PASS | PASS (window 2–27, 8 reductions) | PASS (not exercised) | WARNING / WARNING / WARNING |
| Compound | the same file and conditions as CUBIC, `cc:compound` | 1,005 + 12 dropped | PASS | PASS (window 2–31, 12 reductions) | PASS (1 timeout) | WARNING / WARNING / WARNING |
| Capture cut in the middle | the controlled-loss capture cut to frames 20–35 with `editcap` | 16 | WARNING | PASS | PASS | WARNING / WARNING / WARNING |

Two problems in the dashboard were found by these runs and fixed (decisions 11 and 20
below). No protocol violation was found. In every complete run, every "sent" event
matched its frame. In the cut capture, the "sent" events of the part that was cut away
have no frame, by design: they are listed as "sent in log, not in capture" when they are
within 0.5 s of the recorded part, and only counted (a note) when they are further away.

### Design decisions (V3)

Each entry: the question, the decision, and why. Where the assignment was ambiguous, the
reading closest to its text was chosen, then the simplest one.

1. **Finding the protocol.** By decoding, never by port: a UDP stream is a protocol
   connection if at least one payload decodes. *Why:* the task forbids ports, and the
   Assignment 3 programs accept any port.
2. **How strict the decoder is.** The five common fields and a known type are required;
   other deviations from `protocol.md` (extra or missing extra fields, wrong `size`) are
   reported as notes, not rejections. *Why:* a strict decoder would hide a packet that
   is malformed, while the dashboard should help debug exactly that packet.
3. **Client without a SYN.** The sender of DATA / ACK / FIN, else the first sender, and
   the rule used is shown. *Why:* only the client sends those types (`protocol.md` 1.2).
4. **Attempt numbers.** Read only from the client log; the column is labelled
   "Attempt (log)". *Why:* the packets carry no attempt field (`protocol.md` 1.1).
5. **Retransmission without a log.** The client sent the same number again in the
   capture. *Why:* it is the only evidence there; the explanation says that a
   retransmission whose first attempt was dropped cannot be seen without the log.
6. **Duplicate message.** A DATA frame whose number appeared in an earlier DATA frame.
   *Why:* the emulation drops before `send`, and loopback delivers every captured frame,
   so every DATA frame in the capture reached the server.
7. **Duplicate ACK before segment 0.** A repeated `-1` is a duplicate ACK. *Why:* it
   repeats the current highest ACK ("still waiting for segment 0"), exactly what the
   client counts toward fast retransmit.
8. **Gaps.** A new gap holds only numbers not already in an open gap; it closes when its
   last missing number arrives. When the capture starts after the SYN, numbering starts
   at the lowest DATA number seen. *Why:* one loss is reported once, and segments sent
   before the capture started are not reported as missing.
9. **Linking a log event to a frame.** By side, type, number (seq for DATA/FIN, ack for
   DATA-ACK) and order of appearance; time only confirms (0.5 s tolerance). A pair whose
   times disagree is kept and reported. *Why:* the task requires order, not nearest time.
   On the real runs every sent event matched within microseconds.
10. **Which log events belong to a connection.** Those within its first and last frame
    ±30 s. *Why:* the Assignment 3 server serves one client at a time (`protocol.md` 2),
    so connections do not overlap in time, and a log of another run is rejected.
11. **Order of new segments (check A).** Read from `DATA_QUEUED` / `DROPPED`, the
    client's decision time, not from `DATA_SENT`. *Why:* found on the controlled-loss
    run. `DROPPED` is logged at once, `DATA_SENT` after the emulated delay, so ordering
    by log time reported false jumps. The client decides in sequence order.
12. **A number missing from the capture while the log says it was sent.** WARNING, not
    FAIL. *Why:* that is a capture problem (the recording missed a packet), not a
    protocol violation.
13. **No log and no gap.** Check A can PASS from the capture alone. *Why:* with no gap,
    every new number arrived as the previous contiguous number + 1, so the order is
    verified.
14. **Window check in the log.** Violation when the logged `in_flight` > `allowed_window`
    for a new segment. *Why:* the client counts `in_flight` after adding the segment and
    sends new data only while the count before it is below the window
    (`protocol.md` D-19). One event per transmission (`DATA_SENT` or `DROPPED`) is used,
    so `DATA_QUEUED`, which repeats the same values, is not counted twice.
15. **Window check from the capture.** In flight = seq − highest ACK so far, against
    min(`window` in the SYN, latest `rwnd`). *Why:* it needs no log, and it can only
    undercount the client's own view, so a violation it finds is real. Without a SYN the
    limit is unknown and the check says so.
16. **What answers a timeout.** A retransmission of the same packet with attempt > 1,
    counted from `DATA_QUEUED`, `DROPPED` or `<TYPE>_SENT`. *Why:* the rule says a
    dropped retransmission still counts, and with a timeout shorter than the emulated
    delay the next timeout can fire while the copy is still queued.
17. **Fast retransmit.** Recognised by the logged reason (`fast_retransmit`). It does not
    answer a timeout. *Why:* the task asks not to confuse the two; the reason is logged
    with every retransmission.
18. **Handshake and closing timeouts.** Included in check C (the SYN or FIN must be sent
    again), and giving up at the retry limit is WARNING. *Why:* they are timeouts too,
    and the retry limit is specified behaviour (`protocol.md` 2.1, 2.3).
19. **Caching.** Results are cached by the capture's SHA-256 and a fingerprint of the
    uploaded logs. The log uploader's key includes the capture's SHA-256, so loading a
    new capture clears the old logs and results.
20. **A capture that starts or ends in the middle of a connection.** "Sent" events of the
    log outside the recorded span are counted apart and not reported as missing from the
    capture; without a SYN, the order of new segments starts at the first new segment
    in the log. *Why:* found by cutting a real capture with `editcap`: the whole log was
    compared with part of the transfer, which gave a false FAIL.

### Limitations (V3)

- **Detection depends on the JSON format.** A UDP stream is found by decoding its payload.
  A protocol that changed its packet format (for example, binary headers) would not be
  recognised; the tab then says that no protocol traffic was found.
- **One connection at a time.** Log events are given to a connection by time. Two
  connections that overlap in time (not possible with the Assignment 3 server, which
  serves one client at a time) would share the same log events.
- **Without the client log** the dashboard cannot see attempt numbers, timeouts, drops or
  the congestion window, so check C and the log half of check B are WARNING, and a
  retransmission whose first attempt was dropped looks like a normal segment.
- **Changes of the window size are not shown** (no congestion-window graph; out of scope
  for R1–R6). Check B uses the `allowed_window` logged with each new segment instead.
- **Loopback captures.** The duplicate-message mark assumes that every captured DATA
  frame reached the server, which holds on loopback. A capture taken on a lossy link
  between the two hosts could show a frame that the server never received.
- The V2 **Flows** tab still decides the client of a UDP flow by port numbers, as before;
  only the Transport protocol tab uses the protocol's SYN.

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
- (V2) Flows are TCP and UDP streams only. Other traffic (ARP, ICMP) is not part of
  any flow.
- (V2) The application features understand only the Assignment 2 JSON protocol. TCP
  retransmissions are not removed before the messages are read, so a retransmitted
  message would be counted twice (none occur in the Assignment 2 captures).
- (V2) The client and server roles for the AI (`system_role`) are decided from the
  ports 5554/5555 of the Assignment 2 system.
- (V3) See [Limitations (V3)](#limitations-v3).

## Security

The Groq API key is read from `.env`, which is listed in `.gitignore`. The key is
never committed, printed or logged. Do not include `.env` in the submission.

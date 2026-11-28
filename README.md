# Communication Networks — PCAP Dashboard (Assignment 1 and Assignment 2, Part C)

A local web dashboard that reads a Wireshark capture file (`.pcap` / `.pcapng`),
extracts the traffic details itself, and reproduces the answers from Parts A and B
of the assignment automatically. Every answer shows where it came from, as frame
numbers and timestamps.

- **Version 1** (Assignment 1, Part C) is marked by the git tag `v1`.
- **Version 2** (Assignment 2, Part C) extends it with general traffic analysis. It
  splits a capture into flows (connections), identifies each flow's client and server,
  and extracts features from each flow: the first 30 packets' sizes, directions and
  timing, plus application-layer features such as requests, cache hits and errors.
  `git diff v1` shows everything Version 2 added.

## What it does

The dashboard has six tabs:

| Tab | What it shows |
|---|---|
| **Overview** | Packet count, start and end time, duration, top endpoints, protocols, and two charts. |
| **HTTP transactions** | Every HTTP request matched with its response: method, host, URI, addresses, ports, status, response time and frame numbers. Select a row for full details: headers, parameters, TCP reassembly, body, and Follow HTTP Stream. |
| **Flows** (V2) | Every flow of the capture with its client, server, times, packets and bytes. Select a flow to see its basic and extra features. |
| **Ask AI** | Ask questions in plain English, for example "Which request was the slowest?" or "Which flow had a cache hit?". Answers come with the frames they are based on. |
| **HTTP vs HTTPS** | What an observer can and cannot see when traffic is encrypted. |
| **Capture report** | A plain-language report of the whole capture, with evidence for every statement and an optional AI summary. |

## How it works

1. **Reading the capture.** The dashboard runs `tshark`, Wireshark's command-line tool,
   so frame numbers and reassembly are identical to what Wireshark shows. The project's
   own code turns tshark's output into tables.
2. **Analysis.** Plain Python functions compute every number. Requests are matched to
   responses by the project's own logic: within each TCP connection, each response
   belongs to the oldest unanswered request. Each pair is then checked against
   Wireshark's own pairing ("Matches Wireshark"). In V2, packets are grouped into
   flows by Wireshark's stream number. The client is the side that sent the SYN, and
   features are computed per flow.
3. **AI.** The AI (Groq) never sees the capture file. It can only call fixed functions
   that return extracted data together with evidence frames. Any frame the AI mentions
   that is not in that evidence is flagged as "Unverified reference".

## Repository contents

- `pcap-dashboard/` — the dashboard: source code, tests, captures and documentation.
  See [`pcap-dashboard/README.md`](pcap-dashboard/README.md) for full setup, usage and
  architecture details.
- `Network Course Implementation Instructions.md` — the specification the dashboard was
  built from.

## Quick start (macOS)

Requires Python 3.11+ and Wireshark (`brew install --cask wireshark`).

```bash
cd pcap-dashboard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # optional: add GROQ_API_KEY to enable the AI features
streamlit run app.py
```

Run the tests with `pytest`.

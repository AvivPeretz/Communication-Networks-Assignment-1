"""Build the Capture report: a plain-language explanation of one capture, with evidence.

The report is assembled in two steps, both pure and deterministic:
  1. build_report_facts() collects every fact from data the dashboard has already
     extracted (ParsedCapture and the functions in analysis.py). No new parsing.
     Every factual item carries "evidence": the frames it was derived from.
  2. render_report_markdown() / render_section_markdown() turn those facts into
     readable sentences with fixed templates.

The optional AI summary (ai_assistant.generate_report_narrative) receives only the
facts from step 1, so it cannot see anything the report does not already contain.
"""

from __future__ import annotations

import ipaddress
from typing import Any

import pandas as pd

import analysis
from pcap_parser import ParsedCapture

NO_DESCRIPTION = "No description available"

# Plain-language explanations of protocols the dashboard can display. A protocol that
# is not listed here is shown with NO_DESCRIPTION rather than an invented explanation.
PROTOCOL_GLOSSARY: dict[str, str] = {
    "Ethernet": "The local-network technology that carries data between devices on the same network, "
                "using hardware (MAC) addresses.",
    "ARP": "Address Resolution Protocol. A device uses it on the local network to find the hardware (MAC) "
           "address that belongs to an IPv4 address.",
    "IPv4": "Internet Protocol version 4. It gives every packet a source and a destination address "
            "(such as 192.168.1.10) so it can be delivered across networks.",
    "IPv6": "Internet Protocol version 6, the successor of IPv4, with much longer addresses (such as fe80::1).",
    "TCP": "Transmission Control Protocol. It sets up a reliable, ordered connection between two programs and "
           "resends lost data. Classic web traffic (HTTP and HTTPS) runs over TCP.",
    "UDP": "User Datagram Protocol. It sends individual messages without setting up a connection or "
           "guaranteeing delivery, which suits quick exchanges such as DNS lookups.",
    "DNS": "Domain Name System. It translates names such as httpbin.org into IP addresses.",
    "HTTP": "Hypertext Transfer Protocol, the web's request-and-response protocol. Without encryption, "
            "everything in it, including headers and form data, can be read on the network.",
    "TLS": "Transport Layer Security. It encrypts a connection so that only the two endpoints can read its "
           "content. HTTPS is HTTP sent inside TLS.",
    "QUIC": "A newer transport protocol that runs over UDP and has TLS 1.3 encryption built in. It carries HTTP/3.",
    "ICMP": "Internet Control Message Protocol. It carries network control and error messages for IPv4, such as "
            "\"destination unreachable\" and the echo messages used by ping.",
    "ICMPv6": "The IPv6 version of ICMP. Besides error and ping messages, IPv6 uses it to discover neighbors "
              "and routers on the local network.",
    "MDNS": "Multicast DNS. It lets devices on a local network find each other by name (such as printer.local) "
            "without a DNS server.",
    "SSDP": "Simple Service Discovery Protocol. Devices such as smart TVs and routers use it to announce and "
            "discover services on the local network (part of UPnP).",
    "NBNS": "NetBIOS Name Service. An older Windows protocol for resolving computer names to IP addresses on a "
            "local network.",
    "DHCP": "Dynamic Host Configuration Protocol. It gives a device its IP address and other network settings "
            "when it joins a network.",
    "LLMNR": "Link-Local Multicast Name Resolution. It lets devices on the same local network resolve each "
             "other's names when DNS cannot.",
    "IGMP": "Internet Group Management Protocol. An IPv4 device uses it to tell local routers which multicast "
            "groups it wants to receive.",
}

# Definitions of the technical terms the report uses (the report's Glossary section).
TERM_GLOSSARY: list[tuple[str, str]] = [
    ("Frame", "One captured packet. Frames are numbered from 1 in the order they were recorded; these numbers "
              "are what the report cites as evidence."),
    ("Stream", "One TCP connection between two programs. Wireshark numbers streams from 0."),
    ("Port", "A number that identifies a program or service on a device, for example 80 for HTTP and 443 "
             "for HTTPS."),
    ("Status code", "The three-digit number a web server returns to say how a request went, for example "
                    "200 (OK) or 404 (Not Found)."),
    ("Response time", "The time from the frame that completed a request to the frame that completed its "
                      "response."),
    ("TCP segment", "One piece of a TCP data stream. A large HTTP message can be split into several segments, "
                    "which Wireshark joins back together (reassembles)."),
    ("SNI", "Server Name Indication: the name of the website a client asks for at the start of a TLS "
            "connection. In most connections it is sent unencrypted, so an observer can see it."),
    ("Plaintext", "Data sent without encryption, which anyone who can capture the traffic can read."),
]

# Timeline: what kind of activity each protocol family represents.
PHASE_BY_PROTOCOL_FAMILY: dict[str, str] = {
    "DNS": "Name lookups", "MDNS": "Name lookups", "LLMNR": "Name lookups", "NBNS": "Name lookups",
    "ARP": "Address resolution (ARP)",
    "DHCP": "Network configuration (DHCP)",
    "TCP": "TCP connection traffic",
    "HTTP": "HTTP requests and responses",
    "TLS": "Encrypted sessions (TLS)",
    "QUIC": "Encrypted sessions (QUIC)",
    "ICMP": "Network control messages (ICMP)", "ICMPv6": "Network control messages (ICMP)",
    "SSDP": "Local service discovery",
}
# A burst of one kind of activity ends when its packets are more than this far apart.
BURST_GAP_S = 1.0
MAX_TIMELINE_PHASES = 15
TOP_ENDPOINTS_IN_REPORT = 5
TOP_CONVERSATIONS_IN_REPORT = 5
# Keeps the page (and the AI summary's input) readable on captures with many requests.
MAX_TRANSACTIONS_IN_REPORT = 100

SECTION_TITLES: list[tuple[str, str]] = [
    ("at_a_glance", "At a glance"),
    ("summary", "Plain-language summary"),
    ("communication", "Who communicated with whom"),
    ("protocols", "Protocols found and what they do"),
    ("timeline", "Timeline of activity"),
    ("http", "HTTP activity explained"),
    ("encrypted", "Encrypted traffic (HTTPS/TLS)"),
    ("findings", "Notable findings"),
    ("glossary", "Glossary"),
]

VISIBLE_ITEMS = ["IP addresses and ports", "Packet sizes and timings", "Server name", "TLS version"]
HIDDEN_ITEMS = ["HTTP method, URI, headers", "Form parameters and body"]


# --- Small helpers ----------------------------------------------------------------------


def protocol_family(protocol: str) -> str:
    """Map Wireshark's Protocol column value to its family ("TLSv1.3" -> "TLS", "HTTP/JSON" -> "HTTP").

    How it works: cut the name at "/", then group the versions together: anything starting
    with TLS (or SSL) -> "TLS", any IGMP version -> "IGMP".
    """
    base = str(protocol).split("/", 1)[0]
    upper = base.upper()
    if upper.startswith("TLS") or upper == "SSL":
        return "TLS"
    if upper.startswith("IGMP"):
        return "IGMP"
    return base


# Case-insensitive lookup table, built once ("Mdns" and "MDNS" find the same entry).
_GLOSSARY_BY_UPPER_NAME: dict[str, str] = {name.upper(): text for name, text in PROTOCOL_GLOSSARY.items()}


def describe_protocol(protocol: str) -> str:
    """The glossary explanation for a protocol, or NO_DESCRIPTION if it is not in the glossary.

    Quiz tip: a protocol we have no text for gets "No description available"; the report
    never invents an explanation.
    """
    return _GLOSSARY_BY_UPPER_NAME.get(protocol_family(protocol).upper(), NO_DESCRIPTION)


def phase_for_protocol(protocol: str) -> str:
    """The timeline phase a packet belongs to, based on its protocol.

    Example: DNS and MDNS -> "Name lookups"; an unknown family X -> "X traffic".
    """
    family = protocol_family(protocol)
    return PHASE_BY_PROTOCOL_FAMILY.get(family, f"{family} traffic")


def escape_markdown(text: object) -> str:
    """Escape characters that Markdown would interpret, so values appear exactly as captured.

    File names such as "Assignment_1_PartB" would otherwise turn into italics.

    How it works: puts a backslash in front of every character Markdown treats as formatting
    (such as _ and *), so the text is shown exactly as captured.
    """
    escaped = str(text)
    for character in "\\`*_{}[]<>#|$~":
        escaped = escaped.replace(character, "\\" + character)
    return escaped


def format_count(number: int | float) -> str:
    """Format an integer with thousands separators: 1397 -> "1,397".

    In plain English: the "," in f"{n:,}" adds the thousands separators.
    """
    return f"{int(number):,}"


def plural(count: int, singular: str, plural_form: str | None = None) -> str:
    """Count and noun with the right number: "1 packet", "3 packets".

    Example: plural(3, "packet") -> "3 packets"; plural(2, "address", "addresses") -> "2
    addresses".
    """
    word = singular if count == 1 else (plural_form or singular + "s")
    return f"{format_count(count)} {word}"


def join_words(words: list[str]) -> str:
    """Join a list in plain English: ["a", "b", "c"] -> "a, b and c".

    How it works: all words except the last are joined with ", ", then " and " + the last
    word.
    """
    if len(words) <= 1:
        return "".join(words)
    return ", ".join(words[:-1]) + " and " + words[-1]


def cite(frames: list[int]) -> str:
    """Format frame numbers as a citation the citation check understands: "(frames 1, 3)".

    How it works: remove repeated frames (dict.fromkeys), sort them, and use "frame" for one
    or "frames" for several. This matches what the citation check looks for.
    """
    unique = sorted(dict.fromkeys(int(frame) for frame in frames))
    if not unique:
        return ""
    label = "frame" if len(unique) == 1 else "frames"
    return f"({label} {', '.join(str(frame) for frame in unique)})"


def _evidence_frames(evidence: list[dict[str, Any]]) -> list[int]:
    """The frame numbers in a list of evidence items.

    In plain English: picks the frame number out of every evidence item.
    """
    return [item["frame"] for item in evidence]


def _range_evidence(packets: pd.DataFrame, frames: pd.Series, what: str) -> list[dict[str, Any]]:
    """Evidence for a group of packets: its first and its last frame.

    How it works: .iloc[0] and .iloc[-1] are the first and last frame of the group. A group
    of one packet gets one item.
    """
    first, last = int(frames.iloc[0]), int(frames.iloc[-1])
    evidence = [analysis.packet_evidence(packets, first, f"First packet of {what}")]
    if last != first:
        evidence.append(analysis.packet_evidence(packets, last, f"Last packet of {what}"))
    return evidence


def collect_evidence(node: Any) -> list[dict[str, Any]]:
    """Every evidence item found anywhere inside a facts section, de-duplicated and sorted by frame.

    How it works: the inner walk() function visits every dict and list inside the facts, at
    any depth, and collects every "evidence" list it finds. Repeats are removed, and the
    result is sorted by frame.
    """
    unique: dict[tuple[int, str], dict[str, Any]] = {}

    def walk(value: Any) -> None:
        """Visit nested dicts and lists, collecting the contents of "evidence" keys.

        It is recursive: it calls itself on every child value.
        """
        if isinstance(value, dict):
            for item in value.get("evidence", []):
                unique.setdefault((item["frame"], item["detail"]), item)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(node)
    return sorted(unique.values(), key=lambda item: (item["frame"], item["detail"]))


def section_evidence(facts: dict[str, Any], section_id: str) -> list[dict[str, Any]]:
    """The evidence behind one report section, for its "Evidence" expander.

    In plain English: the evidence of one report section, shown in that section's Evidence
    expander.
    """
    return collect_evidence(facts.get(section_id, {}))


# --- Facts: one builder per section ------------------------------------------------------


def _at_a_glance_facts(
    capture: ParsedCapture, protocols: pd.DataFrame, transactions: pd.DataFrame, has_https: bool,
) -> dict[str, Any]:
    """Section 1: the headline numbers, the same values as the Overview tab.

    How it works: reuse compute_capture_summary() (the same numbers as the Overview tab).
    pd.concat joins the source and destination columns into one, and .unique() leaves each
    address once, which counts the endpoints. The top 3 protocols are the dominant ones.
    """
    summary = analysis.compute_capture_summary(capture)
    if summary.packet_count == 0:
        return {"file_name": capture.file_name, "packet_count": 0}
    packets = capture.packets
    addresses = pd.concat([packets["src_addr"], packets["dst_addr"]]).unique()
    return {
        "file_name": capture.file_name,
        "packet_count": summary.packet_count,
        "start_time": analysis.format_timestamp(summary.start_time),
        "end_time": analysis.format_timestamp(summary.end_time),
        "duration_s": summary.duration_s,
        "total_bytes": summary.total_bytes,
        "endpoint_count": len(addresses),
        "dominant_protocols": [
            {"protocol": row["Protocol"], "share_percent": float(row["% of packets"])}
            for _, row in protocols.head(3).iterrows()
        ],
        "http_transaction_count": len(transactions),
        "has_http": not transactions.empty,
        "has_https": has_https,
        "evidence": [
            analysis.packet_evidence(packets, summary.first_frame, "First packet of the capture"),
            analysis.packet_evidence(packets, summary.last_frame, "Last packet of the capture"),
        ],
    }


def _is_unicast_ip(address: str) -> bool:
    """True for a single device's IP address (not a MAC, multicast or broadcast address).

    How it works: ipaddress.ip_address() reads the text as an IP address; a MAC address
    fails, so False. Multicast, "unspecified" (0.0.0.0) and broadcast (255.255.255.255)
    addresses are not one device, so they are False too.
    """
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False  # a MAC address, used for non-IP frames such as ARP
    return not (parsed.is_multicast or parsed.is_unspecified or str(parsed) == "255.255.255.255")


def _is_private_ip(address: str) -> bool:
    """True for addresses used inside home and office networks (e.g. 10.x, 192.168.x).

    Example: 192.168.1.5 and 10.0.0.2 are private (home/office networks); 8.8.8.8 is not.
    """
    try:
        return ipaddress.ip_address(address).is_private
    except ValueError:
        return False


def _frames_involving(packets: pd.DataFrame, address: str) -> pd.Series:
    """Frame numbers of every packet sent or received by an address, in capture order.

    How it works: mask is True for packets where the address is the source OR the
    destination; .loc[mask, "frame_number"] takes those packets' frame numbers.
    """
    mask = (packets["src_addr"] == address) | (packets["dst_addr"] == address)
    return packets.loc[mask, "frame_number"]


def _conversation_details(packets: pd.DataFrame, address_a: str, address_b: str) -> dict[str, Any]:
    """Most common protocol and port of one conversation, with its first and last frame.

    How it works:
    1. Keep the packets between the two addresses, in both directions.
    2. value_counts() finds the most common protocol.
    3. For each packet take the lower of its two ports (min(axis=1) works row by row); the
       most common one is usually the service port (80, 443, 53, ...).
    """
    mask = ((packets["src_addr"] == address_a) & (packets["dst_addr"] == address_b)) | (
        (packets["src_addr"] == address_b) & (packets["dst_addr"] == address_a)
    )
    pair_packets = packets[mask]
    protocol_counts = pair_packets["protocol"].value_counts()
    # The lower of the two ports is usually the service port (80, 443, 53, ...).
    service_ports = pair_packets[["src_port", "dst_port"]].dropna().min(axis=1).value_counts()
    return {
        "main_protocol": str(protocol_counts.index[0]),
        "main_protocol_packets": int(protocol_counts.iloc[0]),
        "main_port": int(service_ports.index[0]) if not service_ports.empty else None,
        "evidence": _range_evidence(packets, pair_packets["frame_number"], f"conversation {address_a} <-> {address_b}"),
    }


def _communication_facts(capture: ParsedCapture) -> dict[str, Any]:
    """Section 3: the likely local device, top endpoints and top conversations.

    How it works:
    1. List all conversations, and count in how many each address takes part.
    2. Candidates for "your device" are single-device IP addresses.
    3. The winner has the most conversations; on a tie a private address wins, then more
       packets, then alphabetical order. min(..., key=...) with negative numbers makes the
       biggest win.
    4. Store WHY a tie was decided, so the text never claims more than the data shows.
    5. Add the top 5 endpoints and the top 5 conversations, each with evidence.
    """
    packets = capture.packets
    if packets.empty:
        return {"local_host": None, "endpoints": [], "conversations": []}

    # "limit" = everything: there are never more conversations than packets, and never
    # more endpoints than distinct addresses.
    all_conversations = analysis.compute_top_conversations(packets, limit=len(packets))
    peer_counts = pd.concat([all_conversations["Address A"], all_conversations["Address B"]]).value_counts()
    address_count = pd.concat([packets["src_addr"], packets["dst_addr"]]).nunique()
    endpoint_table = analysis.compute_top_endpoints(packets, limit=address_count).set_index("Address")

    candidates = [address for address in peer_counts.index if _is_unicast_ip(address)]
    local_host = None
    if candidates:
        # Most conversations wins; a private (home/office) address wins a tie, then more packets.
        best = min(candidates, key=lambda address: (
            -int(peer_counts[address]), not _is_private_ip(address),
            -int(endpoint_table.at[address, "Packets"]), address,
        ))
        tied = [address for address in candidates
                if address != best and int(peer_counts[address]) == int(peer_counts[best])]
        # Record why this address won a tie, so the text never overstates the evidence.
        if not tied:
            tie_break = None
        elif _is_private_ip(best) and not all(_is_private_ip(address) for address in tied):
            tie_break = "private_address"
        else:
            tie_break = "more_packets_or_order"
        local_host = {
            "address": best,
            "conversation_count": int(peer_counts[best]),
            "tie_break": tie_break,
            "packets": int(endpoint_table.at[best, "Packets"]),
            "bytes": int(endpoint_table.at[best, "Bytes"]),
            "evidence": _range_evidence(packets, _frames_involving(packets, best), f"traffic of {best}"),
        }

    endpoints = [
        {
            "address": row["Address"], "packets": int(row["Packets"]), "bytes": int(row["Bytes"]),
            "packets_sent": int(row["Packets sent"]), "packets_received": int(row["Packets received"]),
            "evidence": _range_evidence(packets, _frames_involving(packets, row["Address"]),
                                        f"traffic of {row['Address']}"),
        }
        for _, row in analysis.compute_top_endpoints(packets, limit=TOP_ENDPOINTS_IN_REPORT).iterrows()
    ]

    conversations = []
    for _, row in all_conversations.head(TOP_CONVERSATIONS_IN_REPORT).iterrows():
        conversation = {
            "address_a": row["Address A"], "address_b": row["Address B"],
            "packets": int(row["Packets"]), "bytes": int(row["Bytes"]),
        }
        conversation.update(_conversation_details(packets, row["Address A"], row["Address B"]))
        conversations.append(conversation)

    return {"local_host": local_host, "endpoints": endpoints, "conversations": conversations}


def _protocol_facts(capture: ParsedCapture, protocols: pd.DataFrame) -> dict[str, Any]:
    """Section 4: every protocol with its count, share and glossary explanation.

    In plain English: one item per protocol, with its packets, bytes, share, glossary text,
    and its first and last frame as evidence.
    """
    packets = capture.packets
    items = []
    for _, row in protocols.iterrows():
        frames = packets.loc[packets["protocol"] == row["Protocol"], "frame_number"]
        items.append({
            "protocol": row["Protocol"],
            "packets": int(row["Packets"]),
            "bytes": int(row["Bytes"]),
            "share_percent": float(row["% of packets"]),
            "description": describe_protocol(row["Protocol"]),
            "evidence": _range_evidence(packets, frames, f"{row['Protocol']} traffic"),
        })
    return {"items": items}


def _timeline_facts(capture: ParsedCapture) -> dict[str, Any]:
    """Section 5: bursts of each kind of activity, the largest ones in time order.

    Packets are grouped by phase (name lookups, TCP, TLS, ...). Within a phase, a burst
    continues while its packets are at most BURST_GAP_S apart, even if other kinds of
    traffic are interleaved, so overlapping activities each appear as one phase.

    How it works:
    1. Label every packet with its phase (name lookups, TCP, TLS, ...).
    2. Within one phase, .diff() gives the gap to the previous packet of that phase. A gap
       of more than 1 s starts a new burst. .cumsum() (running total) turns the True/False
       list into burst numbers: F,F,T,F,T -> 0,0,1,1,2.
    3. groupby(burst number) gives each burst's times, packets, bytes and frames.
    4. Keep the 15 biggest bursts, shown in time order; the rest are summed up as "other
       activity".
    """
    packets = capture.packets
    if packets.empty:
        return {"phases": [], "other_activity": None}

    labeled = packets.assign(phase=packets["protocol"].map(phase_for_protocol))
    bursts: list[dict[str, Any]] = []
    for phase_name, phase_packets in labeled.groupby("phase", sort=False):
        # A new burst starts wherever the gap to the previous packet of this phase is too long.
        burst_number = (phase_packets["time_relative"].diff() > BURST_GAP_S).cumsum()
        for _, burst in phase_packets.groupby(burst_number):
            bursts.append({
                "phase": str(phase_name),
                "start_s": round(float(burst["time_relative"].iloc[0]), 3),
                "end_s": round(float(burst["time_relative"].iloc[-1]), 3),
                "packets": len(burst),
                "bytes": int(burst["length"].sum()),
                "first_frame": int(burst["frame_number"].iloc[0]),
                "last_frame": int(burst["frame_number"].iloc[-1]),
            })

    largest_first = sorted(bursts, key=lambda burst: (-burst["packets"], burst["start_s"], burst["first_frame"]))
    shown = sorted(largest_first[:MAX_TIMELINE_PHASES], key=lambda burst: (burst["start_s"], burst["first_frame"]))
    remaining = largest_first[MAX_TIMELINE_PHASES:]
    # Evidence lookups scan the packet table, so they are made only for the bursts shown.
    for burst in shown:
        evidence = [analysis.packet_evidence(packets, burst["first_frame"], f"First packet of {burst['phase']} burst")]
        if burst["last_frame"] != burst["first_frame"]:
            evidence.append(analysis.packet_evidence(packets, burst["last_frame"], f"Last packet of {burst['phase']} burst"))
        burst["evidence"] = evidence

    other_activity = None
    if remaining:
        earliest = min(remaining, key=lambda burst: (burst["start_s"], burst["first_frame"]))
        latest = max(remaining, key=lambda burst: (burst["end_s"], burst["last_frame"]))
        other_activity = {
            "bursts": len(remaining),
            "packets": sum(burst["packets"] for burst in remaining),
            "evidence": [
                analysis.packet_evidence(packets, earliest["first_frame"], "Earliest packet of the other activity"),
                analysis.packet_evidence(packets, latest["last_frame"], "Latest packet of the other activity"),
            ],
        }
    return {"phases": shown, "other_activity": other_activity}


def _segment_frames(capture: ParsedCapture, transaction: pd.Series) -> list[int]:
    """Frames of the TCP segments a response was reassembled from ([] for one segment).

    In plain English: looks up the response row in http_packets and returns the frames it
    was reassembled from.
    """
    if pd.isna(transaction["response_index"]):
        return []
    return [int(frame) for frame in capture.http_packets.loc[int(transaction["response_index"]), "tcp_segments"]]


def _http_facts(capture: ParsedCapture, transactions: pd.DataFrame) -> dict[str, Any]:
    """Section 6: one fact item per HTTP transaction, from the same details as the HTTP tab.

    How it works: for each transaction (at most 100), reuse build_transaction_details() (the
    same data as the HTTP tab) and copy the fields the report needs into one fact item.
    """
    items = []
    for _, transaction in transactions.head(MAX_TRANSACTIONS_IN_REPORT).iterrows():
        details = analysis.build_transaction_details(capture, transaction)
        request, response = details["request"], details["response"]
        items.append({
            "transaction_id": details["transaction_id"],
            "tcp_stream": details["tcp_stream"],
            "method": transaction["method"],
            "host": transaction["host"],
            "uri": transaction["uri"],
            "client": transaction["src_addr"],
            "server": transaction["dst_addr"],
            "request_frame": request["frame"] if request else None,
            "request_time_s": request["relative_time_s"] if request else None,
            "response_frame": response["frame"] if response else None,
            "response_time_s": response["relative_time_s"] if response else None,
            "status_code": None if pd.isna(transaction["status_code"]) else int(transaction["status_code"]),
            "status_phrase": transaction["status_phrase"],
            "response_time_ms": details["response_time_ms"],
            "content_type": response["content_type"] if response else None,
            "content_length": response["content_length"] if response else None,
            "reassembly": details["tcp_reassembly"],
            "segment_frames": _segment_frames(capture, transaction),
            "parameters": details["parameters"],
            "label": details["label"],
            "matches_wireshark": details["matches_wireshark"],
            "evidence": details["evidence"],
        })
    return {"total_transactions": len(transactions), "transactions": items}


def _encrypted_facts(capture: ParsedCapture) -> dict[str, Any]:
    """Section 7: what stays visible and what is hidden in HTTPS, using the HTTP vs HTTPS logic.

    How it works: reuse the HTTPS part of the visibility report. Each item gets evidence:
    the frames that show it, or, for something NOT observed, the first and last frame of the
    capture, showing that the whole capture was searched.
    """
    cells = analysis.build_https_visibility(capture)
    if cells is None:
        return {"has_https": False, "visible": [], "hidden": [], "explanation": analysis.ENCRYPTION_EXPLANATION}

    packets = capture.packets
    summary = analysis.compute_capture_summary(capture)

    def item_with_evidence(item: str) -> dict[str, Any]:
        """One visibility item; an item that was not observed cites the whole capture as searched.

        It is an inner function because it uses `cells`, `packets` and `summary` from the
        outer function.
        """
        cell = cells[item]
        observed = bool(cell.frames)
        if observed:
            evidence = [analysis.packet_evidence(packets, frame, item) for frame in cell.frames]
        else:
            evidence = [
                analysis.packet_evidence(packets, summary.first_frame, f"{item}: searched from the first packet"),
                analysis.packet_evidence(packets, summary.last_frame, f"{item}: to the last packet"),
            ]
        return {"item": item, "text": cell.text, "observed": observed, "evidence": evidence}

    return {
        "has_https": True,
        "visible": [item_with_evidence(item) for item in VISIBLE_ITEMS],
        "hidden": [item_with_evidence(item) for item in HIDDEN_ITEMS],
        "explanation": analysis.ENCRYPTION_EXPLANATION,
    }


def _describe_transaction_short(item: dict[str, Any]) -> str:
    """A short label such as "#2 POST httpbin.org/post", used inside findings.

    Example: "#2 POST httpbin.org/post", or "#5 (response only)" for an orphan response.
    """
    if item["label"] == analysis.ORPHAN_RESPONSE_LABEL:
        return f"#{item['transaction_id']} (response only)"
    return f"#{item['transaction_id']} {item['method']} {item['host']}{item['uri']}"


def _findings_facts(http_items: list[dict[str, Any]]) -> dict[str, Any]:
    """Section 8: fixed rules over the transactions; each finding cites its transactions.

    How it works: fixed rules, each checked over all transactions:
    - the slowest transaction;
    - error responses (status 400 or higher);
    - requests without a response, and responses without a request;
    - pairings that differ from Wireshark;
    - responses split over several TCP segments;
    - form data sent in plain text (privacy).
    Each finding carries the evidence of the transactions it mentions.
    """
    findings: list[dict[str, Any]] = []

    def add(rule: str, text: str, involved: list[dict[str, Any]]) -> None:
        """Record one finding with the evidence of every transaction involved.

        It saves one finding together with the evidence collected from the transactions
        involved.
        """
        findings.append({"rule": rule, "text": text, "evidence": collect_evidence(involved)})

    timed = [item for item in http_items if item["response_time_ms"] is not None]
    if timed:
        slowest = max(timed, key=lambda item: item["response_time_ms"])
        add("slowest_transaction",
            f"The slowest HTTP transaction was {_describe_transaction_short(slowest)}, "
            f"answered in {slowest['response_time_ms']:.3f} ms.", [slowest])

    errors = [item for item in http_items if item["status_code"] is not None and item["status_code"] >= 400]
    if errors:
        listed = [f"{_describe_transaction_short(item)} returned {item['status_code']} {item['status_phrase']}".strip()
                  for item in errors]
        add("http_errors",
            f"{plural(len(errors), 'HTTP error response')} (status 4xx or 5xx): {join_words(listed)}.", errors)

    unanswered = [item for item in http_items if item["label"] == analysis.NO_RESPONSE_LABEL]
    if unanswered:
        add("requests_without_response",
            f"{plural(len(unanswered), 'request')} received no response in this capture: "
            f"{join_words([_describe_transaction_short(item) for item in unanswered])}.", unanswered)

    orphans = [item for item in http_items if item["label"] == analysis.ORPHAN_RESPONSE_LABEL]
    if orphans:
        add("orphan_responses",
            f"{plural(len(orphans), 'response')} arrived without a captured request "
            "(for example, the request may have been sent before the capture started, or was not captured).",
            orphans)

    mismatched = [item for item in http_items if item["matches_wireshark"] == "No"]
    if mismatched:
        add("wireshark_mismatch",
            f"{plural(len(mismatched), 'transaction')} pair differently from Wireshark "
            f"(\"Matches Wireshark\" is \"No\"): "
            f"{join_words([_describe_transaction_short(item) for item in mismatched])}.", mismatched)

    reassembled = [item for item in http_items if item["segment_frames"]]
    if reassembled:
        add("reassembled_responses",
            f"{plural(len(reassembled), 'response')} did not fit in one TCP segment and had to be reassembled: "
            f"{join_words([_describe_transaction_short(item) for item in reassembled])}.", reassembled)

    with_parameters = [item for item in http_items if item["parameters"]]
    if with_parameters:
        names = list(dict.fromkeys(parameter["Name"] for item in with_parameters for parameter in item["parameters"]))
        add("plaintext_form_data",
            "Privacy: data was sent without encryption over HTTP, so anyone able to capture the traffic could read "
            f"it. Parameters sent in plaintext: {join_words(names)}.", with_parameters)

    return {"items": findings}


def build_report_facts(parsed: ParsedCapture) -> dict[str, Any]:
    """Collect every fact of the Capture report, organized by section, with evidence.

    The result is JSON-serializable. It is the only input to both the report text and
    the optional AI summary. Uses only data the dashboard already extracted.

    How it works: compute the protocol counts and the matched transactions once, then build
    each section's facts.
    Quiz tip: these facts are the ONLY input to both the report text and the AI summary, so
    the AI cannot see anything the report does not contain.
    """
    protocols = analysis.compute_protocol_counts(parsed.packets)
    transactions = analysis.match_transactions(parsed.http_packets)
    encrypted = _encrypted_facts(parsed)
    http = _http_facts(parsed, transactions)
    return {
        "at_a_glance": _at_a_glance_facts(parsed, protocols, transactions, encrypted["has_https"]),
        "communication": _communication_facts(parsed),
        "protocols": _protocol_facts(parsed, protocols),
        "timeline": _timeline_facts(parsed),
        "http": http,
        "encrypted": encrypted,
        "findings": _findings_facts(http["transactions"]),
        "glossary": {"terms": [{"term": term, "definition": definition} for term, definition in TERM_GLOSSARY]},
    }


# --- Rendering: fixed sentence templates per section --------------------------------------


def _render_at_a_glance(facts: dict[str, Any]) -> str:
    """3-5 sentences with the capture's headline numbers.

    In plain English: fills fixed sentence templates with the headline numbers, and cites
    the first and last frame.
    """
    glance = facts["at_a_glance"]
    if glance["packet_count"] == 0:
        return f"The capture {escape_markdown(glance['file_name'])} contains no packets."
    dominant = [f"{escape_markdown(row['protocol'])} ({row['share_percent']:.1f}% of packets)"
                for row in glance["dominant_protocols"]]
    sentences = [
        f"The capture {escape_markdown(glance['file_name'])} contains {plural(glance['packet_count'], 'packet')} "
        f"recorded over {glance['duration_s']:.3f} s, from {glance['start_time']} to {glance['end_time']} "
        f"(local time) {cite(_evidence_frames(glance['evidence']))}.",
        f"In total {plural(glance['total_bytes'], 'byte')} were captured, exchanged between "
        f"{plural(glance['endpoint_count'], 'different address', 'different addresses')}.",
        f"The most common {'protocol was' if len(dominant) == 1 else 'protocols were'} {join_words(dominant)}.",
        f"HTTP activity was found: {plural(glance['http_transaction_count'], 'transaction')}."
        if glance["has_http"] else "No HTTP activity was found.",
        "Encrypted HTTPS/TLS traffic was found." if glance["has_https"] else "No encrypted HTTPS/TLS traffic was found.",
    ]
    return " ".join(sentences)


def _render_communication(facts: dict[str, Any]) -> str:
    """Endpoints and conversations explained in sentences.

    How it works: one paragraph about the likely local device (with the reason it was
    chosen), one bullet per busy conversation (the local device is named first), and one
    sentence listing the busiest addresses.
    """
    communication = facts["communication"]
    if not communication["endpoints"]:
        return "No communication was captured."
    paragraphs = []
    local_host = communication["local_host"]
    local_address = local_host["address"] if local_host else None
    if local_host:
        conversations = plural(local_host["conversation_count"], "conversation")
        reason = {
            None: f"it takes part in {conversations}, more than any other device address "
                  "(group and broadcast addresses are not counted)",
            "private_address": f"it shares the highest number of conversations ({local_host['conversation_count']}) with another "
                               "address, and it is a private address of the kind used inside home and office networks",
            "more_packets_or_order": f"it shares the highest number of conversations ({local_host['conversation_count']}) with "
                                     "another address, and it sent or received at least as many packets",
        }[local_host["tie_break"]]
        paragraphs.append(
            f"The address {escape_markdown(local_address)} is most likely your device: {reason}. It exchanged "
            f"{plural(local_host['packets'], 'packet')} ({plural(local_host['bytes'], 'byte')}) in total "
            f"{cite(_evidence_frames(local_host['evidence']))}. This is an inference from the traffic, not a certainty."
        )
    else:
        paragraphs.append("No single device could be identified as yours, because no unicast IP address "
                          "appears in the capture.")

    lines = []
    for conversation in communication["conversations"]:
        first, second = conversation["address_a"], conversation["address_b"]
        if second == local_address:  # name the likely local device first
            first, second = second, first
        port_text = f", most often on port {conversation['main_port']}" if conversation["main_port"] is not None else ""
        lines.append(
            f"- {escape_markdown(first)} exchanged {plural(conversation['packets'], 'packet')} "
            f"({plural(conversation['bytes'], 'byte')}) with {escape_markdown(second)}. The most common protocol was "
            f"{escape_markdown(conversation['main_protocol'])} ({format_count(conversation['main_protocol_packets'])} "
            f"of {format_count(conversation['packets'])} packets){port_text} "
            f"{cite(_evidence_frames(conversation['evidence']))}."
        )
    paragraphs.append("The busiest conversations were:\n\n" + "\n".join(lines))

    busiest = [f"{escape_markdown(endpoint['address'])} ({plural(endpoint['packets'], 'packet')})"
               for endpoint in communication["endpoints"]]
    paragraphs.append(f"The busiest addresses overall were {join_words(busiest)}.")
    return "\n\n".join(paragraphs)


def _render_protocols(facts: dict[str, Any]) -> str:
    """Each protocol with its share and what it does.

    In plain English: one bullet per protocol: name, packets, share and what it does.
    """
    items = facts["protocols"]["items"]
    if not items:
        return "No protocols were found, because the capture contains no packets."
    return "\n".join(
        f"- **{escape_markdown(item['protocol'])}**: {plural(item['packets'], 'packet')} "
        f"({item['share_percent']:.1f}% of all packets). {item['description']}"
        + ("." if item["description"] == NO_DESCRIPTION else "")
        for item in items
    )


def _render_timeline(facts: dict[str, Any]) -> str:
    """The main phases in time order, with relative times and first and last frames.

    In plain English: one bullet per burst, "From X s to Y s: phase, N packets (frames A to
    B)", plus a line for the smaller bursts.
    """
    timeline = facts["timeline"]
    if not timeline["phases"]:
        return "There is no activity to show, because the capture contains no packets."
    lines = []
    for phase in timeline["phases"]:
        if phase["first_frame"] == phase["last_frame"]:
            when, frames = f"At {phase['start_s']:.3f} s", f"frame {phase['first_frame']}"
        else:
            when = f"From {phase['start_s']:.3f} s to {phase['end_s']:.3f} s"
            frames = f"frames {phase['first_frame']} to {phase['last_frame']}"
        lines.append(f"- {when}: **{escape_markdown(phase['phase'])}**, {plural(phase['packets'], 'packet')} ({frames}).")
    text = ("Times are measured from the first packet. Different kinds of activity can overlap in time.\n\n"
            + "\n".join(lines))
    other = timeline["other_activity"]
    if other:
        text += (f"\n\nOther activity: {plural(other['packets'], 'more packet')} in "
                 f"{plural(other['bursts'], 'smaller burst')} {cite(_evidence_frames(other['evidence']))}.")
    return text


def _render_parameters(parameters: list[dict[str, str]]) -> str:
    """Parameters grouped by where they appeared in the request.

    In plain English: lists the parameters sent in the URI, then those sent in the form
    body, as "name = value".
    """
    sentences = []
    for location, label in ((analysis.QUERY_STRING_LOCATION, "in the query string of the URI"),
                            (analysis.FORM_BODY_LOCATION, "in the request body (form data)")):
        pairs = [f"{escape_markdown(parameter['Name'])} = {escape_markdown(parameter['Value'])}"
                 for parameter in parameters if parameter["Location"] == location]
        if pairs:
            sentences.append(f"It sent {plural(len(pairs), 'parameter')} {label}: {join_words(pairs)}.")
    return " ".join(sentences)


def _render_transaction(item: dict[str, Any]) -> str:
    """One short paragraph telling the story of one request and its response.

    How it works: tells one transaction as a short story: who sent which request to which
    host (and which parameters), then the status and response time, the content type and
    length, and whether the response was reassembled. Missing sides get their own sentence.
    """
    if item["label"] == analysis.ORPHAN_RESPONSE_LABEL:
        return (f"**Transaction {item['transaction_id']}.** At {item['response_time_s']:.3f} s the server "
                f"{escape_markdown(item['server'])} sent a {item['status_code']} "
                f"{escape_markdown(item['status_phrase'])} response (frame {item['response_frame']}), "
                "but the matching request was not captured.")

    sentences = [
        f"**Transaction {item['transaction_id']}.** At {item['request_time_s']:.3f} s the client "
        f"{escape_markdown(item['client'])} sent a {escape_markdown(item['method'])} request for "
        f"{escape_markdown(item['uri'])} to {escape_markdown(item['host'] or item['server'])} "
        f"(frame {item['request_frame']})."
    ]
    parameter_text = _render_parameters(item["parameters"])
    if parameter_text:
        sentences.append(parameter_text)
    if item["label"] == analysis.NO_RESPONSE_LABEL:
        sentences.append("No response was captured for this request.")
        return " ".join(sentences)

    status = f"{item['status_code']} {escape_markdown(item['status_phrase'])}".strip()
    sentences.append(f"The server answered {status} in {item['response_time_ms']:.3f} ms (frame {item['response_frame']}).")
    length = item["content_length"]
    length_text = f"{format_count(length)} bytes" if isinstance(length, int) else "with no Content-Length header"
    content_type = item["content_type"] if item["content_type"] != "Not present" else "of an unstated type"
    sentences.append(f"The response was {escape_markdown(content_type)}, {length_text}.")
    if item["segment_frames"]:
        frames = ", ".join(str(frame) for frame in item["segment_frames"])
        sentences.append(f"It was reassembled from {len(item['segment_frames'])} TCP segments (frames {frames}).")
    else:
        sentences.append("It arrived in a single TCP segment.")
    return " ".join(sentences)


def _render_http(facts: dict[str, Any]) -> str:
    """A paragraph for every transaction, or the no-HTTP sentence.

    In plain English: one paragraph per transaction, plus a note when the list was capped.
    """
    http = facts["http"]
    if not http["transactions"]:
        return "No HTTP activity was found."
    paragraphs = [_render_transaction(item) for item in http["transactions"]]
    if http["total_transactions"] > len(http["transactions"]):
        paragraphs.append(f"Only the first {len(http['transactions'])} of {http['total_transactions']} "
                          "transactions are described here; the HTTP transactions tab lists them all.")
    return "\n\n".join(paragraphs)


def _render_encrypted(facts: dict[str, Any]) -> str:
    """What an observer can and cannot see in the encrypted traffic.

    In plain English: two bullet lists, what an observer can still see and what encryption
    hides, then the explanation sentence.
    """
    encrypted = facts["encrypted"]
    if not encrypted["has_https"]:
        return "No encrypted (HTTPS/TLS) traffic was found in this capture."

    def bullet(item: dict[str, Any]) -> str:
        """One visibility item as a bullet; an item that was not observed names the range searched.

        An item that was observed cites its frames; an item that was not observed names the
        frame range that was searched.
        """
        frames = _evidence_frames(item["evidence"])
        if item["observed"]:
            source = cite(frames)
        else:
            source = f"(searched the whole capture, frames {frames[0]} to {frames[-1]})"
        return f"- **{item['item']}**: {escape_markdown(item['text'])} {source}"

    return ("What an observer can still see:\n\n" + "\n".join(bullet(item) for item in encrypted["visible"])
            + "\n\nWhat is hidden by encryption:\n\n" + "\n".join(bullet(item) for item in encrypted["hidden"])
            + f"\n\n{encrypted['explanation']}")


def _render_findings(facts: dict[str, Any]) -> str:
    """Each notable finding with its citation, or the all-clear sentence.

    In plain English: one bullet per finding, with its citation placed before the final full
    stop.
    """
    items = facts["findings"]["items"]
    if not items:
        return "No notable issues were detected."
    # The citation goes before the sentence's final period: "... 209.424 ms (frames 1, 3)."
    return "\n".join(
        f"- {escape_markdown(item['text'].rstrip('.'))} {cite(_evidence_frames(item['evidence']))}."
        for item in items
    )


def _render_glossary(facts: dict[str, Any]) -> str:
    """Definitions of the technical terms used in the report.

    In plain English: one bullet per term: "**Term**: definition".
    """
    return "\n".join(f"- **{entry['term']}**: {entry['definition']}" for entry in facts["glossary"]["terms"])


SECTION_RENDERERS = {
    "at_a_glance": _render_at_a_glance,
    "communication": _render_communication,
    "protocols": _render_protocols,
    "timeline": _render_timeline,
    "http": _render_http,
    "encrypted": _render_encrypted,
    "findings": _render_findings,
    "glossary": _render_glossary,
}


def render_section_markdown(facts: dict[str, Any], section_id: str, narrative: str | None = None) -> str:
    """The plain-language text of one section (without its heading).

    How it works: the "summary" section shows the AI text (if generated). Every other
    section looks up its render function in the SECTION_RENDERERS dict and calls it.
    """
    if section_id == "summary":
        return escape_markdown(narrative) if narrative else "The AI summary has not been generated."
    return SECTION_RENDERERS[section_id](facts)


def render_report_markdown(facts: dict[str, Any], narrative: str | None = None) -> str:
    """The complete report as Markdown, one heading per section, in the fixed order.

    In plain English: every section, each with a "## Title" heading, in the fixed order of
    SECTION_TITLES.
    """
    return "\n\n".join(
        f"## {title}\n\n{render_section_markdown(facts, section_id, narrative)}"
        for section_id, title in SECTION_TITLES
    )

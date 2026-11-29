"""Split a capture into flows and decide who is the client in each flow (V2, Section 11).

Definitions used everywhere in V2:

* Flow: one transport-layer connection, identified by Wireshark's stream index.
  A TCP flow is one `tcp.stream`, a UDP flow is one `udp.stream`. Wireshark builds
  these indices from the 5-tuple (source/destination address, source/destination
  port, protocol), and it also starts a new index when a closed connection is
  reopened with the same ports, which a plain 5-tuple cannot tell apart (scenario 3
  has five refused connections that all reuse the same client port).
  Flow IDs look like "TCP-8" or "UDP-3".

* Client and server: the client is the side that opened the connection.
  The rule that decided it is stored with every flow so the UI can show it:
    1. "SYN sender"  - the side that sent a SYN without ACK (the TCP handshake).
    2. "port numbers" - no handshake in the capture: the server is the side with the
       lower port (servers listen on fixed low ports, clients get high random ports).
    3. "first sender" - both ports are equal: the side that sent the first packet.

* Direction: client -> server = +1, server -> client = -1 (see config).
"""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

import config

# Labels for the rule that identified the client (shown in the UI and to the AI).
CLIENT_RULE_SYN = "SYN sender"
CLIENT_RULE_PORTS = "port numbers"
CLIENT_RULE_FIRST_SENDER = "first sender"

FLOW_TABLE_COLUMNS: list[str] = [
    "flow_id", "transport", "stream_id",
    "client_addr", "client_port", "server_addr", "server_port",
    "start_time", "end_time", "duration_s", "packet_count", "total_bytes",
    "protocols", "client_rule", "first_frame", "is_system_flow",
]


@dataclass(frozen=True)
class Endpoint:
    """One side of a flow: an address and a port.

    In plain English: a tiny record with two fields, like ("127.0.0.1", 5554).
    @dataclass writes the __init__ for us. frozen=True means it cannot be changed after it
    is made, and two Endpoints with the same address and port compare as equal with ==.
    """

    addr: str
    port: int


@dataclass(frozen=True)
class ClientServer:
    """The result of client detection for one flow.

    In plain English: the answer of detect_client(): who is the client, who is the server,
    and which of the three rules decided it (shown as "Client decided by" in the Flows tab).
    """

    client: Endpoint
    server: Endpoint
    rule: str


# --- Assigning packets to flows -------------------------------------------------------


def assign_flow_ids(packets: pd.DataFrame) -> pd.Series:
    """Return the flow ID of every packet ("TCP-8", "UDP-3"), or <NA> if it has none.

    Packets without a TCP or UDP stream (for example ARP) do not belong to any flow.

    How it works:
    1. For every packet, build "TCP-" + its tcp.stream number. A packet with no TCP stream
       gets <NA> (pandas' "missing" value). astype("string") turns the numbers into text so
       they can be joined to "TCP-".
    2. Do the same with "UDP-" and the udp.stream number.
    3. tcp_ids.fillna(udp_ids): wherever the TCP ID is missing, use the UDP ID instead. A
       packet with neither (ARP, for example) stays <NA>.
    Quiz tip: we use Wireshark's stream number, not a plain 5-tuple, because a connection
    that closes and reopens with the same ports gets a NEW stream number (scenario 3: five
    refused attempts from port 49688 are five flows).
    """
    tcp_ids = "TCP-" + packets["tcp_stream"].astype("string")
    udp_ids = "UDP-" + packets["udp_stream"].astype("string")
    # TCP first; a frame carries either a TCP stream or a UDP stream, not both.
    return tcp_ids.fillna(udp_ids)


# --- Client / server detection ----------------------------------------------------------


def _source_endpoint(packet: pd.Series) -> Endpoint:
    """The endpoint that sent this packet.

    In plain English: `packet` is ONE row of the packets table (a pandas Series). We read
    its src_addr and src_port cells and wrap them in an Endpoint.
    """
    return Endpoint(str(packet["src_addr"]), int(packet["src_port"]))


def _destination_endpoint(packet: pd.Series) -> Endpoint:
    """The endpoint this packet was sent to.

    In plain English: the same as _source_endpoint, but with the dst_addr and dst_port
    cells.
    """
    return Endpoint(str(packet["dst_addr"]), int(packet["dst_port"]))


def detect_client(flow_packets: pd.DataFrame) -> ClientServer:
    """Decide which side of one flow is the client, using the three rules above.

    Args:
        flow_packets: the packets of ONE flow, sorted by frame number.

    How it works:
    1. Read the TCP flags of every packet. fillna(0) treats UDP packets (no flags) as "no
       flags set".
    2. (flags & SYN) != 0 tests the SYN bit of each packet (a bitwise AND). A packet with
       SYN but without ACK is the very first packet of the TCP handshake, and only the
       client sends it.
    3. Rule 1: if such a packet exists, its sender is the client and its receiver is the
       server. flow_packets[is_syn_only] keeps only those rows, and .iloc[0] takes the first
       one.
    4. Rule 2: no handshake in the capture. Look at the first packet: the side with the
       higher port is the client, because servers listen on fixed low ports.
    5. Rule 3: both ports are equal (e.g. 5353 <-> 5353), so the sender of the first packet
       is the client.
    Quiz tip: why not simply "whoever sent the first packet"? The recording can start in the
    middle of a connection, so the first packet we see might be the server's reply. The SYN
    is proof of who opened the connection.
    """
    # Rule 1: the TCP handshake. Only the client sends SYN without ACK.
    flags = flow_packets["tcp_flags"].fillna(0).astype(int)
    is_syn_only = ((flags & config.TCP_FLAG_SYN) != 0) & ((flags & config.TCP_FLAG_ACK) == 0)
    if is_syn_only.any():
        first_syn = flow_packets[is_syn_only].iloc[0]
        return ClientServer(_source_endpoint(first_syn), _destination_endpoint(first_syn), CLIENT_RULE_SYN)

    first_packet = flow_packets.iloc[0]
    first_source = _source_endpoint(first_packet)
    first_destination = _destination_endpoint(first_packet)

    # Rule 2: no handshake recorded. The server is the side with the lower port.
    if first_source.port != first_destination.port:
        if first_source.port > first_destination.port:
            return ClientServer(first_source, first_destination, CLIENT_RULE_PORTS)
        return ClientServer(first_destination, first_source, CLIENT_RULE_PORTS)

    # Rule 3: equal ports. Whoever spoke first is treated as the client.
    return ClientServer(first_source, first_destination, CLIENT_RULE_FIRST_SENDER)


def add_direction(flow_packets: pd.DataFrame, client: Endpoint) -> pd.DataFrame:
    """Return a copy of the flow's packets with a `direction` column (+1 or -1).

    A packet is client -> server (+1) when its source is the client endpoint;
    every other packet of the flow is server -> client (-1).

    How it works:
    1. sent_by_client is a True/False column: True when the packet's source address AND
       source port equal the client's. The & combines two conditions row by row.
    2. .copy() makes a new table, so the caller's table is not changed.
    3. .map({True: 1, False: -1}) replaces every True with +1 and every False with -1,
       giving the new `direction` column.
    Quiz tip: we compare the port too, not only the address, because in our loopback
    captures the client, proxy and server all have the same address, 127.0.0.1.
    """
    sent_by_client = (flow_packets["src_addr"] == client.addr) & (flow_packets["src_port"] == client.port)
    with_direction = flow_packets.copy()
    with_direction["direction"] = sent_by_client.map({
        True: config.DIRECTION_CLIENT_TO_SERVER,
        False: config.DIRECTION_SERVER_TO_CLIENT,
    }).astype(int)
    return with_direction


# --- The flow table (Section 11) -------------------------------------------------------


def _flow_row(flow_id: str, flow_packets: pd.DataFrame) -> dict[str, object]:
    """Summarise one flow as one row of the flow table.

    How it works:
    1. detect_client() finds the client and the server of this flow.
    2. "TCP-8".partition("-") splits the ID into ("TCP", "-", "8").
    3. protocols: the distinct Wireshark protocol names in the flow (dropna removes missing
       ones, unique removes repeats), sorted and joined with commas.
    4. Start and end time are the timestamps of the first and last packet (.iloc[0] and
       .iloc[-1] mean "first row" and "last row"). Duration is last time minus first time.
       packet_count is the number of rows. total_bytes is the sum of the frame lengths.
    5. is_system_flow is True when either side uses port 5554 (proxy) or 5555 (server).
    """
    roles = detect_client(flow_packets)
    transport, _, stream_id = flow_id.partition("-")
    # Protocol names Wireshark gave the packets, e.g. "TCP" or "TCP, HTTP".
    protocols = ", ".join(sorted(flow_packets["protocol"].dropna().unique()))
    return {
        "flow_id": flow_id,
        "transport": transport,
        "stream_id": int(stream_id),
        "client_addr": roles.client.addr,
        "client_port": roles.client.port,
        "server_addr": roles.server.addr,
        "server_port": roles.server.port,
        "start_time": flow_packets["timestamp"].iloc[0],
        "end_time": flow_packets["timestamp"].iloc[-1],
        "duration_s": float(flow_packets["time_epoch"].iloc[-1] - flow_packets["time_epoch"].iloc[0]),
        "packet_count": len(flow_packets),
        "total_bytes": int(flow_packets["length"].sum()),
        "protocols": protocols,
        "client_rule": roles.rule,
        "first_frame": int(flow_packets["frame_number"].iloc[0]),
        "is_system_flow": roles.server.port in config.SYSTEM_PORTS or roles.client.port in config.SYSTEM_PORTS,
    }


def build_flow_table(packets: pd.DataFrame) -> pd.DataFrame:
    """Return one row per flow in the capture, ordered by when the flow started.

    The start/end time, duration, packet count and byte total cover the WHOLE flow
    (Section 11). The 30-packet features of Section 12 are computed separately.

    How it works:
    1. Give every packet its flow ID with assign_flow_ids().
    2. Keep only packets that have an ID (.notna() is True when the value is not missing),
       and add the ID as a new column with .assign().
    3. Sort by frame number, so the packets of each flow are in capture order.
    4. .groupby("flow_id") splits the big table into one small table per flow. _flow_row()
       turns each small table into one summary row.
    5. Sort the rows by their first frame, so flows are listed in the order they started.
       reset_index(drop=True) renumbers the rows 0, 1, 2, ...
    This is the table shown at the top of the Flows tab (Section 11).
    """
    flow_ids = assign_flow_ids(packets)
    in_a_flow = packets[flow_ids.notna()].assign(flow_id=flow_ids[flow_ids.notna()])
    if in_a_flow.empty:
        return pd.DataFrame(columns=FLOW_TABLE_COLUMNS)

    in_a_flow = in_a_flow.sort_values("frame_number")
    rows = [_flow_row(flow_id, group) for flow_id, group in in_a_flow.groupby("flow_id", sort=False)]
    table = pd.DataFrame(rows, columns=FLOW_TABLE_COLUMNS)
    return table.sort_values("first_frame").reset_index(drop=True)


def get_flow_packets(packets: pd.DataFrame, flow_id: str) -> pd.DataFrame:
    """Return the packets of one flow in time order, with the `direction` column added.

    This is the input of the feature functions (Sections 12 and 13).

    Raises:
        KeyError: no packet belongs to `flow_id`.

    How it works:
    1. packets[assign_flow_ids(packets) == flow_id] keeps only the rows (packets) of this
       flow. In pandas, table[condition] means "the rows where the condition is True".
    2. Sort them by frame number. If none are left, the flow ID does not exist, so raise
       KeyError.
    3. Find the client with detect_client() and add the +1/-1 `direction` column with
       add_direction().
    Both the Flows tab and the AI tools call this before computing any feature.
    """
    flow_packets = packets[assign_flow_ids(packets) == flow_id].sort_values("frame_number")
    if flow_packets.empty:
        raise KeyError(f"No flow with ID {flow_id!r} in this capture.")
    roles = detect_client(flow_packets)
    return add_direction(flow_packets, roles.client).reset_index(drop=True)

"""Dashboard V2: flow identification and traffic feature extraction (Tasks 11-13).

Pipeline (same structure as ``http_matcher``)
---------------------------------------------
1. ``extract_packet_records`` - PyShark pass: one ``PacketRecord`` per TCP/UDP packet.
2. ``build_flows``            - PURE Python: group packets into bidirectional 5-tuple
                                flows and decide which endpoint is the client.
3. ``extract_flow_features``  - PURE Python: Task 12 basic features + Task 13 custom
                                (transport + EX2 NDJSON application-layer) features.

Only step 1 touches PyShark, so steps 2-3 can be tested with hand-made records.

Definitions used everywhere in this module
------------------------------------------
* Flow key: the 5-tuple ``(src_ip, src_port, dst_ip, dst_port, protocol)``
  normalised bidirectionally: the two (ip, port) endpoints are sorted, so a
  packet A->B and its reply B->A get the SAME key and belong to one flow.
* Packet size: ``frame.len``, the whole frame in bytes (Wireshark's "Length"
  column). On these loopback captures this includes a 4-byte "null/loopback"
  link header, so Task 12 byte totals match Statistics > Conversations.
* Direction: ``+1`` = Client -> Server, ``-1`` = Server -> Client, ``0`` = padding.
* Fixed-length sequences: the first ``SEQ_LEN`` (30) packets. A flow with
  ``N < 30`` packets is ZERO-PADDED: size 0, direction 0, IAT 0.0 in slots N..29.
  ``n_real_packets`` / ``n_padded_slots`` record how many slots are real.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

import pandas as pd

from core.capture_io import extract_ip_pair, open_capture, safe_field

SEQ_LEN = 30  # length of the fixed-size per-packet sequences (Task 12)

# Ports that identify a *service* (server side) when no handshake was captured.
# 5554 = EX2 proxy, 5555 = EX2 server; the others are common well-known services.
KNOWN_SERVICE_PORTS = {
    5554, 5555, 20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 143, 443, 465,
    587, 853, 993, 995, 1883, 3306, 3389, 5353, 5432, 6379, 8000, 8080, 8443,
}

# Human-readable explanation of how the client/server roles were assigned.
ROLE_RULES = {
    "syn": "TCP SYN sender = Client (handshake captured)",
    "syn_ack": "TCP SYN-ACK sender = Server (SYN not captured)",
    "service_port": "Endpoint on a known service port (e.g. 5554/5555, 80, 443) = Server",
    "lower_port": "No handshake: lower (service) port = Server, higher (ephemeral) port = Client",
    "first_packet": "Equal ports: sender of the first captured packet = Client",
}

# Shown instead of application-layer values when no JSON could be decoded.
APP_NA = "N/A (Encrypted or non-JSON traffic)"

# Safety cap on payload bytes kept per packet (NDJSON messages are tiny; this
# only stops a bulk transfer from filling the Streamlit cache).
MAX_PAYLOAD_BYTES = 64 * 1024

TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10


# ---------------------------------------------------------------------------
# Data containers (plain types only, so Streamlit can cache/pickle them)
# ---------------------------------------------------------------------------
@dataclass
class PacketRecord:
    """The handful of fields V2 needs from one TCP/UDP packet."""

    frame: int  # Wireshark frame.number
    ts: float  # epoch seconds
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # "TCP" or "UDP"
    frame_len: int  # frame.len in bytes (packet size used by Task 12)
    payload_len: int  # transport payload bytes (tcp.len / udp payload)
    tcp_flags: int = 0  # raw tcp.flags bitmask; 0 for UDP
    tcp_seq: Optional[int] = None  # relative sequence number, used to skip retransmissions
    payload: bytes = b""  # transport payload (capped at MAX_PAYLOAD_BYTES)


@dataclass
class Flow:
    """A bidirectional 5-tuple flow with client/server roles resolved."""

    flow_id: int
    protocol: str
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    role_rule: str  # key of ROLE_RULES
    start_ts: float
    end_ts: float
    packet_count: int
    packets: List[PacketRecord] = field(default_factory=list)

    @property
    def label(self) -> str:
        """Short text used in the flow selector."""
        return (
            f"#{self.flow_id} {self.protocol} {self.client_ip}:{self.client_port} -> "
            f"{self.server_ip}:{self.server_port} ({self.packet_count} pkts)"
        )

    def direction_of(self, pkt: PacketRecord) -> int:
        """+1 if ``pkt`` travels Client -> Server, -1 if Server -> Client."""
        return 1 if (pkt.src_ip, pkt.src_port) == (self.client_ip, self.client_port) else -1


# ---------------------------------------------------------------------------
# Step 1: PyShark extraction
# ---------------------------------------------------------------------------
def _hex_to_bytes(value) -> bytes:
    """Convert tshark's colon-separated hex (``"7b:22:6d"``) to bytes."""
    if value is None:
        return b""
    text = str(value).replace(":", "").strip()
    try:
        return bytes.fromhex(text)
    except ValueError:
        return b""


def packet_to_record(pkt) -> Optional[PacketRecord]:
    """Convert one PyShark packet into a :class:`PacketRecord`.

    Args:
        pkt: A PyShark packet.

    Returns:
        The record, or None for packets without IP + TCP/UDP (ARP, ICMP...).
    """
    src_ip, dst_ip = extract_ip_pair(pkt)
    if src_ip is None:
        return None
    tcp = getattr(pkt, "tcp", None)
    udp = getattr(pkt, "udp", None) if tcp is None else None
    layer = tcp or udp
    if layer is None:
        return None

    if tcp is not None:
        payload = _hex_to_bytes(safe_field(tcp, "payload"))
        try:
            payload_len = int(safe_field(tcp, "len", 0))
        except (TypeError, ValueError):
            payload_len = len(payload)
        try:
            flags = int(str(safe_field(tcp, "flags", "0")), 16)  # e.g. "0x0012" = SYN+ACK
        except ValueError:
            flags = 0
        seq_value = safe_field(tcp, "seq")
        seq = int(seq_value) if seq_value is not None and str(seq_value).isdigit() else None
        protocol = "TCP"
    else:
        # Newer tshark exposes udp.payload; older versions only have the data layer.
        payload = _hex_to_bytes(safe_field(udp, "payload"))
        if not payload and hasattr(pkt, "data"):
            payload = _hex_to_bytes(safe_field(pkt.data, "data"))
        try:
            payload_len = max(0, int(safe_field(udp, "length", 8)) - 8)  # UDP header is 8 bytes
        except (TypeError, ValueError):
            payload_len = len(payload)
        flags, seq, protocol = 0, None, "UDP"

    return PacketRecord(
        frame=int(pkt.number),
        ts=float(pkt.sniff_timestamp),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=int(layer.srcport),
        dst_port=int(layer.dstport),
        protocol=protocol,
        frame_len=int(pkt.length),  # pkt.length = frame.len
        payload_len=payload_len,
        tcp_flags=flags,
        tcp_seq=seq,
        payload=payload[:MAX_PAYLOAD_BYTES],
    )


def extract_packet_records(path: str, tshark_path: Optional[str] = None) -> List[PacketRecord]:
    """Run tshark (via PyShark) with a ``tcp or udp`` filter and convert every packet.

    Args:
        path: Capture file path.
        tshark_path: Optional explicit tshark executable path.

    Returns:
        Packet records in capture order (frame numbers stay the original ones).
    """
    records: List[PacketRecord] = []
    with open_capture(path, display_filter="tcp or udp", tshark_path=tshark_path) as cap:
        for pkt in cap:
            rec = packet_to_record(pkt)
            if rec is not None:
                records.append(rec)
    return records


# ---------------------------------------------------------------------------
# Step 2: flow building and client/server identification (pure Python)
# ---------------------------------------------------------------------------
FlowKey = Tuple[Tuple[str, int], Tuple[str, int], str]


def flow_key(pkt: PacketRecord) -> FlowKey:
    """Bidirectional 5-tuple key: both directions of a conversation map to one key."""
    a = (pkt.src_ip, pkt.src_port)
    b = (pkt.dst_ip, pkt.dst_port)
    lo, hi = sorted([a, b])
    return lo, hi, pkt.protocol


def identify_roles(packets: List[PacketRecord]) -> Tuple[Tuple[str, int], Tuple[str, int], str]:
    """Decide which endpoint is the client and which is the server.

    Rules, in priority order (the first that applies wins):
      1. ``syn``          - the sender of a pure SYN (SYN without ACK) is the client.
      2. ``syn_ack``      - the sender of a SYN-ACK is the server.
      3. ``service_port`` - exactly one side uses a known service port (5554/5555, 80, ...):
                            that side is the server.
      4. ``lower_port``   - otherwise the lower port is the server's service port and the
                            higher (ephemeral) port is the client.
      5. ``first_packet`` - equal ports: whoever sent the first captured packet is the client.

    Args:
        packets: The packets of ONE flow, in capture order.

    Returns:
        ``(client_endpoint, server_endpoint, rule_key)`` where endpoints are (ip, port).
    """
    first = packets[0]
    a, b = (first.src_ip, first.src_port), (first.dst_ip, first.dst_port)

    if first.protocol == "TCP":
        for p in packets:
            src, dst = (p.src_ip, p.src_port), (p.dst_ip, p.dst_port)
            if p.tcp_flags & TCP_SYN and not p.tcp_flags & TCP_ACK:
                return src, dst, "syn"
        for p in packets:
            src, dst = (p.src_ip, p.src_port), (p.dst_ip, p.dst_port)
            if p.tcp_flags & TCP_SYN and p.tcp_flags & TCP_ACK:
                return dst, src, "syn_ack"

    a_known, b_known = a[1] in KNOWN_SERVICE_PORTS, b[1] in KNOWN_SERVICE_PORTS
    if a_known != b_known:
        return (b, a, "service_port") if a_known else (a, b, "service_port")
    if a[1] != b[1]:
        return (b, a, "lower_port") if a[1] < b[1] else (a, b, "lower_port")
    return a, b, "first_packet"


def build_flows(records: Iterable[PacketRecord]) -> List[Flow]:
    """Group packets into bidirectional 5-tuple flows.

    Args:
        records: Packet records from :func:`extract_packet_records`.

    Returns:
        Flows numbered 1..n in order of their first packet.
    """
    groups: Dict[FlowKey, List[PacketRecord]] = {}
    # dicts keep insertion order, so flows are naturally ordered by first packet.
    for rec in sorted(records, key=lambda r: (r.ts, r.frame)):
        groups.setdefault(flow_key(rec), []).append(rec)

    flows: List[Flow] = []
    for i, packets in enumerate(groups.values(), start=1):
        client, server, rule = identify_roles(packets)
        flows.append(
            Flow(
                flow_id=i,
                protocol=packets[0].protocol,
                client_ip=client[0],
                client_port=client[1],
                server_ip=server[0],
                server_port=server[1],
                role_rule=rule,
                start_ts=packets[0].ts,
                end_ts=packets[-1].ts,
                packet_count=len(packets),
                packets=packets,
            )
        )
    return flows


# ---------------------------------------------------------------------------
# Step 3: feature extraction (pure Python)
# ---------------------------------------------------------------------------
def _pad(values: List, length: int = SEQ_LEN, fill=0) -> List:
    """Cut ``values`` to ``length`` items and right-pad with ``fill``."""
    values = list(values[:length])
    return values + [fill] * (length - len(values))


def _safe_ratio(num: float, den: float) -> Optional[float]:
    """num/den rounded, or None when the denominator is 0."""
    return None if den == 0 else round(num / den, 4)


def _stats(values: List[float]) -> Dict[str, Optional[float]]:
    """Mean / population variance / std / min / max, rounded; None for empty input."""
    if not values:
        return {"mean": None, "var": None, "std": None, "min": None, "max": None}
    mean = sum(values) / len(values)
    var = sum((v - mean) ** 2 for v in values) / len(values)
    return {
        "mean": round(mean, 4),
        "var": round(var, 4),
        "std": round(math.sqrt(var), 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }


def _reassemble(flow: Flow, direction: int) -> bytes:
    """Concatenate the payload of one direction, skipping TCP retransmissions.

    A retransmitted segment repeats a sequence number already seen with data,
    so it is dropped to avoid counting the same JSON message twice.
    """
    seen_seq = set()
    chunks: List[bytes] = []
    for p in flow.packets:
        if flow.direction_of(p) != direction or not p.payload:
            continue
        if p.tcp_seq is not None:
            if p.tcp_seq in seen_seq:
                continue
            seen_seq.add(p.tcp_seq)
        chunks.append(p.payload)
    return b"".join(chunks)


def parse_ndjson(stream: bytes) -> Tuple[List[dict], int]:
    """Split a byte stream on ``\\n`` and decode every line as JSON.

    Args:
        stream: Reassembled payload of one direction.

    Returns:
        ``(messages, bad_lines)``: decoded JSON objects and the number of non-empty
        lines that were not valid JSON objects.
    """
    messages: List[dict] = []
    bad = 0
    for line in stream.split(b"\n"):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            bad += 1
            continue
        if isinstance(obj, dict):
            messages.append(obj)
        else:
            bad += 1
    return messages, bad


def application_features(flow: Flow) -> Dict:
    """Task 13 application-layer features for EX2 NDJSON traffic.

    EX2 clients send ``{"mode": ..., "data": ..., "options": ...}\\n`` and the
    proxy/server answers ``{"ok": ..., "result"|"error": ..., "meta": {...}}\\n``
    in plaintext, so the TCP payload can be decoded directly.

    Returns:
        Dict with ``available`` (bool) and the feature values. When nothing could be
        decoded (TLS, binary or empty payload) every value is the string ``APP_NA``.
    """
    c2s_stream, s2c_stream = _reassemble(flow, +1), _reassemble(flow, -1)
    requests, bad_c2s = parse_ndjson(c2s_stream)
    responses, bad_s2c = parse_ndjson(s2c_stream)
    if not requests and not responses:
        if not c2s_stream and not s2c_stream:
            reason = "No application payload in this flow (only TCP control packets)"
        elif any(s[:1] == b"\x16" and s[1:2] == b"\x03" for s in (c2s_stream, s2c_stream)):
            reason = "TLS-encrypted payload (record type 0x16, version 0x03xx)"
        else:
            reason = "Payload present but not newline-delimited JSON (binary or other protocol)"
        return {
            "available": False,
            "unavailable_reason": reason,
            "app_request_count": APP_NA,
            "app_response_count": APP_NA,
            "cache_hit_ratio": APP_NA,
            "cache_hits": APP_NA,
            "served_by_proxy": APP_NA,
            "served_by_server": APP_NA,
            "repeated_identical_requests": APP_NA,
            "app_error_count": APP_NA,
            "app_error_messages": [],
            "undecodable_lines": bad_c2s + bad_s2c,
        }

    # Canonical JSON (sorted keys) makes logically identical requests compare equal.
    canonical = [json.dumps(r, sort_keys=True) for r in requests]
    metas = [r.get("meta") for r in responses if isinstance(r.get("meta"), dict)]
    hits = sum(1 for m in metas if m.get("from_cache") is True)
    served = Counter(str(m.get("served_by")) for m in metas if "served_by" in m)
    errors = [r for r in responses if r.get("ok") is False or "error" in r]
    return {
        "available": True,
        "unavailable_reason": None,
        "app_request_count": len(requests),
        "app_response_count": len(responses),
        "cache_hit_ratio": _safe_ratio(hits, len(metas)),
        "cache_hits": hits,
        "served_by_proxy": served.get("proxy", 0),
        "served_by_server": served.get("server", 0),
        "repeated_identical_requests": len(canonical) - len(set(canonical)),
        "app_error_count": len(errors),
        "app_error_messages": [str(r.get("error")) for r in errors][:5],
        "undecodable_lines": bad_c2s + bad_s2c,
    }


def request_turnarounds_ms(flow: Flow) -> List[float]:
    """Latency from each client data packet to the next server data packet (ms).

    This is the application "think time" of the server side: a proxy cache hit
    answers in well under 1 ms, a forwarded request takes longer.
    """
    turnarounds: List[float] = []
    pending_ts: Optional[float] = None
    for p in flow.packets:
        if p.payload_len <= 0:
            continue  # pure ACK / SYN / FIN: not an application message
        if flow.direction_of(p) == 1:
            if pending_ts is None:
                pending_ts = p.ts  # first data packet of a client request
        elif pending_ts is not None:
            turnarounds.append((p.ts - pending_ts) * 1000.0)
            pending_ts = None
    return turnarounds


def extract_flow_features(flow: Flow) -> Dict:
    """Compute every Task 12 and Task 13 feature for one flow.

    Returns:
        A JSON-serialisable dict with keys ``sequence`` (fixed-length vectors),
        ``totals`` (Task 12 flow-level totals), ``custom`` (Task 13) and ``app``
        (Task 13 application layer).
    """
    pkts = flow.packets
    directions = [flow.direction_of(p) for p in pkts]
    sizes = [p.frame_len for p in pkts]
    # IAT: gap to the previous packet of the SAME flow; 0.0 for the first packet.
    iats_ms = [0.0] + [(pkts[i].ts - pkts[i - 1].ts) * 1000.0 for i in range(1, len(pkts))]

    n_real = min(len(pkts), SEQ_LEN)
    sequence = {
        "n_real_packets": n_real,
        "n_padded_slots": SEQ_LEN - n_real,
        "frames": _pad([p.frame for p in pkts], fill=None),
        "sizes": _pad(sizes),
        "directions": _pad(directions),
        "iat_ms": [round(v, 4) for v in _pad(iats_ms, fill=0.0)],
    }

    c2s = [p for p, d in zip(pkts, directions) if d == 1]
    s2c = [p for p, d in zip(pkts, directions) if d == -1]
    duration_s = flow.end_ts - flow.start_ts
    bytes_c2s = sum(p.frame_len for p in c2s)
    bytes_s2c = sum(p.frame_len for p in s2c)
    totals = {
        "packets_c2s": len(c2s),
        "packets_s2c": len(s2c),
        "bytes_c2s": bytes_c2s,
        "bytes_s2c": bytes_s2c,
        "payload_bytes_c2s": sum(p.payload_len for p in c2s),
        "payload_bytes_s2c": sum(p.payload_len for p in s2c),
        "duration_s": round(duration_s, 6),
        "duration_ms": round(duration_s * 1000.0, 3),
    }

    # Direction changes / bursts over the WHOLE flow. A burst is a maximal run of
    # consecutive packets in the same direction.
    changes = sum(1 for i in range(1, len(directions)) if directions[i] != directions[i - 1])
    bursts = changes + 1 if directions else 0
    iat_stats = _stats(iats_ms[1:])  # the leading 0.0 is a placeholder, not a gap
    turnarounds = request_turnarounds_ms(flow)
    turn_stats = _stats(turnarounds)
    custom = {
        "direction_changes": changes,
        "burst_count": bursts,
        "avg_burst_length": _safe_ratio(len(pkts), bursts),
        "byte_asymmetry_s2c_over_c2s": _safe_ratio(bytes_s2c, bytes_c2s),
        "payload_asymmetry_s2c_over_c2s": _safe_ratio(totals["payload_bytes_s2c"], totals["payload_bytes_c2s"]),
        "iat_mean_ms": iat_stats["mean"],
        "iat_var_ms2": iat_stats["var"],
        "iat_std_ms": iat_stats["std"],
        "iat_min_ms": iat_stats["min"],
        "iat_max_ms": iat_stats["max"],
        "turnaround_count": len(turnarounds),
        "turnaround_mean_ms": turn_stats["mean"],
        "turnaround_min_ms": turn_stats["min"],
        "turnaround_max_ms": turn_stats["max"],
        "tcp_rst_count": sum(1 for p in pkts if p.tcp_flags & TCP_RST),
        "tcp_syn_count": sum(1 for p in pkts if p.tcp_flags & TCP_SYN and not p.tcp_flags & TCP_ACK),
        "tcp_fin_count": sum(1 for p in pkts if p.tcp_flags & TCP_FIN),
    }
    return {"sequence": sequence, "totals": totals, "custom": custom, "app": application_features(flow)}


# ---------------------------------------------------------------------------
# Serialisation / tables for the UI, the LLM and ML export
# ---------------------------------------------------------------------------
def flow_summary(flow: Flow) -> Dict:
    """Plain-dict description of a flow (Task 11 summary card)."""
    return {
        "flow_id": flow.flow_id,
        "label": flow.label,
        "protocol": flow.protocol,
        "client_ip": flow.client_ip,
        "client_port": flow.client_port,
        "server_ip": flow.server_ip,
        "server_port": flow.server_port,
        "role_rule": flow.role_rule,
        "role_rule_text": ROLE_RULES[flow.role_rule],
        "start_ts": flow.start_ts,
        "end_ts": flow.end_ts,
        "packet_count": flow.packet_count,
        "first_frame": flow.packets[0].frame,
        "last_frame": flow.packets[-1].frame,
    }


def analyze_flows(path: str, tshark_path: Optional[str] = None) -> List[Dict]:
    """Convenience wrapper: extract packets, build flows, compute features.

    Returns:
        One dict per flow: ``{"summary": ..., "features": ...}`` (plain types only,
        safe for ``st.cache_data``).
    """
    flows = build_flows(extract_packet_records(path, tshark_path))
    return [{"summary": flow_summary(f), "features": extract_flow_features(f)} for f in flows]


def flatten_features(summary: Dict, features: Dict) -> Dict:
    """One flat row (ML-ready) per flow: identifiers, totals, custom, app and the
    30-slot vectors expanded into ``size_1..size_30``, ``dir_1..``, ``iat_1..``."""
    row = {
        "flow_id": summary["flow_id"],
        "protocol": summary["protocol"],
        "client": f'{summary["client_ip"]}:{summary["client_port"]}',
        "server": f'{summary["server_ip"]}:{summary["server_port"]}',
        "role_rule": summary["role_rule"],
        "packet_count": summary["packet_count"],
        "n_real_packets": features["sequence"]["n_real_packets"],
        "n_padded_slots": features["sequence"]["n_padded_slots"],
    }
    row.update(features["totals"])
    row.update(features["custom"])
    app = features["app"]
    row["app_available"] = app["available"]
    row["app_unavailable_reason"] = app["unavailable_reason"]
    for key, value in app.items():
        if key in ("available", "unavailable_reason", "app_error_messages"):
            continue
        # ML tables need numeric columns: the "N/A (...)" text becomes a missing value.
        row[key] = None if value == APP_NA else value
    seq = features["sequence"]
    for i in range(SEQ_LEN):
        row[f"size_{i + 1}"] = seq["sizes"][i]
    for i in range(SEQ_LEN):
        row[f"dir_{i + 1}"] = seq["directions"][i]
    for i in range(SEQ_LEN):
        row[f"iat_ms_{i + 1}"] = seq["iat_ms"][i]
    return row


def sequence_dataframe(features: Dict) -> pd.DataFrame:
    """The 30-slot Task 12 sequences as a table (one row per slot)."""
    seq = features["sequence"]
    n_real = seq["n_real_packets"]
    return pd.DataFrame(
        {
            "Slot": list(range(1, SEQ_LEN + 1)),
            "Frame": pd.array(seq["frames"], dtype="Int64"),
            "Size (bytes)": seq["sizes"],
            "Direction": seq["directions"],
            "Direction label": [
                ("Client -> Server" if d == 1 else "Server -> Client") if i < n_real else "padding"
                for i, d in enumerate(seq["directions"])
            ],
            "IAT (ms)": seq["iat_ms"],
            "Padded": [i >= n_real for i in range(SEQ_LEN)],
        }
    )

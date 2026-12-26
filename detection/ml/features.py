"""
Shared live-extractable network flow features across NSL-KDD, UNSW-NB15, and
live Scapy Packet streams.

Every feature in `LIVE_FEATURE_NAMES` can be computed identically during
offline dataset training AND in real time from captured packets so there is
zero train/serve skew.
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Optional

from detection.parsers.packet_decoder import Packet

# 14 canonical features shared across NSL-KDD, UNSW-NB15, and live PacketSense flows
LIVE_FEATURE_NAMES: tuple[str, ...] = (
    "duration",
    "protocol_id",
    "service_id",
    "state_id",
    "log_src_bytes",
    "log_dst_bytes",
    "byte_ratio",
    "log_bytes_per_sec",
    "log_conn_count",
    "log_srv_count",
    "same_srv_rate",
    "diff_srv_rate",
    "syn_error_rate",
    "rej_error_rate",
)

ATTACK_FAMILIES: tuple[str, ...] = (
    "DoS / Flood",
    "Reconnaissance / Probe",
    "Exploit / Backdoor",
    "Brute Force / Access",
    "Generic / Malware",
)

_PROTO_MAP: dict[str, int] = {
    "tcp": 0,
    "udp": 1,
    "icmp": 2,
}

_SERVICE_MAP: dict[str, int] = {
    "http": 0,
    "http_443": 1,
    "https": 1,
    "ssl": 1,
    "domain": 2,
    "domain_u": 2,
    "dns": 2,
    "ssh": 3,
    "ftp": 4,
    "ftp-data": 4,
    "ftp_data": 4,
    "smtp": 5,
    "telnet": 6,
    "pop_3": 7,
    "pop3": 7,
    "imap4": 7,
    "irc": 8,
}

_PORT_TO_SERVICE: dict[int, int] = {
    80: 0,
    8080: 0,
    8000: 0,
    443: 1,
    8443: 1,
    53: 2,
    22: 3,
    20: 4,
    21: 4,
    25: 5,
    465: 5,
    587: 5,
    23: 6,
    110: 7,
    143: 7,
    993: 7,
    995: 7,
    6667: 8,
}

# Canonical connection state IDs:
#   0 = Established / Normal completion (SF, FIN, CON, ECO, ACC, CLO)
#   1 = Half-open / SYN-only / Unanswered request (S0, S1, S2, S3, REQ)
#   2 = Rejected / Reset (REJ, RSTO, RSTR, RSTOS0, RST)
#   3 = Other / Stateless / Intermediate (INT, OTH, SH, etc.)
_NSL_FLAG_TO_STATE: dict[str, int] = {
    "SF": 0,
    "S0": 1,
    "S1": 1,
    "S2": 1,
    "S3": 1,
    "REJ": 2,
    "RSTO": 2,
    "RSTR": 2,
    "RSTOS0": 2,
    "SH": 3,
    "OTH": 3,
}

_UNSW_STATE_TO_STATE: dict[str, int] = {
    "FIN": 0,
    "CON": 0,
    "ACC": 0,
    "CLO": 0,
    "ECO": 0,
    "REQ": 1,
    "RST": 2,
    "INT": 3,
    "URN": 3,
    "NO": 3,
    "PAR": 3,
}

# NSL-KDD fine-grained label -> PacketSense Attack Family
_NSL_DOS = frozenset({
    "back", "land", "neptune", "pod", "smurf", "teardrop",
    "apache2", "udpstorm", "processtable", "mailbomb", "worm",
})
_NSL_PROBE = frozenset({
    "ipsweep", "nmap", "portsweep", "satan", "mscan", "saint",
})
_NSL_BRUTE = frozenset({
    "ftp_write", "guess_passwd", "imap", "multihop", "phf", "spy",
    "warezclient", "warezmaster", "sendmail", "named", "snmpgetattack",
    "snmpguess", "xlock", "xsnoop", "httptunnel",
})
_NSL_EXPLOIT = frozenset({
    "buffer_overflow", "loadmodule", "perl", "rootkit", "ps",
    "sqlattack", "xterm",
})

_UNSW_FAMILY_MAP: dict[str, str] = {
    "normal": "Normal",
    "dos": "DoS / Flood",
    "reconnaissance": "Reconnaissance / Probe",
    "analysis": "Reconnaissance / Probe",
    "exploits": "Exploit / Backdoor",
    "backdoor": "Exploit / Backdoor",
    "shellcode": "Exploit / Backdoor",
    "fuzzers": "Brute Force / Access",
    "generic": "Generic / Malware",
    "worms": "Generic / Malware",
}


def map_protocol(proto: str) -> int:
    return _PROTO_MAP.get(str(proto).strip().lower(), 3)


def map_service(service: str) -> int:
    return _SERVICE_MAP.get(str(service).strip().lower(), 9)


def map_port_to_service(port: Optional[int]) -> int:
    if port is None:
        return 9
    return _PORT_TO_SERVICE.get(int(port), 9)


def map_nsl_flag_to_state(flag: str) -> int:
    return _NSL_FLAG_TO_STATE.get(str(flag).strip().upper(), 3)


def map_unsw_state(state: str) -> int:
    return _UNSW_STATE_TO_STATE.get(str(state).strip().upper(), 3)


def map_nsl_attack_family(label: str) -> str:
    clean = str(label).strip().lower().rstrip(".")
    if clean == "normal":
        return "Normal"
    if clean in _NSL_DOS:
        return "DoS / Flood"
    if clean in _NSL_PROBE:
        return "Reconnaissance / Probe"
    if clean in _NSL_BRUTE:
        return "Brute Force / Access"
    if clean in _NSL_EXPLOIT:
        return "Exploit / Backdoor"
    return "Generic / Malware"


def map_unsw_attack_family(attack_cat: str) -> str:
    clean = str(attack_cat).strip().lower()
    return _UNSW_FAMILY_MAP.get(clean, "Generic / Malware")


def build_feature_vector(
    *,
    duration: float,
    protocol_id: int,
    service_id: int,
    state_id: int,
    src_bytes: float,
    dst_bytes: float,
    conn_count: float,
    srv_count: float,
    same_srv_rate: float,
    diff_srv_rate: float,
    syn_error_rate: float,
    rej_error_rate: float,
) -> list[float]:
    """Assemble the canonical 14-float feature vector in exact LIVE_FEATURE_NAMES order."""
    dur = max(0.0, min(3600.0, float(duration)))
    sb = max(0.0, float(src_bytes))
    db = max(0.0, float(dst_bytes))
    cc = max(1.0, float(conn_count))
    sc = max(1.0, float(srv_count))
    ssr = max(0.0, min(1.0, float(same_srv_rate)))
    dsr = max(0.0, min(1.0, float(diff_srv_rate)))
    ser = max(0.0, min(1.0, float(syn_error_rate)))
    rer = max(0.0, min(1.0, float(rej_error_rate)))

    return [
        dur,
        float(protocol_id),
        float(service_id),
        float(state_id),
        math.log1p(sb),
        math.log1p(db),
        sb / (sb + db + 1.0),
        math.log1p((sb + db) / max(dur, 0.001)),
        math.log1p(cc),
        math.log1p(sc),
        ssr,
        dsr,
        ser,
        rer,
    ]


@dataclass
class _FlowRecord:
    src_ip: str
    dst_ip: str
    dst_port: Optional[int]
    protocol: str
    service_id: int
    first_seen: float
    last_seen: float
    src_bytes: int = 0
    dst_bytes: int = 0
    fwd_packets: int = 0
    rev_packets: int = 0
    saw_syn: bool = False
    saw_ack: bool = False
    saw_rst: bool = False
    saw_fin: bool = False

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.rev_packets

    def state_id(self) -> int:
        if self.protocol != "TCP":
            return 0 if self.rev_packets > 0 else 3
        if self.saw_rst:
            return 2
        if self.saw_fin or (self.saw_ack and self.rev_packets > 0):
            return 0
        if self.saw_syn and self.rev_packets == 0:
            return 1
        return 3


class LiveFlowTracker:
    """
    Lightweight, bounded sliding-window flow tracker for real-time Scapy packets.

    Aggregates bidirectional packets into flows and computes the exact 14-feature
    vector expected by `packetsense_ml_detector.joblib`.
    """

    def __init__(self, window_seconds: int = 10, max_flows: int = 4096) -> None:
        self._window = max(1, int(window_seconds))
        self._max_flows = max(256, int(max_flows))
        self._flows: OrderedDict[tuple[str, str, Optional[int], str], _FlowRecord] = OrderedDict()
        # Per-source-IP recent flow keys: deque of (timestamp, service_id, flow_key)
        self._src_history: dict[str, deque[tuple[float, int, tuple]]] = {}

    def reset(self) -> None:
        self._flows.clear()
        self._src_history.clear()

    def update(self, packet: Packet, now: Optional[float] = None) -> tuple[list[float], dict]:
        """
        Ingest a single decoded Packet and return `(feature_vector, flow_summary)`.
        """
        ts = time.monotonic() if now is None else float(now)
        proto = (packet.protocol or "UNKNOWN").upper()
        pkt_len = max(0, int(packet.length or 0))
        flags = (packet.flags or "").upper()

        # Check if this packet is the reverse direction of an existing flow
        rev_key = (packet.dst_ip, packet.src_ip, packet.src_port, proto)
        fwd_key = (packet.src_ip, packet.dst_ip, packet.dst_port, proto)

        if rev_key in self._flows:
            flow = self._flows[rev_key]
            self._flows.move_to_end(rev_key)
            flow.last_seen = ts
            flow.dst_bytes += pkt_len
            flow.rev_packets += 1
            self._apply_flags(flow, flags)
            active_key = rev_key
        else:
            flow = self._flows.get(fwd_key)
            if flow is None:
                svc_id = map_port_to_service(packet.dst_port)
                flow = _FlowRecord(
                    src_ip=packet.src_ip,
                    dst_ip=packet.dst_ip,
                    dst_port=packet.dst_port,
                    protocol=proto,
                    service_id=svc_id,
                    first_seen=ts,
                    last_seen=ts,
                )
                self._flows[fwd_key] = flow
                self._record_src_flow(packet.src_ip, ts, svc_id, fwd_key)
                self._evict_if_needed(ts)
            else:
                self._flows.move_to_end(fwd_key)
                flow.last_seen = ts
            flow.src_bytes += pkt_len
            flow.fwd_packets += 1
            self._apply_flags(flow, flags)
            active_key = fwd_key

        # Compute per-source-IP sliding window aggregates
        hist = self._src_history.get(flow.src_ip)
        cutoff = ts - self._window
        if hist is not None:
            while hist and hist[0][0] < cutoff:
                hist.popleft()
            conn_count = max(1, len(hist))
            srv_count = sum(1 for _, sid, _ in hist if sid == flow.service_id)
            syn_errors = 0
            rej_errors = 0
            for _, _, fkey in hist:
                rec = self._flows.get(fkey)
                if rec is not None:
                    st = rec.state_id()
                    if st == 1:
                        syn_errors += 1
                    elif st == 2:
                        rej_errors += 1
            same_srv_rate = srv_count / conn_count
            diff_srv_rate = 1.0 - same_srv_rate
            syn_error_rate = syn_errors / conn_count
            rej_error_rate = rej_errors / conn_count
        else:
            conn_count = 1
            srv_count = 1
            same_srv_rate = 1.0
            diff_srv_rate = 0.0
            syn_error_rate = 1.0 if flow.state_id() == 1 else 0.0
            rej_error_rate = 1.0 if flow.state_id() == 2 else 0.0

        duration = max(0.0, flow.last_seen - flow.first_seen)
        vec = build_feature_vector(
            duration=duration,
            protocol_id=map_protocol(flow.protocol),
            service_id=flow.service_id,
            state_id=flow.state_id(),
            src_bytes=flow.src_bytes,
            dst_bytes=flow.dst_bytes,
            conn_count=conn_count,
            srv_count=srv_count,
            same_srv_rate=same_srv_rate,
            diff_srv_rate=diff_srv_rate,
            syn_error_rate=syn_error_rate,
            rej_error_rate=rej_error_rate,
        )

        summary = {
            "flow_key": active_key,
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "total_packets": flow.total_packets,
            "src_bytes": flow.src_bytes,
            "dst_bytes": flow.dst_bytes,
            "duration": round(duration, 3),
            "conn_count": conn_count,
            "same_srv_rate": round(same_srv_rate, 3),
            "diff_srv_rate": round(diff_srv_rate, 3),
            "syn_error_rate": round(syn_error_rate, 3),
            "rej_error_rate": round(rej_error_rate, 3),
        }
        return vec, summary

    @staticmethod
    def _apply_flags(flow: _FlowRecord, flags: str) -> None:
        if not flags:
            return
        if "S" in flags:
            flow.saw_syn = True
        if "A" in flags:
            flow.saw_ack = True
        if "R" in flags:
            flow.saw_rst = True
        if "F" in flags:
            flow.saw_fin = True

    def _record_src_flow(self, src_ip: str, ts: float, svc_id: int, fkey: tuple) -> None:
        hist = self._src_history.get(src_ip)
        if hist is None:
            hist = deque()
            self._src_history[src_ip] = hist
        hist.append((ts, svc_id, fkey))
        # Cap distinct tracked source IPs
        if len(self._src_history) > 2048:
            cutoff = ts - self._window
            stale = [ip for ip, dq in self._src_history.items() if not dq or dq[-1][0] < cutoff]
            for ip in stale[:512]:
                self._src_history.pop(ip, None)

    def _evict_if_needed(self, ts: float) -> None:
        cutoff = ts - (self._window * 3)
        while self._flows and (len(self._flows) > self._max_flows):
            self._flows.popitem(last=False)
        # Opportunistically drop very old head entries
        while self._flows:
            _, oldest = next(iter(self._flows.items()))
            if oldest.last_seen < cutoff:
                self._flows.popitem(last=False)
            else:
                break

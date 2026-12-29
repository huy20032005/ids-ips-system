import dash
from dash import dcc, html
from dash.dependencies import Input, Output, State
from dash.exceptions import PreventUpdate
import plotly.graph_objs as go
import threading
import time
import os
import sys
import psutil
import psycopg2
from psycopg2.extras import execute_batch
import math
import csv
import io
from datetime import datetime, timezone


from XGBoost_Model_trained import process_detection_batch, DB_CONFIG
from ips_module_v2 import BLOCKED_IPS, BLOCKED_LOCK
from config import MODEL_PATH, SAMBA_SHARE_DIR

import socket
import subprocess
from collections import defaultdict, deque
from pathlib import Path
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, get_working_if, Raw
    from inotify_simple import INotify, flags
except ImportError:
    pass


app = dash.Dash(__name__)
app.title = "IDS/IPS System - Enterprise Dashboard"

NEW_DATA_EVENT = threading.Event()
MAX_BPF_BLOCKED = 200
MAX_FLOWS_IN_MEMORY = 20000 

COLLECTOR_CONFIG = {
    "interface": "ens33",
    "watch_path": SAMBA_SHARE_DIR,
    "window": 5.0,
    "bpf": "ip",
    "db_host": DB_CONFIG["host"],
    "db_port": int(DB_CONFIG["port"]),
    "db_name": DB_CONFIG["dbname"],
    "db_user": DB_CONFIG["user"],
    "db_password": DB_CONFIG["password"],
    "agent_id": 1
}

collector_window_size = COLLECTOR_CONFIG["window"]

NORMAL_EXTENSIONS = {
    ".txt", ".doc", ".docx", ".xls", ".xlsx", ".pdf",
    ".jpg", ".jpeg", ".png", ".zip", ".csv", ".json",
    ".xml", ".html", ".css", ".js", ".py"
}

SUSPICIOUS_EXTENSIONS = {
    ".locked", ".encrypted", ".enc", ".crypt",
    ".crypto", ".wncry", ".ransom", ".crypted"
}

SUSPICIOUS_EXTENSIONS_BYTES = tuple(x.encode("ascii") for x in SUSPICIOUS_EXTENSIONS)

FIELDNAMES = [
    "timestamp_utc", "window_id", "protocol", "src_ip", "src_port",
    "dst_ip", "dst_port",
    "duration_sec", "total_packets", "total_bytes", "fwd_packets",
    "bwd_packets", "fwd_bytes", "bwd_bytes", "packet_rate", "byte_rate",
    "avg_packet_size", "std_packet_size", "min_packet_size",
    "max_packet_size", "mean_iat_sec", "std_iat_sec", "max_iat_sec",
    "syn_count", "ack_count", "rst_count", "fin_count", "psh_count",
    "syn_rate", "ack_rate", "rst_rate", "fwd_bwd_packet_ratio",
    "fwd_bwd_byte_ratio", "unique_dst_ports", "unique_dst_ips",
    "net_smb_req_count", "net_smb_auth_fails", "net_smb_create_count",
    "net_smb_read_count", "net_smb_write_count", "net_smb_delete_count",
    "net_smb_write_read_ratio", "net_entropy_avg",
    "net_suspicious_ext_count",
    "fs_read_count", "fs_created_count", "fs_modified_count",
    "fs_deleted_count", "fs_moved_count", "fs_total_operations",
    "fs_modify_ratio", "fs_delete_rename_ratio", "fs_suspicious_ext_ratio",
    "fs_suspicious_ext_count", "fs_unknown_ext_count",
    "fs_unique_files", "fs_unique_extensions", "fs_max_events_in_3sec",
    "fs_avg_created_file_size",
    "host_cpu_percent", "host_memory_percent",
    "host_smb_active_sessions", "host_smb_process_count",
]

running = True
WINDOW = 5.0

flows = {}
lock = threading.Lock()


def stop_handler(signum, frame):
    global running
    if running:
        print("\n[*] Nhận tín hiệu dừng. Đang đóng cửa sổ hiện tại...")
        running = False


def check_stop(pkt):
    return not running


def get_window_id(timestamp):
    
    return int(timestamp // WINDOW)


def get_window_start(window_id):
    return window_id * WINDOW


def iso_utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def get_interface_ip(interface):
 
    try:
        addrs = psutil.net_if_addrs()
        if interface in addrs:
            for snic in addrs[interface]:
                if snic.family == socket.AF_INET:
                    return snic.address
    except Exception:
        pass
    return "0.0.0.0"



def mean(values):
    return sum(values) / len(values) if values else 0.0


def std(values):
    if len(values) < 2:
        return 0.0
    m = mean(values)
    return math.sqrt(sum((x - m) ** 2 for x in values) / len(values))


def calculate_entropy(data):
    
    if not data:
        return 0.0

    counts = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1

    n = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / n
        entropy -= p * math.log2(p)

    return round(entropy, 4)



def parse_smb_payload(payload):
    info = {
        "is_smb": False,
        "auth_fail": False,
        "is_create": False,
        "is_read": False,
        "is_write": False,
        "is_delete": False,
        "suspicious_ext": False,
    }

    if not payload:
        return info

    smb2_pos = payload.find(b"\xfeSMB")
    smb1_pos = payload.find(b"\xffSMB")

    if smb2_pos < 0 and smb1_pos < 0:
        return info

    info["is_smb"] = True

    if smb2_pos >= 0 and len(payload) >= smb2_pos + 14:
        cmd = payload[smb2_pos + 12:smb2_pos + 14]

        if cmd == b"\x05\x00":
            info["is_create"] = True
        elif cmd == b"\x08\x00":
            info["is_read"] = True
        elif cmd == b"\x09\x00":
            info["is_write"] = True
        elif cmd in (b"\x06\x00", b"\x0b\x00"):
            info["is_delete"] = True

    lower_payload = payload.lower()

    if b"logon_failure" in lower_payload or b"\x6d\x00\x00\xc0" in payload:
        info["auth_fail"] = True

    for ext in SUSPICIOUS_EXTENSIONS_BYTES:
        if ext in lower_payload:
            info["suspicious_ext"] = True
            break

    return info


def get_smb_active_sessions():
    try:
        result = subprocess.run(
            ["smbstatus", "-S"],
            capture_output=True,
            text=True,
            timeout=2,
        )

        count = 0
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line or "Service" in line or "----" in line:
                continue
            count += 1

        return count
    except (FileNotFoundError, subprocess.SubprocessError, ValueError):
        return 0


def get_smb_process_count():
    try:
        result = subprocess.run(
            ["pgrep", "-c", "smbd"],
            capture_output=True,
            text=True,
            timeout=2,
        )
        value = result.stdout.strip()
        return int(value) if value else 0
    except (FileNotFoundError, subprocess.SubprocessError, ValueError):
        return 0


class WindowHostStats:

    def __init__(self):
        self.read_count = 0
        self.created_count = 0
        self.modified_count = 0
        self.deleted_count = 0
        self.moved_count = 0

        self.suspicious_ext_count = 0
        self.unknown_ext_count = 0

        self.files = set()
        self.extensions = set()
        self.created_file_sizes = []

        self.max_events_in_3sec = 0

    def record_extension(self, path):
        ext = Path(path).suffix.lower()

        if ext:
            self.extensions.add(ext)

        if ext in SUSPICIOUS_EXTENSIONS:
            self.suspicious_ext_count += 1
        elif ext not in NORMAL_EXTENSIONS:
            self.unknown_ext_count += 1

    def snapshot_filesystem(self):
        total_ops = (
            self.read_count
            + self.created_count
            + self.modified_count
            + self.deleted_count
            + self.moved_count
        )

        if total_ops:
            modify_ratio = self.modified_count / total_ops
            delete_rename_ratio = (
                self.deleted_count + self.moved_count
            ) / total_ops
            suspicious_ext_ratio = (
                self.suspicious_ext_count / total_ops
            )
        else:
            modify_ratio = 0.0
            delete_rename_ratio = 0.0
            suspicious_ext_ratio = 0.0

        avg_created_size = (
            sum(self.created_file_sizes) / len(self.created_file_sizes)
            if self.created_file_sizes
            else 0.0
        )

        return {
            "fs_read_count": self.read_count,
            "fs_created_count": self.created_count,
            "fs_modified_count": self.modified_count,
            "fs_deleted_count": self.deleted_count,
            "fs_moved_count": self.moved_count,
            "fs_total_operations": total_ops,
            "fs_modify_ratio": round(modify_ratio, 4),
            "fs_delete_rename_ratio": round(delete_rename_ratio, 4),
            "fs_suspicious_ext_ratio": round(suspicious_ext_ratio, 4),
            "fs_suspicious_ext_count": self.suspicious_ext_count,
            "fs_unknown_ext_count": self.unknown_ext_count,
            "fs_unique_files": len(self.files),
            "fs_unique_extensions": len(self.extensions),
            "fs_max_events_in_3sec": self.max_events_in_3sec,
            "fs_avg_created_file_size": round(avg_created_size, 2),
        }


class HostMonitor:

    def __init__(self, watch_path):
        self.watch_path = os.path.abspath(watch_path)
        self.inotify = INotify()

        self.watch_flags = (
            flags.ACCESS
            | flags.CREATE
            | flags.MODIFY
            | flags.DELETE
            | flags.MOVED_FROM
            | flags.MOVED_TO
            | flags.ISDIR
        )

        self.watch_descriptors = {}
        self.window_stats = defaultdict(WindowHostStats)

        self.recent_event_times = deque()
        self.pending_moves = {}

        self.add_watch_recursive()

    def add_watch(self, directory):
        directory = os.path.abspath(directory)

        if directory in self.watch_descriptors.values():
            return

        try:
            wd = self.inotify.add_watch(directory, self.watch_flags)
            self.watch_descriptors[wd] = directory
        except OSError as exc:
            print(f"[!] Không thể watch {directory}: {exc}")

    def add_watch_recursive(self):
        if not os.path.isdir(self.watch_path):
            raise FileNotFoundError(
                f"Watch path không tồn tại hoặc không phải thư mục: {self.watch_path}"
            )

        self.add_watch(self.watch_path)

        for root, dirs, _files in os.walk(self.watch_path):
            for directory in dirs:
                self.add_watch(os.path.join(root, directory))

    def record_event_time(self, window_id, now):
        self.recent_event_times.append(now)

        while (
            self.recent_event_times
            and now - self.recent_event_times[0] > 3.0
        ):
            self.recent_event_times.popleft()

        self.window_stats[window_id].max_events_in_3sec = max(
            self.window_stats[window_id].max_events_in_3sec,
            len(self.recent_event_times),
        )

    def record_event(self, event, event_time):
        directory = self.watch_descriptors.get(event.wd)
        if directory is None:
            return

        path = (
            os.path.join(directory, event.name)
            if event.name
            else directory
        )

        event_flags = flags.from_mask(event.mask)
        is_directory = flags.ISDIR in event_flags

        window_id = get_window_id(event_time)
        stats = self.window_stats[window_id]
        self.record_event_time(window_id, event_time)

        if flags.CREATE in event_flags:
            if is_directory:
                self.add_watch(path)
            else:
                stats.created_count += 1
                stats.files.add(path)
                stats.record_extension(path)

                try:
                    stats.created_file_sizes.append(os.path.getsize(path))
                except OSError:
                    pass

        if flags.ACCESS in event_flags and not is_directory:
            stats.read_count += 1
            stats.files.add(path)
            stats.record_extension(path)

        if flags.MODIFY in event_flags and not is_directory:
            stats.modified_count += 1
            stats.files.add(path)
            stats.record_extension(path)

        if flags.DELETE in event_flags and not is_directory:
            stats.deleted_count += 1
            stats.files.add(path)
            stats.record_extension(path)

        if flags.MOVED_FROM in event_flags and not is_directory:
            cookie = int(getattr(event, "cookie", 0))
            if cookie:
                self.pending_moves[cookie] = (window_id, path)
            else:
                stats.moved_count += 1
                stats.files.add(path)
                stats.record_extension(path)

        if flags.MOVED_TO in event_flags and not is_directory:
            cookie = int(getattr(event, "cookie", 0))
            self.pending_moves.pop(cookie, None) if cookie else None

            stats.moved_count += 1
            stats.files.add(path)
            stats.record_extension(path)

    def poll_events(self, timeout_ms=20):
        try:
            events = self.inotify.read(timeout=timeout_ms)
        except OSError:
            return

        observation_time = time.time()

        for event in events:
            self.record_event(event, observation_time)

    def get_filesystem_metrics(self, window_id):
        stats = self.window_stats.get(window_id)

        if stats is None:
            return {
                "fs_read_count": 0,
                "fs_created_count": 0,
                "fs_modified_count": 0,
                "fs_deleted_count": 0,
                "fs_moved_count": 0,
                "fs_total_operations": 0,
                "fs_modify_ratio": 0.0,
                "fs_delete_rename_ratio": 0.0,
                "fs_suspicious_ext_ratio": 0.0,
                "fs_suspicious_ext_count": 0,
                "fs_unknown_ext_count": 0,
                "fs_unique_files": 0,
                "fs_unique_extensions": 0,
                "fs_max_events_in_3sec": 0,
                "fs_avg_created_file_size": 0.0,
            }

        return stats.snapshot_filesystem()

    def discard_window(self, window_id):
        self.window_stats.pop(window_id, None)

        stale = [
            cookie
            for cookie, (wid, _path) in self.pending_moves.items()
            if wid == window_id
        ]

        for cookie in stale:
            self.pending_moves.pop(cookie, None)

# Network flow

def canonical_flow(src_ip, src_port, dst_ip, dst_port, proto):
    a = (src_ip, int(src_port or 0))
    b = (dst_ip, int(dst_port or 0))

    if a <= b:
        return (proto, a, b), True

    return (proto, b, a), False


def new_flow(
    pkt,
    ts,
    proto,
    src_ip,
    src_port,
    dst_ip,
    dst_port,
    window_id,
):
    key, forward = canonical_flow(
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        proto,
    )

    flow = {
        "window_id": window_id,
        "first_ts": ts,
        "last_ts": ts,

        "endpoint_a_ip": key[1][0],
        "endpoint_a_port": key[1][1],
        "endpoint_b_ip": key[2][0],
        "endpoint_b_port": key[2][1],

        "first_src_ip": src_ip,
        "first_src_port": src_port or 0,
        "first_dst_ip": dst_ip,
        "first_dst_port": dst_port or 0,

        "fwd_packets": 0,
        "bwd_packets": 0,
        "fwd_bytes": 0,
        "bwd_bytes": 0,

        "sizes": [],
        "times": [],

        "syn": 0,
        "ack": 0,
        "rst": 0,
        "fin": 0,
        "psh": 0,

        "forward_dst_ports": set(),
        "forward_dst_ips": set(),

        "proto": proto,

        "smb_req_count": 0,
        "smb_auth_fails": 0,
        "smb_create_count": 0,
        "smb_read_count": 0,
        "smb_write_count": 0,
        "smb_delete_count": 0,

        "entropies": [],
        "suspicious_ext_count": 0,
    }

    flows[key] = flow
    update_flow(flow, pkt, ts, forward)
    return key


def update_flow(g, pkt, ts, forward):
    size = len(pkt)

    g["last_ts"] = ts
    g["times"].append(ts)
    g["sizes"].append(size)

    if forward:
        g["fwd_packets"] += 1
        g["fwd_bytes"] += size
    else:
        g["bwd_packets"] += 1
        g["bwd_bytes"] += size

    if IP in pkt and forward:
        g["forward_dst_ips"].add(pkt[IP].dst)

    if TCP in pkt:
        tcp = pkt[TCP]

        if forward:
            g["forward_dst_ports"].add(int(tcp.dport))

        flags_val = int(tcp.flags)
        g["syn"] += 1 if flags_val & 0x02 else 0
        g["ack"] += 1 if flags_val & 0x10 else 0
        g["rst"] += 1 if flags_val & 0x04 else 0
        g["fin"] += 1 if flags_val & 0x01 else 0
        g["psh"] += 1 if flags_val & 0x08 else 0

        if (
            Raw in pkt
            and (
                tcp.dport == 445
                or tcp.sport == 445
                or tcp.dport == 139
                or tcp.sport == 139
            )
        ):
            payload = bytes(pkt[Raw])

            if len(payload) > 32:
                g["entropies"].append(calculate_entropy(payload))

            smb_data = parse_smb_payload(payload)

            if smb_data["is_smb"]:
                g["smb_req_count"] += 1

                if smb_data["auth_fail"]:
                    g["smb_auth_fails"] += 1
                if smb_data["is_create"]:
                    g["smb_create_count"] += 1
                if smb_data["is_read"]:
                    g["smb_read_count"] += 1
                if smb_data["is_write"]:
                    g["smb_write_count"] += 1
                if smb_data["is_delete"]:
                    g["smb_delete_count"] += 1
                if smb_data["suspicious_ext"]:
                    g["suspicious_ext_count"] += 1

    elif UDP in pkt:
        if forward:
            g["forward_dst_ports"].add(int(pkt[UDP].dport))


def build_unified_row(flow, window_id, host_metrics):
    sizes = flow["sizes"]
    times = sorted(flow["times"])

    iat = [
        times[i] - times[i - 1]
        for i in range(1, len(times))
    ]

    total_packets = flow["fwd_packets"] + flow["bwd_packets"]
    total_bytes = flow["fwd_bytes"] + flow["bwd_bytes"]

    duration = max(
        flow["last_ts"] - flow["first_ts"],
        0.0,
    )

    smb_reads = flow["smb_read_count"]
    smb_writes = flow["smb_write_count"]

    write_read_ratio = (
        smb_writes / smb_reads
        if smb_reads > 0
        else float(smb_writes)
    )

    avg_entropy = (
        mean(flow["entropies"])
        if flow["entropies"]
        else 0.0
    )

    return {
        "timestamp_utc": iso_utc(get_window_start(window_id)),
        "window_id": window_id,

        "protocol": flow["proto"],
        "src_ip": flow["first_src_ip"],
        "src_port": flow["first_src_port"],
        "dst_ip": flow["first_dst_ip"],
        "dst_port": flow["first_dst_port"],

        "duration_sec": round(duration, 6),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "fwd_packets": flow["fwd_packets"],
        "bwd_packets": flow["bwd_packets"],
        "fwd_bytes": flow["fwd_bytes"],
        "bwd_bytes": flow["bwd_bytes"],

        "packet_rate": (
            round(total_packets / duration, 4)
            if duration > 0
            else float(total_packets)
        ),
        "byte_rate": (
            round(total_bytes / duration, 4)
            if duration > 0
            else float(total_bytes)
        ),

        "avg_packet_size": round(mean(sizes), 2),
        "std_packet_size": round(std(sizes), 2),
        "min_packet_size": min(sizes) if sizes else 0,
        "max_packet_size": max(sizes) if sizes else 0,

        "mean_iat_sec": round(mean(iat), 6),
        "std_iat_sec": round(std(iat), 6),
        "max_iat_sec": round(max(iat), 6) if iat else 0.0,

        "syn_count": flow["syn"],
        "ack_count": flow["ack"],
        "rst_count": flow["rst"],
        "fin_count": flow["fin"],
        "psh_count": flow["psh"],

        "syn_rate": (
            round(flow["syn"] / total_packets, 4)
            if total_packets else 0.0
        ),
        "ack_rate": (
            round(flow["ack"] / total_packets, 4)
            if total_packets else 0.0
        ),
        "rst_rate": (
            round(flow["rst"] / total_packets, 4)
            if total_packets else 0.0
        ),

        "fwd_bwd_packet_ratio": round(
            flow["fwd_packets"] / max(flow["bwd_packets"], 1),
            4,
        ),
        "fwd_bwd_byte_ratio": round(
            flow["fwd_bytes"] / max(flow["bwd_bytes"], 1),
            4,
        ),

        "unique_dst_ports": len(flow["forward_dst_ports"]),
        "unique_dst_ips": len(flow["forward_dst_ips"]),

        "net_smb_req_count": flow["smb_req_count"],
        "net_smb_auth_fails": flow["smb_auth_fails"],
        "net_smb_create_count": flow["smb_create_count"],
        "net_smb_read_count": flow["smb_read_count"],
        "net_smb_write_count": flow["smb_write_count"],
        "net_smb_delete_count": flow["smb_delete_count"],
        "net_smb_write_read_ratio": round(write_read_ratio, 4),
        "net_entropy_avg": round(avg_entropy, 4),
        "net_suspicious_ext_count": flow["suspicious_ext_count"],

        **host_metrics,
    }


def build_host_summary_row(window_id, host_metrics, host_ip):
    
    return {
        "timestamp_utc": iso_utc(get_window_start(window_id)),
        "window_id": window_id,

        "protocol": "NONE",
        "src_ip": host_ip,
        "src_port": 0,
        "dst_ip": host_ip,
        "dst_port": 0,

        "duration_sec": 0.0,
        "total_packets": 0,
        "total_bytes": 0,
        "fwd_packets": 0,
        "bwd_packets": 0,
        "fwd_bytes": 0,
        "bwd_bytes": 0,
        "packet_rate": 0.0,
        "byte_rate": 0.0,

        "avg_packet_size": 0.0,
        "std_packet_size": 0.0,
        "min_packet_size": 0,
        "max_packet_size": 0,
        "mean_iat_sec": 0.0,
        "std_iat_sec": 0.0,
        "max_iat_sec": 0.0,

        "syn_count": 0,
        "ack_count": 0,
        "rst_count": 0,
        "fin_count": 0,
        "psh_count": 0,
        "syn_rate": 0.0,
        "ack_rate": 0.0,
        "rst_rate": 0.0,

        "fwd_bwd_packet_ratio": 0.0,
        "fwd_bwd_byte_ratio": 0.0,
        "unique_dst_ports": 0,
        "unique_dst_ips": 0,

        "net_smb_req_count": 0,
        "net_smb_auth_fails": 0,
        "net_smb_create_count": 0,
        "net_smb_read_count": 0,
        "net_smb_write_count": 0,
        "net_smb_delete_count": 0,
        "net_smb_write_read_ratio": 0.0,
        "net_entropy_avg": 0.0,
        "net_suspicious_ext_count": 0,

        **host_metrics,
    }

# PACKET HANDLER

def packet_handler(pkt):
    if IP not in pkt:
        return
        
    src_ip = pkt[IP].src
    
    if src_ip in BLOCKED_IPS:
        return

    proto = None
    src_port = 0
    dst_port = 0

    if TCP in pkt:
        proto = "TCP"
        src_port = int(pkt[TCP].sport)
        dst_port = int(pkt[TCP].dport)
    elif UDP in pkt:
        proto = "UDP"
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)
    elif ICMP in pkt:
        proto = "ICMP"
    else:
        return

    packet_ts = float(getattr(pkt, "time", time.time()))
    window_id = get_window_id(packet_ts)

    key, forward = canonical_flow(
        src_ip,
        src_port,
        pkt[IP].dst,
        dst_port,
        proto,
    )

    flow_key = (window_id, key)

    with lock:
        flow = flows.get(flow_key)

        if flow is None:
            
            if len(flows) >= MAX_FLOWS_IN_MEMORY:
                return 
                
            new_flow(
                pkt,
                packet_ts,
                proto,
                src_ip,
                src_port,
                pkt[IP].dst,
                dst_port,
                window_id,
            )
            created = flows.pop(key)
            flows[flow_key] = created
        else:
            update_flow(
                flow,
                pkt,
                packet_ts,
                forward,
            )


def start_sniffer_thread(interface, base_bpf_filter):
    print(f"[*] Khởi chạy Sniffer trên {interface}...")

    while running:
        with BLOCKED_LOCK:
            blocked_list = sorted(BLOCKED_IPS)[:MAX_BPF_BLOCKED]
            blocked_total = len(BLOCKED_IPS)

        if blocked_list:
            ignore_expr = " or ".join(f"src host {ip}" for ip in blocked_list)
            effective_bpf = (
                f"({base_bpf_filter}) and not ({ignore_expr})"
                if base_bpf_filter else f"not ({ignore_expr})"
            )
        else:
            effective_bpf = base_bpf_filter or None

        def should_stop_sniffer(pkt, total=blocked_total):
            return (not running) or len(BLOCKED_IPS) != total

        try:
            sniff(iface=interface, filter=effective_bpf, prn=packet_handler,
                  store=False, stop_filter=should_stop_sniffer)
        except Exception as exc:
            print(f"[!] Sniffer gặp lỗi: {exc}")
            time.sleep(1)


# PostgreSQL Insert

INSERT_QUERY = f"""
INSERT INTO agent_records (
    agent_id, {", ".join(FIELDNAMES)}
) VALUES (
    %(agent_id)s, {", ".join([f"%({col})s" for col in FIELDNAMES])}
);
"""


def save_rows_to_db(db_conn, rows, agent_id):
    if not rows:
        return

    records = []
    for r in rows:
        record_dict = dict(r)
        record_dict["agent_id"] = agent_id
        records.append(record_dict)

    try:
        with db_conn.cursor() as cur:
            execute_batch(cur, INSERT_QUERY, records)
        db_conn.commit()
    except Exception as exc:
        db_conn.rollback()
        print(f"[!] Lỗi khi lưu bản ghi vào PostgreSQL: {exc}")


def write_window_rows(db_conn, agent_id, window_id, host_monitor, host_ip):
    
    fs_metrics = host_monitor.get_filesystem_metrics(window_id)

    host_metrics = {
        **fs_metrics,
        "host_cpu_percent": psutil.cpu_percent(interval=0.0),
        "host_memory_percent": psutil.virtual_memory().percent,
        "host_smb_active_sessions": get_smb_active_sessions(),
        "host_smb_process_count": get_smb_process_count(),
    }

    rows_to_insert = []

    with lock:
        window_keys = [
            key for key in flows
            if key[0] == window_id
        ]

        for flow_key in window_keys:
            flow = flows.pop(flow_key)
            rows_to_insert.append(
                build_unified_row(
                    flow,
                    window_id,
                    host_metrics,
                )
            )

    
    if not rows_to_insert:
        rows_to_insert.append(
            build_host_summary_row(
                window_id,
                host_metrics,
                host_ip
            )
        )

    if rows_to_insert:
        save_rows_to_db(db_conn, rows_to_insert, agent_id)

    host_monitor.discard_window(window_id)

    return len(rows_to_insert)


# Dashboard Worker 

def run_data_collector_background():
    global WINDOW, running
    config = COLLECTOR_CONFIG
    interface = config["interface"]
    watch_path = config["watch_path"]
    WINDOW = max(1.0, float(config.get("window", 5.0)))
    agent_id = int(config.get("agent_id", 1))
    bpf_filter = config.get("bpf", "ip")

    print(f"[+] Collector khởi động: iface={interface}, path={watch_path}, window={WINDOW}s")
    try:
        db_conn = psycopg2.connect(
            host=config["db_host"], port=config["db_port"],
            dbname=config["db_name"], user=config["db_user"],
            password=config["db_password"], connect_timeout=5,
        )
        db_conn.autocommit = False
    except Exception as exc:
        print(f"[-] Collector không kết nối được PostgreSQL: {exc}")
        return

    try:
        host_monitor = HostMonitor(watch_path)
    except Exception as exc:
        print(f"[-] Không khởi tạo được HostMonitor: {exc}")
        db_conn.close()
        return

    host_ip = get_interface_ip(interface)
    
    psutil.cpu_percent(interval=None)

    def sniff_worker():
        start_sniffer_thread(interface, bpf_filter)

    sniff_thread = threading.Thread(target=sniff_worker, daemon=True, name="ScapySniffer")
    sniff_thread.start()

    last_written_window = get_window_id(time.time()) - 1
    try:
        while running:
            host_monitor.poll_events(timeout_ms=20)
            current_window = get_window_id(time.time())

            
            while last_written_window < current_window - 1:
                last_written_window += 1
                count = write_window_rows(
                    db_conn, agent_id, last_written_window, host_monitor, host_ip
                )
                if count:
                    print(
                        f"[{datetime.now().strftime('%H:%M:%S')}] "
                        f"Window={last_written_window} rows={count}"
                    )
                    NEW_DATA_EVENT.set()
            time.sleep(0.02)

    except Exception as exc:
        print(f"[!] Collector worker gặp lỗi: {exc}")
    finally:
        # Flush completed windows during shutdown without writing the active window twice.
        try:
            host_monitor.poll_events(timeout_ms=0)
            final_window = get_window_id(time.time())
            while last_written_window < final_window - 1:
                last_written_window += 1
                write_window_rows(db_conn, agent_id, last_written_window, host_monitor, host_ip)
        except Exception as exc:
            print(f"[!] Lỗi flush collector: {exc}")
        try:
            db_conn.close()
        except Exception:
            pass
        print("[+] Collector đã dừng và đóng kết nối PostgreSQL.")


# Dash UI
app.layout = html.Div(style={"backgroundColor": "#F4F6F9", "minHeight": "100vh", "fontFamily": "Arial, sans-serif", "display": "flex"}, children=[
    
    # Sidebar
    html.Div(style={"width": "220px", "backgroundColor": "#2C303E", "color": "#A0A5B5", "padding": "20px", "display": "flex", "flexDirection": "column"}, children=[
        html.H2("🌐 IDS/IPS System", style={"color": "#00BCD4", "fontSize": "22px", "fontWeight": "bold", "marginBottom": "30px"}),
        html.Div(
            "🏠 Dashboard", id="nav-dashboard", n_clicks=0, role="button", tabIndex=0,
            style={"backgroundColor": "#1E222D", "color": "#1E88E5", "padding": "10px", "borderRadius": "6px", "fontWeight": "bold", "marginBottom": "10px", "cursor": "pointer"}
        ),
        html.Div(
            children=[
                html.Span("📢 Thông báo"),
                html.Span(
                    id="alerts-unread-badge",
                    children="0",
                    style={
                        "display": "none", "alignItems": "center", "justifyContent": "center",
                        "minWidth": "20px", "height": "20px", "padding": "0 5px",
                        "boxSizing": "border-box", "borderRadius": "10px", "backgroundColor": "#EF4444",
                        "color": "#FFFFFF", "fontSize": "11px", "fontWeight": "bold", "lineHeight": "20px"
                    }
                )
            ],
            id="nav-alerts", n_clicks=0, role="button", tabIndex=0,
            style={"padding": "10px", "borderRadius": "6px", "marginBottom": "10px", "cursor": "pointer", "display": "flex", "alignItems": "center", "justifyContent": "space-between"}
        ),
        html.Div(
            "📡 Cảm biến thu thập", id="nav-sensors", n_clicks=0, role="button", tabIndex=0,
            style={"padding": "10px", "borderRadius": "6px", "marginBottom": "10px", "cursor": "pointer"}
        ),
        html.Div(
            "👤 Tài khoản", id="nav-account", n_clicks=0, role="button", tabIndex=0,
            style={"padding": "10px", "borderRadius": "6px", "marginBottom": "10px", "cursor": "pointer"}
        ),
    ]),

    html.Div(id="dashboard-page", style={"flex": "1", "padding": "20px", "overflowY": "auto"}, children=[
        html.Div(style={"display": "flex", "justifyContent": "space-between", "alignItems": "center", "marginBottom": "20px"}, children=[
            html.H1("Dashboard", style={"fontSize": "20px", "fontWeight": "bold", "color": "#2B2D42", "margin": "0"}),
            html.Span("👤 Admin", style={"fontSize": "14px", "fontWeight": "bold", "color": "#2B2D42"})
        ]),

        # Notification
        html.Div(style={"backgroundColor": "#FFFFFF", "padding": "15px", "borderRadius": "8px", "border": "1px solid #E2E8F0", "marginBottom": "20px"}, children=[
            html.H3("Cửa sổ thông báo", style={"fontSize": "15px", "fontWeight": "bold", "color": "#1E88E5", "marginTop": "0"}),
            html.Pre(id="live-alerts-log", style={"backgroundColor": "#181B20", "color": "#E0E0E0", "padding": "13px", "borderRadius": "6px", "height": "215px", "overflowY": "auto", "fontFamily": "Consolas, monospace", "fontSize": "13px", "margin": "0"})
        ]),

        # Network Traffic Section
        html.Div(style={"backgroundColor": "#FFFFFF", "padding": "15px", "borderRadius": "8px", "border": "1px solid #E2E8F0", "marginBottom": "20px"}, children=[
            html.H3("Network Traffic", style={"fontSize": "14px", "fontWeight": "bold", "color": "#374151", "marginTop": "0"}),
            html.Div(style={"display": "grid", "gridTemplateColumns": "repeat(4, 1fr)", "gap": "10px"}, children=[
                html.Div(style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "border": "1px solid #E2E8F0"}, children=[
                    html.Div("Tổng số gói tin (packets)", style={"fontSize": "11px", "color": "#64748B"}),
                    html.Div(id="kpi-total-packets", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#1E293B"})
                ]),
                html.Div(style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "border": "1px solid #E2E8F0"}, children=[
                    html.Div("Tốc độ truyền tải (packets/s)", style={"fontSize": "11px", "color": "#64748B"}),
                    html.Div(id="kpi-packet-rate", children="0.0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#1E293B"})
                ]),
                html.Div(style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "border": "1px solid #E2E8F0"}, children=[
                    html.Div("Tổng kích thước các gói tin (bytes)", style={"fontSize": "11px", "color": "#64748B"}),
                    html.Div(id="kpi-total-bytes", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#1E293B"})
                ]),
                html.Div(style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "border": "1px solid #E2E8F0"}, children=[
                    html.Div("Thời gian TB giữa 2 gói tin (s)", style={"fontSize": "11px", "color": "#64748B"}),
                    html.Div(id="kpi-byte-rate", children="0.0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#1E293B"})
                ]),
                html.Div(style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "border": "1px solid #E2E8F0"}, children=[
                    html.Div("Tỷ lệ gói tin hai chiều (%)", style={"fontSize": "11px", "color": "#64748B"}),
                    html.Div(id="kpi-two-way", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#1E293B"})
                ]),
                html.Div(style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "border": "1px solid #E2E8F0"}, children=[
                    html.Div("Số gói SYN (packets)", style={"fontSize": "11px", "color": "#64748B"}),
                    html.Div(id="kpi-syn", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#1E293B"})
                ]),
                html.Div(style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "border": "1px solid #E2E8F0"}, children=[
                    html.Div("Số gói RST (packets)", style={"fontSize": "11px", "color": "#64748B"}),
                    html.Div(id="kpi-rst", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#1E293B"})
                ]),
                html.Div(style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "border": "1px solid #E2E8F0"}, children=[
                    html.Div("Số cổng đích", style={"fontSize": "11px", "color": "#64748B"}),
                    html.Div(id="kpi-ports", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#1E293B"})
                ]),
            ])
        ]),

        html.Div(style={"display": "grid", "gridTemplateColumns": "1fr 1fr", "gap": "20px"}, children=[
            html.Div(style={"backgroundColor": "#FFFFFF", "padding": "15px", "borderRadius": "8px", "border": "1px solid #E2E8F0"}, children=[
                html.Div("Trạng thái máy chủ", style={"backgroundColor": "#F8FAFC", "padding": "10px", "borderRadius": "6px", "fontSize": "15px","fontWeight": "bold", "color": "#4CAF50", "marginBottom": "15px"}),
                html.Div(style={"display": "grid", "gridTemplateColumns": "1fr 1fr", "gap": "15px"}, children=[
                    html.Div([
                        html.Div("CPU Usage", style={"fontSize": "12px", "fontWeight": "bold", "color": "#2196F3"}),
                        html.Div(id="server-cpu", children="0 %", style={"fontSize": "22px", "fontWeight": "bold", "color": "#424242", "marginBottom":"10px"}),
                        html.Div(style={"width": "100%", "height": "6px", "backgroundColor": "#E0E0E0", "borderRadius": "3px", "marginBottom": "15px", "overflow": "hidden"}, children=[
                            html.Div(id="cpu-bar", style={"width": "0%", "height": "100%", "backgroundColor": "#2196F3"})
                        ]),
                        html.Div("Thời gian hoạt động", style={"fontSize": "12px", "fontWeight": "bold", "color": "#616161"}),
                        html.Div(id="server-uptime", children="0h 0m", style={"fontSize": "18px", "fontWeight": "bold", "color": "#616161", "marginBottom": "10px"}),
                        html.Div("SMB Auth Fails", style={"fontSize": "12px", "fontWeight": "bold", "color": "#D32F2F", "marginTop": "30px"}),
                        html.Div(id="server-smb-auth-fails", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#D32F2F"})
                    ]),
                    html.Div([
                        html.Div("RAM Usage", style={"fontSize": "12px", "fontWeight": "bold", "color": "#FF9800"}),
                        html.Div(id="server-ram", children="0 %", style={"fontSize": "22px", "fontWeight": "bold", "color": "#424242", "marginBottom":"10px"}),
                        html.Div(style={"width": "100%", "height": "6px", "backgroundColor": "#E0E0E0", "borderRadius": "3px", "marginBottom": "15px", "overflow": "hidden"}, children=[
                            html.Div(id="ram-bar", style={"width": "0%", "height": "100%", "backgroundColor": "#FF9800"})
                        ]),
                        html.Div("SMB Session", style={"fontSize": "12px", "fontWeight": "bold", "color": "#616161"}),
                        html.Div(id="server-smb", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#616161", "marginBottom": "10px"}),
                        html.Div("SMB Process Count", style={"fontSize": "12px", "fontWeight": "bold", "color": "#616161", "marginTop": "30px"}),
                        html.Div(id="server-smb-process-count", children="0", style={"fontSize": "18px", "fontWeight": "bold", "color": "#616161"})
                    ])
                ])
            ]),
            html.Div(style={"backgroundColor": "#FFFFFF", "padding": "15px", "borderRadius": "8px", "border": "1px solid #E2E8F0", "display": "flex", "flexDirection": "column", "minWidth": "0", "overflow": "hidden"}, children=[
                html.Div(style={"display": "flex", "justifyContent": "space-between", "alignItems": "center", "marginBottom": "5px", "flex": "0 0 auto"}, children=[
                    html.Div("Lưu lượng Thao tác tệp", style={"fontSize": "15px", "fontWeight": "bold", "color": "#1E88E5"}),
                    html.A(COLLECTOR_CONFIG["watch_path"], style={"fontSize": "13px", "color": "#94A3B8", "textDecoration": "none", "cursor": "default"})
                ]),
                dcc.Graph(id="fs-operation-chart", config={"displayModeBar": False}, style={"height": "220px", "width": "100%", "flex": "0 0 auto"}),
                html.Div(style={"display": "grid", "gridTemplateColumns": "repeat(3, minmax(0, 1fr))", "gap": "10px", "marginTop": "15px", "flex": "0 0 auto"}, children=[
                    html.Div([html.Div("Entropy AVG", style={"fontSize": "11px", "color": "#64748B"}), html.Div(id="fs-entropy-avg", children="0.0000", style={"fontSize": "16px", "fontWeight": "bold", "color": "#334155", "overflowWrap": "anywhere"})]),
                    html.Div([html.Div("Suspicious EXT Count", style={"fontSize": "11px", "color": "#64748B"}), html.Div(id="fs-suspicious-ext-count", children="0", style={"fontSize": "16px", "fontWeight": "bold", "color": "#D32F2F", "overflowWrap": "anywhere"})]),
                    html.Div([html.Div("Suspicious EXT Ratio", style={"fontSize": "11px", "color": "#64748B"}), html.Div(id="fs-suspicious-ext-ratio", children="0.00%", style={"fontSize": "16px", "fontWeight": "bold", "color": "#D32F2F", "overflowWrap": "anywhere"})])
                ])
            ])
        ])
    ]),

    # Alert Page
    html.Div(
        id="alerts-page",
        style={"flex": "1", "padding": "20px", "overflowY": "auto", "display": "none"},
        children=[
            html.Div(
                style={"display": "flex", "justifyContent": "space-between", "alignItems": "center", "marginBottom": "20px"},
                children=[
                    html.H1("Thông báo an ninh", style={"fontSize": "20px", "fontWeight": "bold", "color": "#2B2D42", "margin": "0"}),
                    html.Span("👤Admin", style={"fontSize": "14px", "fontWeight": "bold", "color": "#2B2D42"})
                ]
            ),
            html.Div(
                style={"backgroundColor": "#FFFFFF", "padding": "18px", "borderRadius": "8px", "border": "1px solid #E2E8F0"},
                children=[
                    html.H3("Danh sách cảnh báo an ninh", style={"fontSize": "16px", "fontWeight": "bold", "color": "#1E88E5", "marginTop": "0", "marginBottom": "18px"}),
                    html.Div(
                        style={"display": "grid", "gridTemplateColumns": "minmax(220px, 1fr) minmax(220px, 1fr) auto", "gap": "12px", "alignItems": "end", "marginBottom": "14px"},
                        children=[
                            html.Div(children=[
                                html.Label("Từ thời gian", htmlFor="alerts-start-datetime", style={"display": "block", "fontSize": "13px", "fontWeight": "bold", "color": "#374151", "marginBottom": "6px"}),
                                dcc.Input(
                                    id="alerts-start-datetime", type="datetime-local", value=None, step=1,
                                    style={"width": "100%", "height": "35px", "boxSizing": "border-box", "padding": "10px", "border": "1px solid #CBD5E1", "borderRadius": "6px", "fontSize": "13px"}
                                )
                            ]),
                            html.Div(children=[
                                html.Label("Đến thời gian", htmlFor="alerts-end-datetime", style={"display": "block", "fontSize": "13px", "fontWeight": "bold", "color": "#374151", "marginBottom": "6px"}),
                                dcc.Input(
                                    id="alerts-end-datetime", type="datetime-local", value=None, step=1,
                                    style={"width": "100%", "height": "35px","boxSizing": "border-box", "padding": "10px", "border": "1px solid #CBD5E1", "borderRadius": "6px", "fontSize": "13px"}
                                )
                            ]),
                            
                            html.Div(children=[
                                    html.Button(
                                        "⤓ Xuất file CSV", id="export-alerts-csv", n_clicks=0,
                                        style={"backgroundColor": "#1E88E5", "color": "white", "border": "none", "borderRadius": "6px", "padding": "11px 16px", "fontWeight": "bold", "cursor": "pointer", "whiteSpace": "nowrap", "width": "100%", "marginBottom": "5px"}
                                    ),
                                    
                                    html.Button(
                                        "Lịch sử chặn IP", id="toggle-blocked-ip-history", n_clicks=0,
                                        style={"backgroundColor": "#DC2626", "color": "white", "border": "none", "borderRadius": "6px", "padding": "11px 16px", "fontWeight": "bold", "cursor": "pointer", "whiteSpace": "nowrap", "width": "100%"}
                                    )
                                ])
                           ]
                    ),
                    html.Div(id="alerts-filter-message", style={"fontSize": "13px", "color": "#64748B", "marginBottom": "10px"}),
                    html.Div(id="alerts-export-status", style={"fontSize": "13px", "color": "#16803D", "marginBottom": "10px"}),
                    html.Div(
                        style={"overflowX": "auto", "border": "1px solid #E2E8F0", "borderRadius": "6px"},
                        children=[
                            html.Table(
                                style={"width": "100%", "borderCollapse": "collapse", "backgroundColor": "white", "fontSize": "13px"},
                                children=[
                                    html.Thead(html.Tr([
                                        html.Th("STT", style={"textAlign": "center", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "width": "70px"}),
                                        html.Th("ALERT_ID", style={"textAlign": "center", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "width": "120px"}),
                                        html.Th("Nội dung", style={"textAlign": "center", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1"}),
                                        html.Th("Mức độ nghiêm trọng", style={"textAlign": "center", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "width": "170px"}),
                                        html.Th("Thời gian", style={"textAlign": "center", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "width": "190px"})
                                    ])),
                                    html.Tbody(id="alerts-table-body", children=[html.Tr(html.Td("Đang tải dữ liệu...", colSpan=4, style={"padding": "16px", "textAlign": "center", "color": "#64748B"}))])
                                ]
                            )
                        ]
                    )
                ]
            ),
            dcc.Interval(id="alerts-table-interval", interval=10000, n_intervals=0),
            dcc.Download(id="alerts-csv-download"),
            dcc.Store(id="blocked-ip-mode", data=False, storage_type="session")
        ]
    ),

    # Sensors info page   
    html.Div(
        id="sensors-page",
        style={"flex": "1", "padding": "20px", "overflowY": "auto", "display": "none"},
        children=[
            html.Div(
                style={"display": "flex", "justifyContent": "space-between", "alignItems": "center", "marginBottom": "20px"},
                children=[
                    html.H1("Cảm biến thu thập", style={"fontSize": "20px", "fontWeight": "bold", "color": "#2B2D42", "margin": "0"}),
                    html.Span("👤Admin", style={"fontSize": "14px", "fontWeight": "bold", "color": "#2B2D42"})
                ]
            ),
            html.Div(
                style={"backgroundColor": "#FFFFFF", "padding": "18px", "borderRadius": "8px", "border": "1px solid #E2E8F0"},
                children=[
                    html.Div(
                        style={"overflowX": "auto", "border": "1px solid #E2E8F0", "borderRadius": "6px"},
                        children=[
                            html.Table(
                                style={"width": "100%", "borderCollapse": "collapse", "backgroundColor": "white", "fontSize": "13px"},
                                children=[
                                    html.Thead(html.Tr([
                                        html.Th("ID", style={"textAlign": "left", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "whiteSpace": "nowrap"}),
                                        html.Th("Tên cảm biến", style={"textAlign": "left", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "whiteSpace": "nowrap"}),
                                        html.Th("Hostname", style={"textAlign": "left", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "whiteSpace": "nowrap"}),
                                        html.Th("Host IP", style={"textAlign": "left", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "whiteSpace": "nowrap"}),
                                        html.Th("Network Interface", style={"textAlign": "left", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "whiteSpace": "nowrap"}),
                                        html.Th("Watch Path", style={"textAlign": "left", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1"}),
                                        html.Th("Status", style={"textAlign": "left", "padding": "12px", "backgroundColor": "#F1F5F9", "color": "#475569", "borderBottom": "1px solid #CBD5E1", "whiteSpace": "nowrap"})
                                    ])),
                                    html.Tbody(
                                        id="sensors-table-body",
                                        children=[html.Tr(html.Td("Đang tải dữ liệu cảm biến...", colSpan=7, style={"padding": "16px", "textAlign": "center", "color": "#64748B"}))]
                                    )
                                ]
                            )
                        ]
                    )
                ]
            ),
            dcc.Interval(id="sensors-table-interval", interval=10000, n_intervals=0)
        ]
    ),
     
    # Account info page
    html.Div(
        id="account-page",
        style={"flex": "1", "padding": "20px", "overflowY": "auto", "display": "none"},
        children=[
            html.Div(
                style={"display": "flex", "justifyContent": "space-between", "alignItems": "center", "marginBottom": "20px"},
                children=[
                    html.H1("Thông tin tài khoản", style={"fontSize": "20px", "fontWeight": "bold", "color": "#2B2D42", "margin": "0"}),
                    html.Span("👤Admin", style={"fontSize": "14px", "fontWeight": "bold", "color": "#2B2D42"})
                ]
            ),
            
            html.Div(
                style={"backgroundColor": "#FFFFFF", "padding": "20px", "borderRadius": "8px", "border": "1px solid #E2E8F0", "maxWidth": "500px"},
                children=[
                    html.Div(style={"marginBottom": "15px"}, children=[
                        html.Label("Tên người dùng", style={"display": "block", "fontSize": "13px", "fontWeight": "bold", "color": "#374151", "marginBottom": "6px"}),
                        dcc.Input(id="acc-username", type="text", readOnly=True, style={"width": "100%", "height": "38px", "boxSizing": "border-box", "padding": "10px", "border": "1px solid #CBD5E1", "borderRadius": "6px", "fontSize": "13px", "backgroundColor": "#F1F5F9", "color": "#475569", "outline": "none"})
                    ]),
                    html.Div(style={"marginBottom": "15px"}, children=[
                        html.Label("Email", style={"display": "block", "fontSize": "13px", "fontWeight": "bold", "color": "#374151", "marginBottom": "6px"}),
                        dcc.Input(id="acc-email", type="text", readOnly=True, style={"width": "100%", "height": "38px", "boxSizing": "border-box", "padding": "10px", "border": "1px solid #CBD5E1", "borderRadius": "6px", "fontSize": "13px", "backgroundColor": "#F1F5F9", "color": "#475569", "outline": "none"})
                    ]),
                    html.Div(style={"marginBottom": "15px"}, children=[
                        html.Label("Vai trò", style={"display": "block", "fontSize": "13px", "fontWeight": "bold", "color": "#374151", "marginBottom": "6px"}),
                        dcc.Input(id="acc-role", type="text", readOnly=True, style={"width": "100%", "height": "38px", "boxSizing": "border-box", "padding": "10px", "border": "1px solid #CBD5E1", "borderRadius": "6px", "fontSize": "13px", "backgroundColor": "#F1F5F9", "color": "#475569", "outline": "none"})
                    ]),
                    html.Div(style={"marginBottom": "5px"}, children=[
                        html.Label("Trạng thái", style={"display": "block", "fontSize": "13px", "fontWeight": "bold", "color": "#374151", "marginBottom": "6px"}),
                        
                        html.Div(
                            style={"width": "100%", "height": "38px", "boxSizing": "border-box", "padding": "0 10px", "border": "1px solid #CBD5E1", "borderRadius": "6px", "backgroundColor": "#F1F5F9", "display": "flex", "alignItems": "center"},
                            children=[
                                html.Div(id="acc-status-badge", children="Đang tải...", style={"display": "none"})
                            ]
                        )
                    ]),
                ]
            )
        ]
    ),
    
    dcc.Store(id="alert-unread-count", data=0, storage_type="session"),
    dcc.Store(id="last-alert-id", data=None, storage_type="session"),
    dcc.Interval(id="alerts-counter-interval", interval=5100, n_intervals=0),
    dcc.Interval(id='interval-component', interval=5100, n_intervals=0)
])

# Navigation and Callbacks

@app.callback(
    Output("dashboard-page", "style"),
    Output("alerts-page", "style"),
    Output("sensors-page", "style"),
    Output("account-page", "style"),
    Output("nav-dashboard", "style"),
    Output("nav-alerts", "style"),
    Output("nav-sensors", "style"),
    Output("nav-account", "style"),
    Input("nav-dashboard", "n_clicks"),
    Input("nav-alerts", "n_clicks"),
    Input("nav-sensors", "n_clicks"),
    Input("nav-account", "n_clicks"),
)
def navigate_pages(dashboard_clicks, alerts_clicks, sensors_clicks, account_clicks):
    triggered_id = dash.callback_context.triggered[0]["prop_id"].split(".")[0] if dash.callback_context.triggered else "nav-dashboard"
    active_page = triggered_id if triggered_id in {"nav-dashboard", "nav-alerts", "nav-sensors", "nav-account"} else "nav-dashboard"

    dashboard_style = {
        "flex": "1", "padding": "20px", "overflowY": "auto",
        "display": "block" if active_page == "nav-dashboard" else "none"
    }
    alerts_style = {
        "flex": "1", "padding": "20px", "overflowY": "auto",
        "display": "block" if active_page == "nav-alerts" else "none"
    }
    sensors_style = {
        "flex": "1", "padding": "20px", "overflowY": "auto",
        "display": "block" if active_page == "nav-sensors" else "none"
    }
    account_style = {
        "flex": "1", "padding": "20px", "overflowY": "auto",
        "display": "block" if active_page == "nav-account" else "none"
    }

    def nav_style(is_active, flex_row=False):
        style = {
            "backgroundColor": "#1E222D" if is_active else "transparent",
            "color": "#1E88E5" if is_active else "#A0A5B5",
            "padding": "10px", "borderRadius": "6px",
            "fontWeight": "bold" if is_active else "normal",
            "marginBottom": "10px", "cursor": "pointer"
        }
        if flex_row:
            style.update({"display": "flex", "alignItems": "center", "justifyContent": "space-between"})
        return style

    return (
        dashboard_style, alerts_style, sensors_style, account_style,
        nav_style(active_page == "nav-dashboard"),
        nav_style(active_page == "nav-alerts", flex_row=True),
        nav_style(active_page == "nav-sensors"),
        nav_style(active_page == "nav-account"),
    )


@app.callback(
    Output("alerts-unread-badge", "children"),
    Output("alerts-unread-badge", "style"),  
    Input("alert-unread-count", "data"),
)
def render_alert_unread_badge(unread_count):
    count = max(0, int(unread_count or 0))
    badge_style = {
        "display": "inline-flex" if count else "none",
        "alignItems": "center", "justifyContent": "center",
        "minWidth": "20px", "height": "20px", "padding": "0 5px",
        "boxSizing": "border-box", "borderRadius": "10px", "backgroundColor": "#EF4444",
        "color": "#FFFFFF", "fontSize": "11px", "fontWeight": "bold", "lineHeight": "20px"
    }
    return (str(count) if count <= 99 else "99+"), badge_style


@app.callback(
    Output("alert-unread-count", "data"),
    Output("last-alert-id", "data"),
    Input("alerts-counter-interval", "n_intervals"),
    Input("nav-alerts", "n_clicks"),
    State("alert-unread-count", "data"),
    State("last-alert-id", "data"),
)
def update_unread_alert_count(_n_intervals, _alerts_clicks, unread_count, last_alert_id):
    triggered_ids = {
        item.get("prop_id", "").split(".")[0]
        for item in (dash.callback_context.triggered or [])
        if item.get("prop_id") and item.get("prop_id") != "."
    }
    unread_count = max(0, int(unread_count or 0))

    try:
        conn = psycopg2.connect(**DB_CONFIG)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT MAX(alert_id) FROM alerts")
                row = cur.fetchone()
                latest_alert_id = row[0] if row else None


                if last_alert_id is None:
                    return 0, latest_alert_id

                
                if "nav-alerts" in triggered_ids:
                    return 0, latest_alert_id

                if latest_alert_id is None:
                    return unread_count, last_alert_id

                if int(latest_alert_id) <= int(last_alert_id):
                    return unread_count, last_alert_id

                cur.execute(
                    "SELECT COUNT(*), MAX(alert_id) FROM alerts WHERE alert_id > %s",
                    (last_alert_id,),
                )
                new_row = cur.fetchone()
                new_count = int(new_row[0] or 0) if new_row else 0
                new_max_id = new_row[1] if new_row and new_row[1] is not None else latest_alert_id
                return unread_count + new_count, new_max_id
        finally:
            conn.close()
    except Exception as exc:
        print(f"[!] Không thể cập nhật bộ đếm cảnh báo mới: {exc}")
        return unread_count, last_alert_id


@app.callback(
    Output("sensors-table-body", "children"),
    Input("sensors-table-interval", "n_intervals"),
)
def update_sensors_table(_n_intervals):
   
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        try:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT agent_id, agent_name, hostname, host_ip,
                           interface_name, watch_path, status
                    FROM ids_agents
                    ORDER BY agent_id ASC
                """)
                records = cur.fetchall()
        finally:
            conn.close()

        if not records:
            return [html.Tr(html.Td(
                "Chưa có cảm biến nào trong bảng ids_agents.", colSpan=7,
                style={"padding": "16px", "textAlign": "center", "color": "#64748B"}
            ))]

        rows = []
        for record in records:
            agent_id, agent_name, hostname, host_ip, interface_name, watch_path, status = record
            values = (agent_id, agent_name, hostname, host_ip, interface_name, watch_path, status)
            cells = []
            for index, value in enumerate(values):
                display_value = "" if value is None else str(value)
                cell_style = {
                    "padding": "12px", "borderBottom": "1px solid #E2E8F0",
                    "verticalAlign": "top", "overflowWrap": "anywhere"
                }
                if index in (0, 3, 4, 6):
                    cell_style["whiteSpace"] = "nowrap"
                if index == 6:
                    normalized_status = display_value.strip().lower()
                    if normalized_status in {"active", "online", "running", "enabled", "true", "1", "hoạt động", "đang hoạt động"}:
                        cell_style.update({"color": "#15803D", "fontWeight": "bold"})
                    elif normalized_status in {"inactive", "offline", "stopped", "disabled", "false", "0", "không hoạt động", "ngừng hoạt động"}:
                        cell_style.update({"color": "#DC2626", "fontWeight": "bold"})
                cells.append(html.Td(display_value, style=cell_style))
            rows.append(html.Tr(cells))
        return rows
    except Exception as exc:
        print(f"[!] Không thể tải danh sách ids_agents: {exc}")
        return [html.Tr(html.Td(
            f"Không thể tải dữ liệu cảm biến: {exc}", colSpan=7,
            style={"padding": "16px", "textAlign": "center", "color": "#DC2626"}
        ))]


def _parse_alert_datetime(value):
    """Parse the ISO value returned by an HTML datetime-local input."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Định dạng thời gian không hợp lệ.") from exc


def _fetch_alert_records(start_value=None, end_value=None, is_blocked_mode=False):
    
    start_dt = _parse_alert_datetime(start_value)
    end_dt = _parse_alert_datetime(end_value)
    if start_dt and end_dt and start_dt > end_dt:
        raise ValueError("Thời gian bắt đầu phải nhỏ hơn hoặc bằng thời gian kết thúc.")

    query = "SELECT alert_id, title, severity, created_at FROM alerts"
    where_parts = []
    params = []
    if start_dt is not None:
        where_parts.append("created_at >= %s")
        params.append(start_dt)
    if end_dt is not None:
        where_parts.append("created_at <= %s")
        params.append(end_dt)
        
    if is_blocked_mode:
        where_parts.append("title LIKE %s")
        params.append('%[ALERT]%')
        where_parts.append("severity != %s")
        params.append('INFO')
        
    if where_parts:
        query += " WHERE " + " AND ".join(where_parts)
    query += " ORDER BY created_at DESC, alert_id DESC LIMIT 35"

    conn = psycopg2.connect(**DB_CONFIG)
    try:
        with conn.cursor() as cur:
            cur.execute(query, tuple(params))
            return cur.fetchall()
    finally:
        conn.close()


def _format_alert_timestamp(value):
    if value is None:
        return ""
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


@app.callback(
    Output("alerts-table-body", "children"),
    Output("alerts-filter-message", "children"),
    Output("blocked-ip-mode", "data"),
    Output("toggle-blocked-ip-history", "children"),
    Input("alerts-start-datetime", "value"),
    Input("alerts-end-datetime", "value"),
    Input("alerts-table-interval", "n_intervals"),
    Input("toggle-blocked-ip-history", "n_clicks"),
    State("blocked-ip-mode", "data"),
)
def update_alerts_table(start_value, end_value, _n_intervals, toggle_clicks, current_mode):
    
    ctx = dash.callback_context
    triggered_id = ctx.triggered[0]['prop_id'].split('.')[0] if ctx.triggered else None

    
    if triggered_id == "toggle-blocked-ip-history":
        is_blocked_mode = not current_mode
    else:
        
        is_blocked_mode = current_mode or False

    button_label = "Quay lại Bảng Cảnh báo" if is_blocked_mode else "Lịch sử chặn IP"

    try:
        
        records = _fetch_alert_records(start_value, end_value, is_blocked_mode=is_blocked_mode)
        
        if not records:
            empty_msg = "Không có lịch sử chặn IP nào." if is_blocked_mode else "Không có cảnh báo trong khoảng thời gian đã chọn."
            return [html.Tr(html.Td(empty_msg, colSpan=5, style={"padding": "16px", "textAlign": "center", "color": "#64748B"}))], f"Tổng số bản ghi: 0", is_blocked_mode, button_label

        rows = []
        for index, (alert_id, title, severity, created_at) in enumerate(records, start=1):
            is_alert = "[ALERT]" in str(title or "").upper()
            row_style = {"backgroundColor": "#FFF7F7" if is_alert and index % 2 else ("#FFFFFF" if index % 2 else "#F8FAFC")}
            cell_style = {"padding": "12px", "borderBottom": "1px solid #E2E8F0", "verticalAlign": "top", "whiteSpace": "pre-wrap", "overflowWrap": "anywhere"}
            
            
            sev_upper = str(severity or "UNKNOWN").upper()
            if sev_upper == "INFO":
                sev_color, sev_bg = "#2563EB", "#DBEAFE"  
            elif sev_upper == "CRITICAL":
                sev_color, sev_bg = "#9333EA", "#F3E8FF"  
            elif sev_upper == "HIGH":
                sev_color, sev_bg = "#DC2626", "#FEE2E2" 
            elif sev_upper == "MEDIUM":
                sev_color, sev_bg = "#EA580C", "#FFEDD5"  
            elif sev_upper == "LOW":
                sev_color, sev_bg = "#CA8A04", "#FEF9C3" 
            else:
                sev_color, sev_bg = "#6B7280", "#F3F4F6"  
            
            severity_badge = html.Div(
                sev_upper,
                style={
                    "color": sev_color,
                    "backgroundColor": sev_bg,
                    "border": f"1.5px solid {sev_color}",
                    "borderRadius": "12px",
                    "padding": "2px 10px",
                    "fontWeight": "bold",
                    "display": "inline-block",
                    "fontSize": "11px",
                    "textAlign": "center"
                }
            )
                
            rows.append(html.Tr([
                html.Td(str(index), style={**cell_style, "width": "70px", "textAlign": "center", "color": "#475569"}),
                html.Td(str(alert_id if alert_id is not None else ""), style={**cell_style, "width": "120px", "textAlign": "center", "fontWeight": "bold"}),
                html.Td(str(title or ""), style={**cell_style, "color": "#DC2626" if is_alert else "#1F2937", "fontWeight": "bold" if is_alert else "normal"}),
                html.Td(severity_badge, style={**cell_style, "width": "170px", "textAlign": "center", "verticalAlign": "middle"}),
                html.Td(_format_alert_timestamp(created_at), style={**cell_style, "width": "190px", "textAlign": "center", "whiteSpace": "nowrap", "color": "#475569"}),
            ], style=row_style))
            
        msg_prefix = "Lịch sử chặn IP: " if is_blocked_mode else "Tổng số cảnh báo: "
        return rows, f"{msg_prefix}{len(records)}", is_blocked_mode, button_label
        
    except ValueError as exc:
        message = str(exc)
        return [html.Tr(html.Td(message, colSpan=5, style={"padding": "16px", "textAlign": "center", "color": "#DC2626"}))], message, is_blocked_mode, button_label
    except Exception as exc:
        message = f"Không thể tải cảnh báo từ PostgreSQL: {exc}"
        return [html.Tr(html.Td(message, colSpan=5, style={"padding": "16px", "textAlign": "center", "color": "#DC2626"}))], message, is_blocked_mode, button_label


@app.callback(
    Output("alerts-csv-download", "data"),
    Output("alerts-export-status", "children"),
    Input("export-alerts-csv", "n_clicks"),
    State("alerts-start-datetime", "value"),
    State("alerts-end-datetime", "value"),
    prevent_initial_call=True,
)
def export_alerts_csv(n_clicks, start_value, end_value):
    if not n_clicks:
        raise PreventUpdate
    try:
        records = _fetch_alert_records(start_value, end_value)
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["STT", "ALERT_ID", "Nội dung", "Mức độ nghiêm trọng", "Thời gian"])
        for index, (alert_id, title, severity, created_at) in enumerate(records, start=1):
            writer.writerow([index, alert_id if alert_id is not None else "", title or "", _format_alert_timestamp(created_at)])
        csv_content = "﻿" + output.getvalue()  
        filename = f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        return dcc.send_string(csv_content, filename=filename), f"Đã xuất {len(records)} bản ghi ra CSV."
    except Exception as exc:
        return None, f"Không thể xuất CSV: {exc}"

@app.callback(
    Output("acc-username", "value"),
    Output("acc-email", "value"),
    Output("acc-role", "value"),
    Output("acc-status-badge", "children"),
    Output("acc-status-badge", "style"),
    Input("nav-account", "n_clicks")
)
def fetch_account_info(n_clicks):
    username, email, role, status = "N/A", "N/A", "N/A", "N/A"
    
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        try:
            with conn.cursor() as cur:
                
                cur.execute("SELECT username, email, role, status FROM users WHERE user_id = 3")
                row = cur.fetchone()
                if row:
                    username, email, role, status = row
        finally:
            conn.close()
    except Exception as exc:
        print(f"[!] Lỗi khi lấy thông tin tài khoản: {exc}")
    
    status_str = str(status or "UNKNOWN")
    sev_upper = status_str.upper()
    
    if sev_upper in ["ACTIVE", "ONLINE", "HOẠT ĐỘNG"]:
        sev_color, sev_bg = "#15803D", "#DCFCE7" 
    elif sev_upper in ["INACTIVE", "OFFLINE", "KHÓA"]:
        sev_color, sev_bg = "#DC2626", "#FEE2E2"
    else:
        sev_color, sev_bg = "#6B7280", "#F3F4F6" 

    badge_style = {
        "color": sev_color,
        "backgroundColor": sev_bg,
        "border": f"1.5px solid {sev_color}",
        "borderRadius": "12px",
        "padding": "2px 10px",
        "fontWeight": "bold",
        "display": "inline-block",
        "fontSize": "11px",
        "textAlign": "center"
    }
    
    return username, email, role, status_str, badge_style

@app.callback(
    [
        Output('kpi-total-packets', 'children'), Output('kpi-packet-rate', 'children'),
        Output('kpi-total-bytes', 'children'), Output('kpi-byte-rate', 'children'),
        Output('kpi-two-way', 'children'), Output('kpi-syn', 'children'),
        Output('kpi-rst', 'children'), Output('kpi-ports', 'children'),
        Output('server-cpu', 'children'), Output('server-ram', 'children'),
        Output('server-uptime', 'children'), Output('server-smb', 'children'),
        Output('server-smb-auth-fails', 'children'), Output('server-smb-process-count', 'children'),
        Output('fs-operation-chart', 'figure'), Output('fs-entropy-avg', 'children'),
        Output('fs-suspicious-ext-count', 'children'), Output('fs-suspicious-ext-ratio', 'children'),
        Output('live-alerts-log', 'children'), Output('cpu-bar', 'style'), Output('ram-bar', 'style')
    ],
    Input('interval-component', 'n_intervals')
)
def update_dashboard_data(n):
    empty_metrics = ("0", "0.0", "0", "0.0000", "0", "0", "0", "0", "0 %", "0 %", "0h 0m", "0", "0", "0")
    empty_fig = go.Figure()
    empty_fig.update_layout(margin={"t": 10, "b": 10, "l": 10, "r": 10}, paper_bgcolor="white", plot_bgcolor="white")
    empty_logs = "Đang khởi tạo kết nối CSDL và chờ dữ liệu mạng..."
    empty_cpu_style = {"width": "0%", "height": "100%", "backgroundColor": "#2196F3"}
    empty_ram_style = {"width": "0%", "height": "100%", "backgroundColor": "#FF9800"}

    try:
        conn = psycopg2.connect(**DB_CONFIG)
        cur = conn.cursor()

        cur.execute("""
            SELECT SUM(total_packets), SUM(total_bytes), AVG(mean_iat_sec), AVG(fwd_bwd_packet_ratio),
                   SUM(syn_count), SUM(rst_count), SUM(unique_dst_ports),
                   AVG(host_cpu_percent), AVG(host_memory_percent), MAX(host_smb_active_sessions),
                   SUM(net_smb_auth_fails), MAX(host_smb_process_count),
                   AVG(packet_rate)
            FROM agent_records WHERE window_id = (SELECT MAX(window_id) FROM agent_records)
        """)
        m_row = cur.fetchone()
        if not m_row or m_row[0] is None:
            cur.close(); conn.close()
            return (*empty_metrics, empty_fig, "0.0000", "0", "0.00%", empty_logs, empty_cpu_style, empty_ram_style)
            
        cpu_val = int(m_row[7])
        ram_val = int(m_row[8])

        tot_p, tot_b, b_rate, two_way, syn, rst, ports, cpu, ram, smb, smb_auth_fails, smb_process_count, p_rate = (
            f"{int(m_row[0] or 0):,}", f"{int(m_row[1] or 0):,}", f"{float(m_row[2] or 0):.4f}", f"{float(m_row[3] or 0):.2f}",
            f"{int(m_row[4] or 0):,}", f"{int(m_row[5] or 0):,}", f"{int(m_row[6] or 0):,}",
            f"{int(m_row[7] or 0):.1f} %", f"{int(m_row[8] or 0):.1f} %", str(int(m_row[9] or 0)),
            f"{int(m_row[10] or 0):,}", str(int(m_row[11] or 0)), f"{float(m_row[12] or 0):.2f}"
        )
        
        cpu_style = {"width": f"{cpu_val}%", "height": "100%", "backgroundColor": "#2196F3", "transition": "width 0.8s ease"}
        ram_style = {"width": f"{ram_val}%", "height": "100%", "backgroundColor": "#FF9800", "transition": "width 0.8s ease"}
        uptime_s = time.time() - psutil.boot_time()
        h, rem = divmod(int(uptime_s), 3600)
        m, _ = divmod(rem, 60)
        uptime = f"{h}h {m}m"

        cur.execute("""
            SELECT MAX(timestamp_utc) as ts, MAX(fs_read_count), MAX(fs_created_count),
                   MAX(fs_modified_count), MAX(fs_deleted_count), MAX(fs_moved_count),
                   AVG(net_entropy_avg), MAX(fs_suspicious_ext_count),
                   MAX(fs_total_operations)
            FROM agent_records GROUP BY window_id ORDER BY window_id DESC LIMIT 9
        """)
        fs_rows = cur.fetchall()
        fig = go.Figure()
        if fs_rows:
            fs_rows.reverse()
            x_l = [r[0].strftime("%H:%M:%S") if isinstance(r[0], datetime) else str(r[0])[11:19] for r in fs_rows]
            fig.add_trace(go.Bar(x=x_l, y=[r[1] or 0 for r in fs_rows], name='Mở/Đọc', marker_color='#B0BEC5'))
            fig.add_trace(go.Bar(x=x_l, y=[r[2] or 0 for r in fs_rows], name='Tạo', marker_color='#4CAF50'))
            fig.add_trace(go.Bar(x=x_l, y=[r[3] or 0 for r in fs_rows], name='Sửa đổi', marker_color='#FB8C00'))
            fig.add_trace(go.Bar(x=x_l, y=[r[4] or 0 for r in fs_rows], name='Xóa', marker_color='#E53935'))
            fig.add_trace(go.Bar(x=x_l, y=[r[5] or 0 for r in fs_rows], name='Chuyển', marker_color='#8E24AA'))
            fig.update_layout(barmode='stack', autosize=True, margin={"t": 28, "b": 38, "l": 35, "r": 12}, paper_bgcolor="white", plot_bgcolor="white", legend={"orientation": "h", "y": 1.12, "x": 0.5, "xanchor": "center", "font": {"size": 9}}, xaxis={"tickfont": {"size": 9}}, yaxis={"tickfont": {"size": 9}})

        
        cur.execute("""
            SELECT AVG(net_entropy_avg), MAX(fs_suspicious_ext_count),
                   MAX(fs_total_operations)
            FROM agent_records
            WHERE window_id = (SELECT MAX(window_id) FROM agent_records)
        """)
        fs_metric_row = cur.fetchone() or (0, 0, 0)
        entropy_avg = f"{float(fs_metric_row[0] or 0):.4f}"
        suspicious_ext_count = int(fs_metric_row[1] or 0)
        total_file_ops = int(fs_metric_row[2] or 0)
        suspicious_ext_ratio = (
            f"{(suspicious_ext_count / total_file_ops) * 100:.2f}%"
            if total_file_ops > 0 else "0.00%"
        )

        cur.execute("SELECT created_at, title FROM alerts ORDER BY created_at DESC LIMIT 15")
        alert_rows = cur.fetchall()
        logs_content = []
        if alert_rows:
            for r in alert_rows:
               
                time_str = r[0].strftime('[%H:%M:%S] - ') if hasattr(r[0], 'strftime') else f"[{str(r[0])[11:19]}] - "
                line_text = f"{time_str}{r[1]}"
                
                is_alert = "[ALERT]" in line_text.upper()
                
                
                logs_content.append(
                    html.Div(
                        line_text,
                        style={
                            "color": "#FF4D4F" if is_alert else "#FFFFFFF", 
                            "fontWeight": "bold" if is_alert else "normal",
                            "whiteSpace": "pre-wrap",
                            "paddingBottom": "4px" 
                        }
                    )
                )
        else:
            logs_content = html.Div("Chưa ghi nhận cảnh báo nào.", style={"color": "#E0E0E0"})

        cur.close(); conn.close()
        return (tot_p, p_rate, tot_b, b_rate, two_way, syn, rst, ports, cpu, ram, uptime, smb,
                smb_auth_fails, smb_process_count, fig, entropy_avg, f"{suspicious_ext_count:,}",
                suspicious_ext_ratio, logs_content, cpu_style, ram_style)
    except Exception as e:
        return (*empty_metrics, empty_fig, "0.0000", "0", "0.00%", f"Lỗi kết nối CSDL: {str(e)}", empty_cpu_style, empty_ram_style)

def run_ai_background():
    print("[+] Running...")
    while True:
        try:
            event_triggered = NEW_DATA_EVENT.wait(timeout=10.0)
            
            if event_triggered:
                NEW_DATA_EVENT.clear()
                process_detection_batch(pkl_model_path=MODEL_PATH, batch_size=2000)
        except Exception as exc:
            print(f"[!] AI detection worker error: {exc}")
        time.sleep(2)

if __name__ == '__main__':
    collector_thread = threading.Thread(target=run_data_collector_background, daemon=True)
    collector_thread.start()

    ai_thread = threading.Thread(target=run_ai_background, daemon=True)
    ai_thread.start()

    print("[+] Running...")
    app.run(debug=False, host='0.0.0.0', port=8050)


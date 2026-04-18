import subprocess
import re
import sqlite3
import datetime
import time
import os
from collections import defaultdict

DB = "/home/iotlab/iot-lab/logs/threats.db"

def init_db():
    conn = sqlite3.connect(DB)
    conn.execute('''CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        attack_type TEXT,
        severity TEXT,
        pkt_count INTEGER
    )''')
    conn.commit()
    conn.close()

def log_alert(src, dst, attack, severity, count):
    conn = sqlite3.connect(DB)
    ts = datetime.datetime.now().isoformat()
    conn.execute("INSERT INTO alerts VALUES (NULL,?,?,?,?,?,?)",
                 (ts, src, dst, attack, severity, count))
    conn.commit()
    conn.close()
    print(f"[ALERT] {ts} | {attack} | {severity} | src={src} | pkts={count}")

def monitor():
    init_db()
    print("[DETECTOR] IoT Threat Detector started on tun0")
    print("[DETECTOR] Watching for: CoAP Flood, Replay, Port Scan\n")

    packet_counts = defaultdict(int)
    payload_seen = defaultdict(int)
    port_scan = defaultdict(set)
    threshold_flood = 20
    threshold_replay = 15
    window = 5

    proc = subprocess.Popen(
        ["sudo", "tcpdump", "-i", "tun0", "-n", "-l", "-x", "udp"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )

    start = time.time()

    for line in proc.stdout:
        # extract src and dst
        match = re.search(r'IP6 (\S+)\.\d+ > (\S+)\.(\d+)', line)
        if match:
            src = match.group(1)
            dst = match.group(2)
            dport = int(match.group(3))
            packet_counts[src] += 1
            port_scan[src].add(dport)

        # extract payload for replay detection
        if re.match(r'\s+0x0000:', line):
            payload = line.strip()
            payload_seen[payload] += 1

        if time.time() - start >= window:
            for src, count in packet_counts.items():
                if count >= threshold_flood:
                    log_alert(src, "fd00::202:2:2:2", "CoAP_FLOOD", "HIGH", count)
                elif count >= 5:
                    print(f"[NORMAL] {src} → {count} pkts/{window}s")

            for payload, count in payload_seen.items():
                if count >= threshold_replay:
                    log_alert("fd00::34", "fd00::202:2:2:2", "REPLAY_ATTACK", "MED", count)

            for src, ports in port_scan.items():
                if len(ports) >= 5:
                    log_alert(src, "fd00::202:2:2:2", "PORT_SCAN", "MED", len(ports))

            packet_counts.clear()
            payload_seen.clear()
            port_scan.clear()
            start = time.time()

if __name__ == "__main__":
    monitor()

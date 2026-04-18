import subprocess
import re
import sqlite3
import datetime
import time
import os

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
    print("[DETECTOR] Starting IoT threat detector on tun0...")
    print("[DETECTOR] Monitoring for attacks...\n")
    
    packet_counts = {}
    threshold = 20
    window = 5

    proc = subprocess.Popen(
        ["sudo", "tcpdump", "-i", "tun0", "-n", "-l", "udp"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
    )

    start = time.time()
    
    for line in proc.stdout:
        match = re.search(r'(\S+)\.\d+ > (\S+)\.\d+', line)
        if match:
            src = match.group(1)
            dst = match.group(2)
            packet_counts[src] = packet_counts.get(src, 0) + 1

        if time.time() - start >= window:
            for src, count in packet_counts.items():
                if count >= threshold:
                    log_alert(src, "fd00::202:2:2:2", "CoAP_FLOOD", "HIGH", count)
                else:
                    print(f"[NORMAL] {src} → {count} pkts/{window}s")
            packet_counts = {}
            start = time.time()

if __name__ == "__main__":
    monitor()

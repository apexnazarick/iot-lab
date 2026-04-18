import sqlite3
import datetime
import os

DB_PATH = os.path.expanduser("~/iot-lab/logs/threats.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        msg_type TEXT,
        uri TEXT,
        payload TEXT,
        size INTEGER,
        dtls INTEGER DEFAULT 0,
        alert TEXT DEFAULT NULL
    )''')
    conn.commit()
    conn.close()

def log_event(src_ip, dst_ip, msg_type, uri, payload, size, dtls=0, alert=None):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''INSERT INTO events 
        (timestamp, src_ip, dst_ip, msg_type, uri, payload, size, dtls, alert)
        VALUES (?,?,?,?,?,?,?,?,?)''',
        (datetime.datetime.now().isoformat(), src_ip, dst_ip, msg_type, uri, payload, size, dtls, alert))
    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
    print("Database initialised at", DB_PATH)

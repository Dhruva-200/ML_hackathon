from flask import Flask, render_template, jsonify, request
from scapy.all import sniff
from collections import defaultdict, deque
import threading
import time
import os
import random
from datetime import datetime

# ML imports
from sklearn.ensemble import RandomForestClassifier
import numpy as np

app = Flask(__name__)

INTERFACE = "lo"          # Change to "eth0" or your NIC for real testing

# ------------------------- DATA STRUCTURES -------------------------
ip_activity = defaultdict(lambda: {
    "ports": set(),
    "count": 0,
    "first_seen": time.time(),
    "last_seen": time.time()
})

blocked_ips = set()
alerts = []                     # list of alert strings
packet_timestamps = deque()     # store timestamp of each packet (for rate calc)
packet_rate_history = deque(maxlen=30)  # last 30 PPS values

# ------------------------- ML MODEL (placeholder) -------------------------
def generate_data():
    X, y = [], []
    # normal
    for _ in range(100):
        X.append([random.randint(1,5), random.randint(5,30), random.uniform(5,20)])
        y.append(0)
    # attack
    for _ in range(100):
        X.append([random.randint(10,50), random.randint(50,200), random.uniform(0,5)])
        y.append(1)
    return np.array(X), np.array(y)

X, y = generate_data()
model = RandomForestClassifier()
model.fit(X, y)

def extract_features(data):
    return [
        len(data["ports"]),
        data["count"],
        time.time() - data["first_seen"]
    ]

def detect_attack(ip):
    data = ip_activity[ip]
    features = extract_features(data)
    pred = model.predict([features])[0]
    if pred == 1:
        msg = f"{datetime.now().strftime('%H:%M:%S')} 🚨 ML Attack detected: {ip}"
        if ip not in blocked_ips:
            alerts.insert(0, msg)       # newest first
        return True
    return False

# ------------------------- BLOCK (iptables) -------------------------
def block_ip(ip):
    if ip not in blocked_ips:
        blocked_ips.add(ip)
        os.system(f"iptables -A INPUT -s {ip} -j DROP")
        print(f"[BLOCKED] {ip}")

def unblock_ip(ip):
    if ip in blocked_ips:
        blocked_ips.discard(ip)
        os.system(f"iptables -D INPUT -s {ip} -j DROP")
        print(f"[UNBLOCKED] {ip}")

# ------------------------- PACKET HANDLER -------------------------
def packet_handler(packet):
    if packet.haslayer("IP") and packet.haslayer("TCP"):
        ip = packet["IP"].src
        port = packet["TCP"].dport

        # record packet timestamp for rate graph
        packet_timestamps.append(time.time())

        data = ip_activity[ip]
        if port not in data["ports"]:
            data["ports"].add(port)
        data["count"] += 1
        data["last_seen"] = time.time()

        # ML detection & block
        if detect_attack(ip):
            block_ip(ip)

# ------------------------- SNIFFING THREAD -------------------------
def start_sniffing():
    sniff(prn=packet_handler, store=0, filter="tcp", iface=INTERFACE)

# ------------------------- PACKET RATE CALCULATION (runs every 2 sec) -------------------------
def update_packet_rate():
    while True:
        now = time.time()
        # count packets in last 1 second
        cutoff = now - 1.0
        while packet_timestamps and packet_timestamps[0] < cutoff:
            packet_timestamps.popleft()
        pps = len(packet_timestamps)
        packet_rate_history.append(pps)
        time.sleep(2)   # update every 2 seconds

# ------------------------- API ENDPOINTS -------------------------
@app.route("/api/stats")
def api_stats():
    total_ips = len(ip_activity)
    total_blocked = len(blocked_ips)

    # compute threat index (0-100) based on recent packet rate
    if packet_rate_history:
        recent_rate = sum(packet_rate_history) / len(packet_rate_history)
        threat_index = min(99, int(recent_rate * 3))   # e.g., 33 pps = 99
    else:
        threat_index = 10

    # return only last 15 alerts and 15 blocked for performance
    return jsonify({
        "total_ips": total_ips,
        "total_blocked": total_blocked,
        "threat_index": threat_index,
        "alerts": alerts[:15],
        "blocked_ips": list(blocked_ips)[:15],
        "packet_rate_history": list(packet_rate_history)
    })

@app.route("/api/reset", methods=["POST"])
def reset_dashboard():
    global ip_activity, alerts, blocked_ips, packet_timestamps, packet_rate_history
    # clear internal data
    ip_activity.clear()
    alerts.clear()
    # remove all iptables rules for blocked IPs
    for ip in list(blocked_ips):
        os.system(f"iptables -D INPUT -s {ip} -j DROP")
    blocked_ips.clear()
    packet_timestamps.clear()
    packet_rate_history.clear()
    return jsonify({"status": "ok"})

@app.route("/")
def home():
    return render_template("index.html")

# ------------------------- RUN SERVER -------------------------
if __name__ == "__main__":
    # start sniffing in daemon thread
    sniff_thread = threading.Thread(target=start_sniffing, daemon=True)
    sniff_thread.start()

    # start packet rate updater
    rate_thread = threading.Thread(target=update_packet_rate, daemon=True)
    rate_thread.start()

    app.run(host="0.0.0.0", port=5000, debug=False)
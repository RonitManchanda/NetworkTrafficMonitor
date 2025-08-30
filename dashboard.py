import os
import queue
import threading
import time
from datetime import datetime, timedelta
import plotly.graph_objects as go

import pandas as pd
import yaml
from flask import Flask, send_file
from dash import Dash, dcc, html, dash_table, Input, Output
import plotly.express as px

from capture import PacketProducer, load_blacklist, is_blacklisted


with open("config.yaml", "r") as f:
    CFG = yaml.safe_load(f)

HOST = CFG.get("host", "127.0.0.1")
PORT = int(CFG.get("port", 8050))
IFACE = CFG.get("iface")
BPF = CFG.get("bpf_filter")
SAMPLING = int(CFG.get("sampling", 1))

RETENTION_MIN = int(CFG.get("retention_minutes", 10))
UPDATE_MS = int(CFG.get("update_interval_ms", 1000))

PCAP_PATH = CFG.get("pcap_path", "./captures/live_capture.pcap")
CSV_PATH = CFG.get("csv_path", "./captures/current_capture.csv")

BURST_PPS = int(CFG.get("burst_pps_threshold", 800))
SUSPICIOUS_PORTS = set(int(p) for p in CFG.get("suspicious_ports", []))
BLACKLIST_FILE = CFG.get("blacklist_file")

os.makedirs(os.path.dirname(PCAP_PATH), exist_ok=True)


q = queue.Queue(maxsize=5000)
stop_event = threading.Event()
producer = PacketProducer(q, stop_event, iface=IFACE, bpf_filter=BPF,
                          sampling=SAMPLING, pcap_path=PCAP_PATH)


cols = ["ts", "src", "dst", "proto", "sport", "dport", "length"]
df_lock = threading.Lock()
df = pd.DataFrame(columns=cols)

alerts = []
blacklist_nets = load_blacklist(BLACKLIST_FILE)

def consumer_loop():
    global df, alerts
    window = timedelta(minutes=RETENTION_MIN)
    bucket = []
    pkt_counter = 0
    last_pps_check = time.time()
    last_flush = time.time()

    FLUSH_EVERY_N = 50          # flush every time 50 packets are collected
    FLUSH_EVERY_SEC = 1.0       # or every 1 second

    while not stop_event.is_set():
        try:
            item = q.get(timeout=0.5)
        except queue.Empty:
            item = None

        now = time.time()


        if now - last_pps_check >= 1.0:
            if pkt_counter > BURST_PPS:
                alerts.append(f"{datetime.now().strftime('%H:%M:%S')} — Burst detected: {pkt_counter} pps")
                alerts = alerts[-30:]
            pkt_counter = 0
            last_pps_check = now

        if item is not None:
            pkt_counter += 1
            ts, src, dst, proto, sport, dport, length = item


            if (sport in SUSPICIOUS_PORTS) or (dport in SUSPICIOUS_PORTS):
                alerts.append(f"{datetime.now().strftime('%H:%M:%S')} — Suspicious port: {sport}->{dport}")
                alerts = alerts[-30:]
            if is_blacklisted(src, blacklist_nets) or is_blacklisted(dst, blacklist_nets):
                alerts.append(f"{datetime.now().strftime('%H:%M:%S')} — Blacklist hit: {src} -> {dst}")
                alerts = alerts[-30:]

            bucket.append(item)


        if bucket and (len(bucket) >= FLUSH_EVERY_N or (now - last_flush) >= FLUSH_EVERY_SEC):
            with df_lock:
                new = pd.DataFrame(bucket, columns=["ts","src","dst","proto","sport","dport","length"])
                df = pd.concat([df, new], ignore_index=True)

                # prune by retention window
                cutoff = datetime.utcnow() - window
                df["dt"] = pd.to_datetime(df["ts"], unit="s", utc=True)
                df = df[df["dt"] >= cutoff].drop(columns=["dt"])

            bucket.clear()
            last_flush = now
producer.start()
threading.Thread(target=consumer_loop, daemon=True).start()

#Dashboard
server = Flask(__name__)
app = Dash(__name__, server=server, title="Network Traffic Dashboard")

app.layout = html.Div(
    style={"backgroundColor": "#0b1220", "color": "#eaeaf2", "fontFamily": "ui-sans-serif", "padding": "20px"},
    children=[
        html.H1("Network Traffic Dashboard"),
        html.Div("Real-time visibility powered by Scapy + Dash", style={"opacity": "0.8", "marginBottom": "16px"}),

        html.Div([
            html.A("Download CSV", href="/export/csv", style={"marginRight": "8px", "color": "#9ad"}),
            html.A("Download PCAP", href="/export/pcap", style={"color": "#9ad"}),
        ], style={"marginBottom": "10px"}),

        dcc.Interval(id="tick", interval=UPDATE_MS, n_intervals=0),

        html.Div(style={"display": "grid", "gridTemplateColumns": "1fr 1fr", "gap": "16px"}, children=[
            dcc.Graph(id="graph-bandwidth"),
            dcc.Graph(id="graph-proto"),
        ]),

        dcc.Graph(id="graph-top-talkers"),
        html.H3("Recent Alerts"),
        html.Ul(id="alert-list"),
        html.Hr(),
        html.H3("Recent Packets (sample)"),
        dash_table.DataTable(
            id="packet-table",
            page_size=10,
            style_header={"backgroundColor": "#111827", "color": "#eaeaf2"},
            style_cell={"backgroundColor": "#0f172a", "color": "#eaeaf2"},
        ),
    ]
)

@app.callback(
    Output("graph-bandwidth", "figure"),
    Output("graph-proto", "figure"),
    Output("graph-top-talkers", "figure"),
    Output("packet-table", "data"),
    Output("packet-table", "columns"),
    Output("alert-list", "children"),
    Input("tick", "n_intervals"),
)
def update(_):
    with df_lock:
        cur = df.copy()

    if cur.empty:
        # Empty Bandwidth line
        ts_fig = go.Figure()
        ts_fig.update_layout(title="Bandwidth (bytes/sec)", xaxis_title="time", yaxis_title="bytes/sec")

        # Protocol “No Data” pie
        proto_fig = go.Figure(
            data=[go.Pie(labels=["No Data"], values=[1])]
        )
        proto_fig.update_layout(title="Protocol Distribution")

        # Empty Top Talkers bar
        talkers_fig = go.Figure()
        talkers_fig.update_layout(title="Top Talkers (by bytes)", xaxis_title="src → dst", yaxis_title="bytes")

        return ts_fig, proto_fig, talkers_fig, [], [], [html.Li("Waiting for packets...")]

    cur["sec"] = (cur["ts"] // 1).astype(int)
    bw = cur.groupby("sec")["length"].sum().reset_index()
    bw["time"] = pd.to_datetime(bw["sec"], unit="s")
    ts_fig = px.line(bw, x="time", y="length", markers=True, title="Bandwidth (bytes/sec)")

    proto_fig = px.pie(cur, names="proto", title="Protocol Distribution")

    cur["pair"] = cur["src"].fillna("?") + " → " + cur["dst"].fillna("?")
    top = cur.groupby("pair")["length"].sum().reset_index().sort_values("length", ascending=False).head(12)
    talkers_fig = px.bar(top, x="pair", y="length", title="Top Talkers (by bytes)")

    sample = cur.tail(50)
    columns = [{"name": c, "id": c} for c in ["ts","src","dst","proto","sport","dport","length"]]
    data = sample.to_dict("records")

    items = [html.Li(a) for a in alerts[-20:]]
    return ts_fig, proto_fig, talkers_fig, data, columns, items

@server.route("/export/csv")
def export_csv():
    with df_lock:
        cur = df.copy()
    if cur.empty:
        cur = pd.DataFrame(columns=cols)
    cur.to_csv(CSV_PATH, index=False)
    return send_file(CSV_PATH, as_attachment=True, download_name="capture.csv")

@server.route("/export/pcap")
def export_pcap():
    return send_file(PCAP_PATH, as_attachment=True, download_name="live_capture.pcap")

if __name__ == "__main__":
    try:
        app.run_server(host=HOST, port=PORT, debug=False)
    finally:
        stop_event.set()

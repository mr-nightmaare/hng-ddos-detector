import time, threading, psutil
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timezone

_state = {}

def update_state(s: dict):
    _state.update(s)

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_): pass   # silence default logs

    def do_GET(self):
        if self.path == "/metrics":
            self._json()
        else:
            self._html()

    def _json(self):
        import json
        body = json.dumps(_state).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self):
        now = datetime.now(tz=timezone.utc).isoformat()
        banned = _state.get("banned_ips", [])
        top    = _state.get("top_ips", [])

        banned_rows = "".join(
            f"<tr><td>{b['ip']}</td><td>{b['duration']}</td>"
            f"<td>{b['remaining']:.0f}s</td></tr>"
            for b in banned
        )
        top_rows = "".join(
            f"<tr><td>{ip}</td><td>{cnt}</td></tr>"
            for ip, cnt in top
        )

        html = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>HNG Anomaly Detector</title>
  <meta http-equiv="refresh" content="3">
  <style>
    body {{font-family:monospace;background:#0d1117;color:#c9d1d9;padding:20px}}
    h1 {{color:#58a6ff}} h2 {{color:#79c0ff;margin-top:30px}}
    table {{border-collapse:collapse;width:100%;margin-top:8px}}
    th,td {{border:1px solid #30363d;padding:6px 12px;text-align:left}}
    th {{background:#161b22}} .metric {{font-size:2em;color:#3fb950}}
    .grid {{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin:20px 0}}
    .card {{background:#161b22;border:1px solid #30363d;padding:16px;border-radius:6px}}
    .label {{color:#8b949e;font-size:.8em}}
  </style>
</head>
<body>
  <h1>🛡️ HNG Anomaly Detection Dashboard</h1>
  <p class="label">Last updated: {now} — auto-refreshes every 3s</p>

  <div class="grid">
    <div class="card">
      <div class="label">Global req/s</div>
      <div class="metric">{_state.get('global_rps', 0):.2f}</div>
    </div>
    <div class="card">
      <div class="label">Effective Mean</div>
      <div class="metric">{_state.get('effective_mean', 0):.2f}</div>
    </div>
    <div class="card">
      <div class="label">Effective StdDev</div>
      <div class="metric">{_state.get('effective_stddev', 0):.2f}</div>
    </div>
    <div class="card">
      <div class="label">CPU Usage</div>
      <div class="metric">{_state.get('cpu', 0):.1f}%</div>
    </div>
    <div class="card">
      <div class="label">Memory Usage</div>
      <div class="metric">{_state.get('mem', 0):.1f}%</div>
    </div>
    <div class="card">
      <div class="label">Uptime</div>
      <div class="metric">{_state.get('uptime', 'N/A')}</div>
    </div>
  </div>

  <h2>🚫 Banned IPs ({len(banned)})</h2>
  <table>
    <tr><th>IP</th><th>Ban Duration (s)</th><th>Remaining</th></tr>
    {banned_rows or '<tr><td colspan=3>None</td></tr>'}
  </table>

  <h2>📊 Top 10 Source IPs (last 60s)</h2>
  <table>
    <tr><th>IP</th><th>Request Count</th></tr>
    {top_rows or '<tr><td colspan=2>No data</td></tr>'}
  </table>
</body>
</html>"""
        body = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def start(port: int):
    server = HTTPServer(("0.0.0.0", port), _Handler)
    server.handle_error = lambda *args: None  # silence bot errors
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

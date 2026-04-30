import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import psutil

_state = {}


def update_state(s: dict):
    _state.update(s)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # silence default logs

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
        top = _state.get("top_ips", [])

        banned_rows = "".join(
            f"<tr>"
            f'<td><span class="banned-ip"><span class="ip">{b["ip"]}</span></span></td>'
            f"<td>{b['duration']}s</td>"
            f"<td>{b['remaining']:.0f}s</td>"
            f"</tr>"
            for b in banned
        )
        top_rows = "".join(
            f"<tr>"
            f'<td class="rank">{i + 1}</td>'
            f'<td><span class="banned-ip"><span class="ip">{ip}</span></span></td>'
            f"<td>{cnt}</td>"
            f"</tr>"
            for i, (ip, cnt) in enumerate(top)
        )

        html = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>HNG Anomaly Detector</title>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <meta http-equiv="refresh" content="3">
  <style>
    * {{margin:0;padding:0;box-sizing:border-box}}
    body {{
      font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;
      background:linear-gradient(135deg,#0f172a 0%,#1e293b 100%);
      min-height:100vh;
      color:#e2e8f0;
      padding:24px
    }}
    .header {{
      display:flex;
      align-items:center;
      gap:16px;
      margin-bottom:32px;
      padding-bottom:20px;
      border-bottom:1px solid rgba(255,255,255,0.1)
    }}
    .header i {{
      font-size:2.5rem;
      color:#f43f5e;
      text-shadow:0 0 20px rgba(244,63,94,0.5)
    }}
    .header h1 {{
      font-size:1.75rem;
      font-weight:700;
      color:#fff;
      letter-spacing:-0.5px
    }}
    .header .subtitle {{
      font-size:0.875rem;
      color:#64748b;
      margin-top:4px
    }}
    .status-bar {{
      display:flex;
      align-items:center;
      gap:8px;
      font-size:0.875rem;
      color:#64748b;
      margin-left:auto
    }}
    .status-bar .dot {{
      width:8px;
      height:8px;
      border-radius:50%;
      background:#10b981;
      animation:pulse 2s infinite
    }}
    @keyframes pulse {{
      0%,100%{{opacity:1}}
      50%{{opacity:0.5}}
    }}
    .grid {{
      display:grid;
      grid-template-columns:repeat(auto-fit,minmax(200px,1fr));
      gap:16px;
      margin-bottom:32px
    }}
    .card {{
      background:rgba(255,255,255,0.05);
      border:1px solid rgba(255,255,255,0.1);
      border-radius:12px;
      padding:20px;
      transition:all 0.3s ease
    }}
    .card:hover {{
      background:rgba(255,255,255,0.08);
      transform:translateY(-2px)
    }}
    .card .icon {{
      width:40px;
      height:40px;
      border-radius:10px;
      display:flex;
      align-items:center;
      justify-content:center;
      font-size:1.25rem;
      margin-bottom:12px
    }}
    .card .icon.requests {{background:rgba(59,130,246,0.2);color:#3b82f6}}
    .card .icon.mean {{background:rgba(168,85,247,0.2);color:#a855f7}}
    .card .icon.stddev {{background:rgba(245,158,11,0.2);color:#f59e0b}}
    .card .icon.cpu {{background:rgba(239,68,68,0.2);color:#ef4444}}
    .card .icon.memory {{background:rgba(6,182,212,0.2);color:#06b6d4}}
    .card .icon.uptime {{background:rgba(16,185,129,0.2);color:#10b981}}
    .card .label {{
      font-size:0.75rem;
      text-transform:uppercase;
      letter-spacing:0.5px;
      color:#64748b;
      margin-bottom:4px
    }}
    .card .value {{
      font-size:1.5rem;
      font-weight:600;
      color:#fff
    }}
    .section {{
      background:rgba(255,255,255,0.03);
      border:1px solid rgba(255,255,255,0.08);
      border-radius:12px;
      padding:24px;
      margin-bottom:24px
    }}
    .section h2 {{
      font-size:1.125rem;
      font-weight:600;
      color:#fff;
      margin-bottom:16px;
      display:flex;
      align-items:center;
      gap:10px
    }}
    .section h2 i {{color:#f43f5e}}
    .section h2 .count {{
      font-size:0.875rem;
      font-weight:500;
      color:#64748b;
      background:rgba(255,255,255,0.1);
      padding:2px 10px;
      border-radius:20px
    }}
    table {{
      width:100%;
      border-collapse:collapse
    }}
    th,td {{
      padding:12px 16px;
      text-align:left;
      border-bottom:1px solid rgba(255,255,255,0.05)
    }}
    th {{
      font-size:0.75rem;
      text-transform:uppercase;
      letter-spacing:0.5px;
      color:#64748b;
      font-weight:600
    }}
    td {{
      font-size:0.875rem;
      color:#cbd5e1
    }}
    tr:hover td {{
      background:rgba(255,255,255,0.02)
    }}
    .empty {{
      text-align:center;
      color:#64748b;
      padding:24px
    }}
    .banned-ip {{
      display:flex;
      align-items:center;
      gap:8px
    }}
    .banned-ip .ip {{
      font-family:monospace;
      background:rgba(244,63,94,0.1);
      color:#f43f5e;
      padding:4px 8px;
      border-radius:4px;
      font-size:0.8125rem
    }}
    .rank {{color:#64748b;font-size:0.75rem;width:24px}}
  </style>
</head>
<body>
  <div class="header">
    <i class="fas fa-shield-halved"></i>
    <div>
      <h1>Anomaly Detection Dashboard</h1>
      <p class="subtitle">HNG DDoS Detector</p>
    </div>
    <div class="status-bar">
      <span class="dot"></span>
      <span>Live</span>
      <span>|</span>
      <span>Updated {now[:19]} UTC</span>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <div class="icon requests"><i class="fas fa-globe"></i></div>
      <div class="label">Global req/s</div>
      <div class="value">{_state.get("global_rps", 0):.2f}</div>
    </div>
    <div class="card">
      <div class="icon mean"><i class="fas fa-chart-line"></i></div>
      <div class="label">Effective Mean</div>
      <div class="value">{_state.get("effective_mean", 0):.2f}</div>
    </div>
    <div class="card">
      <div class="icon stddev"><i class="fas fa-wave-square"></i></div>
      <div class="label">Effective StdDev</div>
      <div class="value">{_state.get("effective_stddev", 0):.2f}</div>
    </div>
    <div class="card">
      <div class="icon cpu"><i class="fas fa-microchip"></i></div>
      <div class="label">CPU Usage</div>
      <div class="value">{_state.get("cpu", 0):.1f}%</div>
    </div>
    <div class="card">
      <div class="icon memory"><i class="fas fa-memory"></i></div>
      <div class="label">Memory Usage</div>
      <div class="value">{_state.get("mem", 0):.1f}%</div>
    </div>
    <div class="card">
      <div class="icon uptime"><i class="fas fa-clock"></i></div>
      <div class="label">Uptime</div>
      <div class="value">{_state.get("uptime", "N/A")}</div>
    </div>
  </div>

  <div class="section">
    <h2><i class="fas fa-ban"></i> Banned IPs <span class="count">{len(banned)}</span></h2>
    <table>
      <tr><th>IP Address</th><th>Ban Duration</th><th>Remaining</th></tr>
      {banned_rows or '<tr><td colspan=3 class="empty">No banned IPs</td></tr>'}
    </table>
  </div>

  <div class="section">
    <h2><i class="fas fa-list"></i> Top 10 Source IPs <span class="count">Last 60s</span></h2>
    <table>
      <tr><th>Rank</th><th>IP Address</th><th>Request Count</th></tr>
      {top_rows or '<tr><td colspan=3 class="empty">No data</td></tr>'}
    </table>
  </div>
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

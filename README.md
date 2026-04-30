# HNG DDoS / Anomaly Detection Engine

A real-time HTTP traffic anomaly detector that runs alongside Nextcloud, learns what normal traffic looks like, and automatically blocks suspicious IPs with `iptables`.

---

## Live Deployment

| Resource | URL / Address |
|----------|--------------|
| **Server IP** | `62.171.156.196` |
| **Metrics Dashboard** | `https://thesupremegojo.duckdns.org` |
| **GitHub Repository** | `https://github.com/mr-nightmaare/hng-ddos-detector` |
| **Blog Post** | `https://medium.com/` |

---

## Language Choice

**Python 3.12**

Python was chosen for this project for the following reasons:

- The standard library provides everything needed — `threading`, `collections.deque`, `http.server`, and `subprocess` — with no third-party detection logic.
- It keeps the daemon small and auditable: the entire detection pipeline fits in seven focused modules.
- Python's GIL is not a bottleneck here because each module is I/O-bound (log tailing, iptables calls, HTTP serving) and the critical sections are short, lock-protected, and do not compete for CPU.
- `psutil` gives cross-platform CPU/memory metrics with a single call.

---

## Architecture

```
Nginx (Docker)
  |  writes JSON access log to HNG-nginx-logs volume
  v
/var/log/nginx/hng-access.log
  |
  |  monitor.py  (tails log file, handles rotation via inode check)
  v
LogMonitor.tail()  →  parsed entry dict
  |
  |  detector.py  (per-IP + global sliding windows)
  v
AnomalyDetector.record()
  |         |
  |         └──► None  (normal traffic, no action)
  |
  ├── type="ip"      ──► Blocker.ban()  + Notifier.send_ban()  + AuditLog
  │                       Unbanner (background thread, clears flag + iptables)
  └── type="global"  ──► Notifier.send_global_alert()  + AuditLog

BaselineTracker  (background thread, feeds one sample/s into rolling window)
Dashboard        (background thread, serves live metrics over HTTP on :8080)
```

See `docs/architecture.png` for a visual diagram.

---

## How the Sliding Window Works

Two separate deque-based windows run concurrently — one **per-IP** and one **global** — each covering a configurable number of seconds (default 60 s, set in `config.yaml` under `windows`).

### Deque structure

Each window is a `collections.deque` of raw `float` timestamps, one entry per HTTP request:

```
_global_win = deque([1718000001.12, 1718000001.34, 1718000001.89, ...])
_ip_win["1.2.3.4"] = deque([1718000001.34, 1718000001.89, ...])
```

### Eviction logic

On every incoming request the current time `ts = time.time()` is appended, then all entries older than `ts - WINDOW` are popped from the **left** of the deque:

```python
cutoff = ts - self.IP_WINDOW          # e.g. ts - 60
while self._ip_win[ip] and self._ip_win[ip][0] < cutoff:
    self._ip_win[ip].popleft()
```

Because requests arrive in time order the oldest entries are always at the left — `popleft()` is O(1), making eviction very cheap regardless of traffic volume.

### Rate calculation

```python
ip_rate = len(self._ip_win[ip]) / self.IP_WINDOW   # requests per second
```

The length of the deque at any moment is exactly the number of requests seen from that IP within the last 60 seconds. Dividing by the window length gives a requests-per-second rate with no counters, no resets, and no loss of granularity.

---

## How the Baseline Works

`BaselineTracker` maintains a **rolling 30-minute window** of per-second global request counts and recalculates `effective_mean` and `effective_stddev` every 60 seconds.

### Window and recalculation

A background thread calls `baseline.record(ts, count, error_count)` once per second, feeding the number of requests seen in that second. Internally this uses the same deque + eviction pattern as the sliding window — entries older than `WINDOW_SECONDS` (default 1800 s) are evicted from the left.

Every `RECALC_INTERVAL` seconds (default 60 s) `_recalculate()` runs:

```python
mean   = sum(source) / len(source)
stddev = math.sqrt(sum((x - mean) ** 2 for x in source) / len(source))
```

### Hourly slots

Per-second counts are also appended to an hourly bucket (`_hourly[current_hour]`). Once the current hour's bucket has **≥ 120 samples** (two minutes of data), the recalculation uses only that hour's data instead of the full 30-minute window. This means the baseline adapts to within-day traffic patterns (e.g. low traffic at 3 AM, high traffic at 2 PM) without being contaminated by hours from a different time of day.

### Floor values

```python
FLOOR_MEAN   = 1.0   # effective_mean never drops below 1 req/s
FLOOR_STDDEV = 0.5   # effective_stddev never drops below 0.5
```

Floor values prevent division-by-zero and stop the z-score from exploding during periods of near-zero traffic. They are constants in `baseline.py`.

---

## Detection Logic

An IP or global rate is flagged as anomalous if **either** condition fires first:

| Condition | Expression | Threshold |
|-----------|-----------|-----------|
| z-score spike | `(rate - mean) / stddev > z_score` | 3.0 (configurable) |
| Multiplier spike | `rate > mean * rate_multiplier` | 5× (configurable) |

The z-score catches statistically unusual bursts relative to the learned baseline. The multiplier catch catches absolute spikes when stddev is very small (very stable traffic).

### Error surge tightening

If an IP's 4xx/5xx rate over the last 60 seconds exceeds `baseline.error_mean × error_rate_multiplier` (default 3×), both thresholds are tightened by 40%:

```python
z_thresh *= 0.6
mul      *= 0.6
```

This means a misbehaving client that generates many errors is caught much sooner than a client generating the same request volume but receiving 200 OK responses.

### Global alert cooldown

Global anomaly alerts are rate-limited to one Slack message every 30 seconds (`GLOBAL_ALERT_COOLDOWN`) to prevent channel flooding during a sustained volumetric attack.

---

## Blocking with iptables

When a per-IP anomaly is confirmed, `Blocker.ban()` inserts a DROP rule at the **top** of the INPUT chain:

```bash
iptables -I INPUT -s <ip> -j DROP
```

`-I` (insert) places the rule at position 1, ahead of any ACCEPT rules, so it takes effect immediately for all subsequent packets from that IP.

Bans follow a backoff schedule (configurable in `config.yaml`):

| Offence | Duration |
|---------|---------|
| 1st | 10 minutes |
| 2nd | 30 minutes |
| 3rd | 2 hours |
| 4th+ | Permanent |

When a ban expires, `Unbanner` removes the rule with:

```bash
iptables -D INPUT -s <ip> -j DROP
```

`-D` deletes the matching rule. The IP is also removed from the detector's `flagged_ips` set so it can be re-detected and re-banned if it attacks again.

---

## Audit Log Format

Every significant event is written to `/var/log/detector/audit.log`:

```
[2024-06-10T14:32:01+00:00] BAN 203.0.113.42 | condition=z=4.81 | rate=12.40 | baseline=1.20 | duration=600s
[2024-06-10T14:42:01+00:00] UNBAN 203.0.113.42 | condition=ban_expired | rate=N/A | baseline=N/A | duration=600s
[2024-06-10T14:33:00+00:00] BASELINE_RECALC GLOBAL | condition=scheduled | rate=3 | baseline=1.85
```

---

## Repository Structure

```
hng-ddos-detector/
├── detector/
│   ├── main.py          # entry point — wires all modules together
│   ├── monitor.py       # tails and parses the Nginx JSON access log
│   ├── baseline.py      # rolling 30-min baseline tracker
│   ├── detector.py      # sliding-window anomaly detection
│   ├── blocker.py       # iptables ban/unban management
│   ├── unbanner.py      # background thread for expiring bans
│   ├── notifier.py      # Slack webhook alerts
│   ├── dashboard.py     # live metrics HTTP dashboard
│   ├── audit.py         # structured audit log writer
│   ├── config.py        # config.yaml loader
│   ├── config.example.yaml  # template — copy to config.yaml and fill in
│   ├── requirements.txt
│   └── Dockerfile
├── nginx/
│   └── nginx.conf       # reverse proxy config with JSON logging
├── docs/
│   └── architecture.png
├── screenshots/
│   ├── Tool-running.png
│   ├── Ban-slack.png
│   ├── Unban-slack.png
│   ├── Global-alert-slack.png
│   ├── Iptables-banned.png
│   ├── Audit-log.png
│   └── Baseline-graph.png
├── docker-compose.yml
└── README.md
```

---

## Setup — Fresh VPS to Fully Running Stack

### 1. Provision the VPS

Minimum: **2 vCPU, 2 GB RAM**, Ubuntu 22.04 LTS.

### 2. Install dependencies

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-plugin git iptables
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
newgrp docker
```

### 3. Clone the repository

```bash
git clone https://github.com/mr-nightmaare/hng-ddos-detector.git
cd hng-ddos-detector
```

### 4. Create your config file

```bash
cp detector/config.example.yaml detector/config.yaml
nano detector/config.yaml   # fill in your Slack webhook URL
```

### 5. Set your dashboard domain

Edit `nginx/nginx.conf` and replace `dashboard.yourdomain.com` with your actual subdomain, then add an **A record** in your DNS pointing that subdomain to this server's public IP.

### 6. Start the stack

```bash
docker compose up -d --build
```

### 7. Verify everything is running

```bash
# All four containers should be Up
docker compose ps

# Watch the detector process live log lines
docker compose logs -f detector

# Check the audit log
docker compose exec detector tail -f /var/log/detector/audit.log

# Check iptables rules (run on the host, not inside a container)
sudo iptables -L INPUT -n --line-numbers
```

### 8. Check the dashboard

Open `http://dashboard.yourdomain.com` in your browser. It auto-refreshes every 3 seconds.

---

## Configuration Reference

All thresholds live in `detector/config.yaml` (git-ignored). Copy from `config.example.yaml`:

```yaml
log_path: /var/log/nginx/hng-access.log
audit_log: /var/log/detector/audit.log
slack_webhook: "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

dashboard:
  port: 8080
  refresh_seconds: 3

thresholds:
  z_score: 3.0
  rate_multiplier: 5.0
  error_rate_multiplier: 3.0

windows:
  per_ip_seconds: 60
  global_seconds: 60
  baseline_minutes: 30
  baseline_recalc_seconds: 60

unban_schedule:
  - 600     # 10 min
  - 1800    # 30 min
  - 7200    # 2 hours
  - -1      # permanent
```

---

## Blog Post

A beginner-friendly walkthrough of how this project was built — covering the sliding window, baseline learning, detection logic, and iptables blocking — is published at:

**[https://medium.com/](https://medium.com/)**

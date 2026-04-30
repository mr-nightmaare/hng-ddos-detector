import threading
import time
from collections import defaultdict, deque


class AnomalyDetector:
    """
    Two deque-based sliding windows — one per-IP, one global — each covering
    a configurable number of seconds (default 60).

    Each deque stores raw float timestamps of individual requests.
    Eviction: on every new request, all timestamps older than (now - window)
    are popped from the left of the deque.

    Rate = len(deque) / window_seconds  (requests per second)
    """

    # Minimum seconds between consecutive global-anomaly Slack alerts.
    # Prevents flooding the channel during a sustained volumetric attack.
    GLOBAL_ALERT_COOLDOWN = 30

    def __init__(self, config: dict, baseline):
        self.cfg = config["thresholds"]
        self.baseline = baseline
        self._lock = threading.Lock()

        # Read window sizes from config; default to 60 s
        wins = config.get("windows", {})
        self.IP_WINDOW = int(wins.get("per_ip_seconds", 60))
        self.GLOBAL_WINDOW = int(wins.get("global_seconds", 60))

        # global window: deque of float timestamps
        self._global_win: deque = deque()

        # per-IP window: ip -> deque of float timestamps
        self._ip_win: defaultdict = defaultdict(deque)

        # per-IP error (4xx/5xx) timestamps
        self._ip_errors: defaultdict = defaultdict(deque)

        # per-IP anomaly flag — prevents repeated bans for the same IP.
        # Cleared by unbanner.py via clear_flag() once the IP is released.
        self.flagged_ips: set = set()

        # Timestamp of the last global alert — used to enforce cooldown
        self._last_global_alert: float = 0.0

        # Snapshots exposed to the dashboard
        self.global_rps = 0.0
        self.top_ips: list = []

    # ------------------------------------------------------------------ #
    def record(self, entry: dict) -> dict | None:
        """
        Ingest one parsed log entry. Returns an anomaly dict or None.
        Expected entry keys: source_ip, status (and others ignored here).
        """
        ts = time.time()
        ip = entry["source_ip"]
        status = int(entry.get("status", 200))
        is_err = status >= 400

        with self._lock:
            # ---- append to windows ----
            self._global_win.append(ts)
            self._ip_win[ip].append(ts)
            if is_err:
                self._ip_errors[ip].append(ts)

            # ---- evict stale timestamps ----
            global_cutoff = ts - self.GLOBAL_WINDOW
            ip_cutoff = ts - self.IP_WINDOW

            while self._global_win and self._global_win[0] < global_cutoff:
                self._global_win.popleft()
            while self._ip_win[ip] and self._ip_win[ip][0] < ip_cutoff:
                self._ip_win[ip].popleft()
            while self._ip_errors[ip] and self._ip_errors[ip][0] < ip_cutoff:
                self._ip_errors[ip].popleft()

            # ---- compute rates ----
            global_rate = len(self._global_win) / self.GLOBAL_WINDOW
            ip_rate = len(self._ip_win[ip]) / self.IP_WINDOW
            ip_err_rate = len(self._ip_errors[ip]) / self.IP_WINDOW

            self.global_rps = global_rate
            self._refresh_top()

        return self._evaluate(ip, ip_rate, global_rate, ip_err_rate, ts)

    # ------------------------------------------------------------------ #
    def _evaluate(self, ip, ip_rate, global_rate, ip_err_rate, ts) -> dict | None:
        mean = self.baseline.effective_mean
        stddev = self.baseline.effective_stddev
        z_thresh = float(self.cfg["z_score"])
        mul = float(self.cfg["rate_multiplier"])
        err_mul = float(self.cfg["error_rate_multiplier"])

        # Error surge: if this IP's error rate is 3× the baseline error rate,
        # tighten both thresholds by 40 % to catch it earlier.
        if ip_err_rate > self.baseline.error_mean * err_mul:
            z_thresh *= 0.6
            mul *= 0.6

        ip_z = (ip_rate - mean) / stddev if stddev else 0
        global_z = (global_rate - mean) / stddev if stddev else 0

        # ---- per-IP anomaly ----
        if ip not in self.flagged_ips:
            if ip_z > z_thresh or ip_rate > mean * mul:
                self.flagged_ips.add(ip)
                return {
                    "type": "ip",
                    "ip": ip,
                    "rate": ip_rate,
                    "z_score": ip_z,
                    "mean": mean,
                    "stddev": stddev,
                    "ts": ts,
                }

        # ---- global anomaly (Slack alert only, no ban) ----
        # Cooldown prevents spamming the channel during a sustained attack.
        if global_z > z_thresh or global_rate > mean * mul:
            if ts - self._last_global_alert >= self.GLOBAL_ALERT_COOLDOWN:
                self._last_global_alert = ts
                return {
                    "type": "global",
                    "ip": None,
                    "rate": global_rate,
                    "z_score": global_z,
                    "mean": mean,
                    "stddev": stddev,
                    "ts": ts,
                }

        return None

    # ------------------------------------------------------------------ #
    def _refresh_top(self):
        """Rebuild the top-10 IP list from the current per-IP window counts."""
        counts = {ip: len(win) for ip, win in self._ip_win.items() if win}
        self.top_ips = sorted(counts.items(), key=lambda x: -x[1])[:10]

    def get_top_ips(self) -> list:
        with self._lock:
            return list(self.top_ips)

    def clear_flag(self, ip: str):
        """Called by Unbanner after a ban expires so the IP can be re-detected."""
        self.flagged_ips.discard(ip)

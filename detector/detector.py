import time, math, threading
from collections import deque, defaultdict

class AnomalyDetector:
    """
    Two sliding windows (per-IP and global), each covering the last 60 seconds.
    Each deque stores raw timestamps of individual requests.
    Eviction: any timestamp older than now-60s is popped from the left.
    """
    WINDOW = 60   # seconds

    def __init__(self, config, baseline):
        self.cfg      = config["thresholds"]
        self.baseline = baseline
        self._lock    = threading.Lock()

        # global window: deque of float timestamps
        self._global_win: deque = deque()

        # per-IP window: ip -> deque of float timestamps
        self._ip_win: defaultdict = defaultdict(deque)

        # per-IP error timestamps
        self._ip_errors: defaultdict = defaultdict(deque)

        # per-IP anomaly flag (to avoid repeated alerts)
        self.flagged_ips: set = set()

        # snapshot for dashboard
        self.global_rps   = 0.0
        self.top_ips: list = []

    # ------------------------------------------------------------------ #
    def record(self, entry: dict) -> dict | None:
        """
        Add one log entry. Returns an anomaly dict or None.
        entry keys: source_ip, timestamp, status, ...
        """
        ts  = time.time()
        ip  = entry["source_ip"]
        status = int(entry.get("status", 200))
        is_error = status >= 400

        with self._lock:
            # --- append to windows ---
            self._global_win.append(ts)
            self._ip_win[ip].append(ts)
            if is_error:
                self._ip_errors[ip].append(ts)

            # --- evict stale entries ---
            cutoff = ts - self.WINDOW
            while self._global_win and self._global_win[0] < cutoff:
                self._global_win.popleft()
            while self._ip_win[ip] and self._ip_win[ip][0] < cutoff:
                self._ip_win[ip].popleft()
            while self._ip_errors[ip] and self._ip_errors[ip][0] < cutoff:
                self._ip_errors[ip].popleft()

            global_rate = len(self._global_win) / self.WINDOW
            ip_rate     = len(self._ip_win[ip]) / self.WINDOW
            ip_err_rate = len(self._ip_errors[ip]) / self.WINDOW

            self.global_rps = global_rate
            self._refresh_top()

        return self._evaluate(ip, ip_rate, global_rate, ip_err_rate, ts)

    # ------------------------------------------------------------------ #
    def _evaluate(self, ip, ip_rate, global_rate, ip_err_rate, ts):
        mean   = self.baseline.effective_mean
        stddev = self.baseline.effective_stddev
        z_thresh = float(self.cfg["z_score"])
        mul_thresh = float(self.cfg["rate_multiplier"])

        # tighten thresholds if error surge
        err_mul = float(self.cfg["error_rate_multiplier"])
        if ip_err_rate > self.baseline.error_mean * err_mul:
            z_thresh  *= 0.6
            mul_thresh *= 0.6

        # z-score of global rate
        global_z = (global_rate - mean) / stddev if stddev else 0

        # per-IP anomaly
        ip_z = (ip_rate - mean) / stddev if stddev else 0
        if ip not in self.flagged_ips:
            if ip_z > z_thresh or ip_rate > mean * mul_thresh:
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

        # global anomaly (alert only, no ban)
        if global_z > z_thresh or global_rate > mean * mul_thresh:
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
        """Update top-10 IPs by request count in the current window."""
        counts = {ip: len(win) for ip, win in self._ip_win.items() if win}
        self.top_ips = sorted(counts.items(), key=lambda x: -x[1])[:10]

    def get_top_ips(self):
        with self._lock:
            return list(self.top_ips)

    def clear_flag(self, ip):
        self.flagged_ips.discard(ip)

import subprocess
import threading
import time
from collections import defaultdict


class Blocker:
    """
    Manages iptables DROP rules.
    Tracks ban counts per IP to implement the backoff unban schedule.
    The schedule is read from config so it can be tuned without code changes.
    """

    def __init__(self, cfg: dict):
        # Load from config; fall back to [10m, 30m, 2h, permanent]
        self.UNBAN_SCHEDULE: list[int] = cfg.get(
            "unban_schedule", [600, 1800, 7200, -1]
        )
        self._lock = threading.Lock()
        self._banned: dict[str, dict] = {}  # ip -> {banned_at, level, timer}
        self._counts: defaultdict = defaultdict(int)  # ip -> ban count

    # ------------------------------------------------------------------ #
    def ban(self, ip: str) -> int:
        """Add iptables DROP rule. Returns ban duration seconds (-1=permanent)."""
        with self._lock:
            if ip in self._banned:
                return self._banned[ip]["duration"]

            level = self._counts[ip]
            duration = self.UNBAN_SCHEDULE[min(level, len(self.UNBAN_SCHEDULE) - 1)]
            self._counts[ip] += 1

            subprocess.run(
                ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                check=True,
                capture_output=True,
            )

            entry = {"banned_at": time.time(), "duration": duration, "level": level}
            self._banned[ip] = entry

        return duration

    # ------------------------------------------------------------------ #
    def unban(self, ip: str):
        """Remove the iptables DROP rule for an IP."""
        with self._lock:
            if ip not in self._banned:
                return
            subprocess.run(
                ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True
            )
            del self._banned[ip]

    # ------------------------------------------------------------------ #
    def get_banned(self) -> list[dict]:
        with self._lock:
            now = time.time()
            result = []
            for ip, info in self._banned.items():
                elapsed = now - info["banned_at"]
                remaining = info["duration"] - elapsed if info["duration"] != -1 else -1
                result.append(
                    {
                        "ip": ip,
                        "duration": info["duration"],
                        "remaining": remaining,
                        "level": info["level"],
                    }
                )
            return result

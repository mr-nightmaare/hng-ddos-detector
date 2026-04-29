import threading
from datetime import datetime, timezone

class AuditLog:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()

    def log(self, action: str, ip: str | None, *,
            condition: str, rate, baseline, duration=None):
        ts  = datetime.now(tz=timezone.utc).isoformat()
        dur = f" | duration={duration}s" if duration is not None else ""
        rate_s     = f"{rate:.2f}" if rate is not None else "N/A"
        baseline_s = f"{baseline:.2f}" if baseline is not None else "N/A"
        line = (
            f"[{ts}] {action} {ip or 'GLOBAL'} | "
            f"condition={condition} | rate={rate_s} | "
            f"baseline={baseline_s}{dur}\n"
        )
        with self._lock:
            with open(self.path, "a") as f:
                f.write(line)

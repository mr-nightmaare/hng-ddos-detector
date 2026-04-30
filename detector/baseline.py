import math
import threading
import time
from collections import defaultdict, deque


class BaselineTracker:
    """
    Maintains a rolling baseline of per-second global request counts.
    Window size and recalculation interval are read from config so they
    can be tuned without touching code.
    Also keeps hourly slots so the current hour's data is preferred
    once it has >= 120 samples.
    """

    MIN_SAMPLES = 10  # minimum samples before the baseline is trusted
    FLOOR_MEAN = 1.0  # never let mean drop below this
    FLOOR_STDDEV = 0.5

    def __init__(self, cfg: dict):
        wins = cfg.get("windows", {})
        # Rolling window length and recalculation cadence — driven by config
        self.WINDOW_SECONDS = int(wins.get("baseline_minutes", 30)) * 60
        self.RECALC_INTERVAL = int(wins.get("baseline_recalc_seconds", 60))

        # deque of (timestamp, count) tuples, one per second
        self._window: deque = deque()
        # hourly buckets: hour_int -> list[count]
        self._hourly: defaultdict = defaultdict(list)
        self._lock = threading.Lock()

        self.effective_mean = self.FLOOR_MEAN
        self.effective_stddev = self.FLOOR_STDDEV

        # error rate baseline (4xx/5xx per second)
        self.error_mean = 0.1
        self.error_stddev = 0.1
        self._error_window: deque = deque()

        self._last_recalc = 0.0

    # ------------------------------------------------------------------ #
    def record(self, ts: float, count: int, error_count: int = 0):
        """Called every second by the detector with the tick's request count."""
        with self._lock:
            self._window.append((ts, count))
            self._error_window.append((ts, error_count))

            hour = int(time.strftime("%H", time.localtime(ts)))
            self._hourly[hour].append(count)

            # evict data older than WINDOW_SECONDS
            cutoff = ts - self.WINDOW_SECONDS
            while self._window and self._window[0][0] < cutoff:
                self._window.popleft()
            while self._error_window and self._error_window[0][0] < cutoff:
                self._error_window.popleft()

        if ts - self._last_recalc >= self.RECALC_INTERVAL:
            self._recalculate(ts)
            self._last_recalc = ts

    # ------------------------------------------------------------------ #
    def _recalculate(self, ts: float):
        with self._lock:
            counts = [c for _, c in self._window]
            ecounts = [c for _, c in self._error_window]

        if len(counts) < self.MIN_SAMPLES:
            return  # not enough data yet

        # prefer current hour if it has >= 120 samples
        hour = int(time.strftime("%H", time.localtime(ts)))
        hourly = self._hourly.get(hour, [])
        if len(hourly) >= 120:
            source = hourly
        else:
            source = counts

        mean = sum(source) / len(source)
        stddev = math.sqrt(sum((x - mean) ** 2 for x in source) / len(source))

        self.effective_mean = max(mean, self.FLOOR_MEAN)
        self.effective_stddev = max(stddev, self.FLOOR_STDDEV)

        # error baseline
        if ecounts:
            em = sum(ecounts) / len(ecounts)
            esd = math.sqrt(sum((x - em) ** 2 for x in ecounts) / len(ecounts))
            self.error_mean = max(em, 0.05)
            self.error_stddev = max(esd, 0.05)

        return self.effective_mean, self.effective_stddev

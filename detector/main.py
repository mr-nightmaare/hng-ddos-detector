#!/usr/bin/env python3
"""
HNG Anomaly Detection Engine main entry point.
Wires together: monitor → detector → blocker/notifier/audit → dashboard
"""

import os
import threading
import time
from datetime import datetime, timezone

import dashboard
import psutil
from audit import AuditLog
from baseline import BaselineTracker
from blocker import Blocker
from config import load_config
from monitor import LogMonitor
from notifier import Notifier
from unbanner import Unbanner

from detector import AnomalyDetector

START_TIME = time.time()


def fmt_uptime(seconds: float) -> str:
    h = int(seconds // 3600)
    m = int((seconds % 3600) // 60)
    s = int(seconds % 60)
    return f"{h}h {m}m {s}s"


def main():
    cfg = load_config()
    os.makedirs(os.path.dirname(cfg["audit_log"]), exist_ok=True)

    monitor = LogMonitor(cfg["log_path"])
    baseline = BaselineTracker(cfg)  # reads window sizes from config
    detector = AnomalyDetector(cfg, baseline)
    blocker = Blocker(cfg)  # reads unban schedule from config
    notifier = Notifier(cfg["slack_webhook"])
    audit = AuditLog(cfg["audit_log"])
    unbanner = Unbanner(blocker, notifier, audit, detector)  # clears flags on unban

    dashboard.start(cfg["dashboard"]["port"])
    unbanner.start()

    print(f"[{datetime.now(tz=timezone.utc).isoformat()}] HNG detector started")

    # --- baseline ticker: feed one sample per second ---
    _tick_counts = {"n": 0, "e": 0}
    _tick_lock = threading.Lock()
    _last_tick = [time.time()]

    def tick_baseline():
        while True:
            time.sleep(1)
            now = time.time()
            with _tick_lock:
                n, e = _tick_counts["n"], _tick_counts["e"]
                _tick_counts["n"] = 0
                _tick_counts["e"] = 0
            baseline.record(now, n, e)
            # log recalculation if it just happened
            if abs(now - baseline._last_recalc) < 1.5:
                audit.log(
                    "BASELINE_RECALC",
                    None,
                    condition="scheduled",
                    rate=n,
                    baseline=baseline.effective_mean,
                )

    threading.Thread(target=tick_baseline, daemon=True).start()

    # --- dashboard state updater ---
    def update_dash():
        while True:
            time.sleep(2)
            dashboard.update_state(
                {
                    "global_rps": detector.global_rps,
                    "top_ips": detector.get_top_ips(),
                    "banned_ips": blocker.get_banned(),
                    "effective_mean": baseline.effective_mean,
                    "effective_stddev": baseline.effective_stddev,
                    "cpu": psutil.cpu_percent(),
                    "mem": psutil.virtual_memory().percent,
                    "uptime": fmt_uptime(time.time() - START_TIME),
                }
            )

    threading.Thread(target=update_dash, daemon=True).start()

    # --- main log-tailing loop ---
    for entry in monitor.tail():
        status = int(entry.get("status", 200))
        is_err = status >= 400

        with _tick_lock:
            _tick_counts["n"] += 1
            if is_err:
                _tick_counts["e"] += 1

        anomaly = detector.record(entry)
        if anomaly is None:
            continue

        ts_str = datetime.fromtimestamp(anomaly["ts"], tz=timezone.utc).isoformat()
        print(
            f"[{ts_str}] ANOMALY type={anomaly['type']} ip={anomaly['ip']} "
            f"rate={anomaly['rate']:.2f} z={anomaly['z_score']:.2f}"
        )

        if anomaly["type"] == "ip":
            try:
                duration = blocker.ban(anomaly["ip"])
                notifier.send_ban(anomaly, duration)
                audit.log(
                    "BAN",
                    anomaly["ip"],
                    condition=f"z={anomaly['z_score']:.2f}",
                    rate=anomaly["rate"],
                    baseline=anomaly["mean"],
                    duration=duration,
                )
            except Exception as ex:
                print(f"[ERROR] ban failed: {ex}")
        else:
            notifier.send_global_alert(anomaly)
            audit.log(
                "GLOBAL_ALERT",
                None,
                condition=f"z={anomaly['z_score']:.2f}",
                rate=anomaly["rate"],
                baseline=anomaly["mean"],
            )


if __name__ == "__main__":
    main()

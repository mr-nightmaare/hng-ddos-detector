import threading
import time


class Unbanner:
    """
    Background thread that polls every 10 seconds for expired bans.

    On expiry it:
      1. Removes the iptables DROP rule  (blocker.unban)
      2. Clears the detector's flagged_ips entry  (detector.clear_flag)
         so the IP can be flagged again if it misbehaves after release.
      3. Fires a Slack unban notification  (notifier.send_unban)
      4. Writes a structured audit log entry  (audit.log)
    """

    def __init__(self, blocker, notifier, audit, detector):
        self.blocker = blocker
        self.notifier = notifier
        self.audit = audit
        self.detector = detector  # needed to clear flagged_ips on unban

    def start(self):
        t = threading.Thread(target=self._loop, daemon=True)
        t.start()

    def _loop(self):
        while True:
            time.sleep(10)
            for entry in self.blocker.get_banned():
                ip = entry["ip"]
                duration = entry["duration"]
                remaining = entry["remaining"]

                if duration == -1:
                    continue  # permanent ban — never expires

                if remaining <= 0:
                    self.blocker.unban(ip)
                    # Allow the detector to re-flag this IP if it attacks again
                    self.detector.clear_flag(ip)
                    self.notifier.send_unban(ip, duration)
                    self.audit.log(
                        "UNBAN",
                        ip,
                        condition="ban_expired",
                        rate=None,
                        baseline=None,
                        duration=duration,
                    )

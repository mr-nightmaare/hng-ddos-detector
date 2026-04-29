import threading, time

class Unbanner:
    """
    Background thread that checks every 10 seconds whether a ban has expired
    and calls blocker.unban() + notifier.send_unban() when it does.
    """
    def __init__(self, blocker, notifier, audit):
        self.blocker  = blocker
        self.notifier = notifier
        self.audit    = audit

    def start(self):
        t = threading.Thread(target=self._loop, daemon=True)
        t.start()

    def _loop(self):
        while True:
            time.sleep(10)
            now = time.time()
            for entry in self.blocker.get_banned():
                ip       = entry["ip"]
                duration = entry["duration"]
                remaining = entry["remaining"]

                if duration == -1:
                    continue   # permanent ban

                if remaining <= 0:
                    self.blocker.unban(ip)
                    self.notifier.send_unban(ip, duration)
                    self.audit.log("UNBAN", ip,
                                   condition="ban_expired",
                                   rate=None,
                                   baseline=None,
                                   duration=duration)

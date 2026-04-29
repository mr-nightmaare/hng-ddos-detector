import time, json, os
from collections import deque
from datetime import datetime

class LogMonitor:
    """
    Tails the Nginx JSON access log line by line.
    Uses file seek + inode check to handle log rotation.
    """
    def __init__(self, path):
        self.path = path
        self._file = None
        self._inode = None

    def _open(self):
        self._file = open(self.path, "r")
        self._file.seek(0, 2)          # seek to end on first open
        self._inode = os.stat(self.path).st_ino

    def tail(self):
        """Generator: yields parsed log dicts as they arrive."""
        while not os.path.exists(self.path):
            time.sleep(1)
        self._open()

        while True:
            # rotation check
            try:
                current_inode = os.stat(self.path).st_ino
            except FileNotFoundError:
                time.sleep(1)
                continue

            if current_inode != self._inode:
                self._file.close()
                self._open()

            line = self._file.readline()
            if not line:
                time.sleep(0.1)
                continue

            line = line.strip()
            if not line:
                continue

            try:
                entry = json.loads(line)
                # normalise source_ip — take first in X-Forwarded-For chain
                raw_ip = entry.get("source_ip", "")
                entry["source_ip"] = raw_ip.split(",")[0].strip() or "unknown"
                yield entry
            except json.JSONDecodeError:
                continue

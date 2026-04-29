import requests, time
from datetime import datetime, timezone

class Notifier:
    def __init__(self, webhook_url: str):
        self.webhook = webhook_url

    def _post(self, text: str):
        if not self.webhook or self.webhook.startswith("https://hooks.slack.com/services/YOUR"):
            return
        try:
            requests.post(self.webhook, json={"text": text}, timeout=5)
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    def send_ban(self, anomaly: dict, duration: int):
        ts  = datetime.fromtimestamp(anomaly["ts"], tz=timezone.utc).isoformat()
        dur = f"{duration}s" if duration != -1 else "PERMANENT"
        msg = (
            f":rotating_light: *IP BANNED* `{anomaly['ip']}`\n"
            f"> Condition: z-score={anomaly['z_score']:.2f} | "
            f"rate={anomaly['rate']:.2f} req/s | "
            f"baseline_mean={anomaly['mean']:.2f} | "
            f"baseline_stddev={anomaly['stddev']:.2f}\n"
            f"> Ban duration: {dur}\n"
            f"> Timestamp: {ts}"
        )
        self._post(msg)

    def send_unban(self, ip: str, duration: int):
        ts  = datetime.now(tz=timezone.utc).isoformat()
        msg = (
            f":white_check_mark: *IP UNBANNED* `{ip}`\n"
            f"> Original ban duration: {duration}s\n"
            f"> Timestamp: {ts}"
        )
        self._post(msg)

    def send_global_alert(self, anomaly: dict):
        ts  = datetime.fromtimestamp(anomaly["ts"], tz=timezone.utc).isoformat()
        msg = (
            f":warning: *GLOBAL TRAFFIC SPIKE*\n"
            f"> Condition: z-score={anomaly['z_score']:.2f} | "
            f"rate={anomaly['rate']:.2f} req/s | "
            f"baseline_mean={anomaly['mean']:.2f} | "
            f"baseline_stddev={anomaly['stddev']:.2f}\n"
            f"> Timestamp: {ts}"
        )
        self._post(msg)

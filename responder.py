from datetime import datetime


class ThreatResponder:
    def __init__(self, notify_channel: str = "console"):
        self.notify_channel = notify_channel
        self.blocked_ips: list[str] = []
        self.actions: list[dict] = []

    def respond(self, threats: list[dict]) -> list[dict]:
        for t in threats:
            ttype = t.get("type")
            if ttype == "malicious_ip":
                self._block_ip(t["ip"], t.get("malicious_engines", 0))
            elif ttype == "suspicious_dns":
                self._notify(
                    f"[ALERT] DNS anomaly: {t['src_ip']} -> {t['domain']} "
                    f"({t['count']} queries, severity={t['severity']})"
                )
            elif ttype == "vulnerability":
                self._notify(
                    f"[ALERT] Critical vulnerability {t.get('cve')} "
                    f"(CVSS={t.get('cvss')}) on {t.get('host', 'n/a')}: "
                    f"{t.get('description', '')}"
                )
        return self.actions

    def _block_ip(self, ip: str, engines: int):
        self.blocked_ips.append(ip)
        msg = f"[BLOCK] Simulated block for IP {ip} (detected by {engines} engines)"
        self.actions.append({
            "action": "block_ip",
            "ip": ip,
            "timestamp": datetime.now().isoformat(),
        })
        print(msg)
        # здесь можно вызвать iptables/firewalld/API cloud firewall

    def _notify(self, message: str):
        self.actions.append({
            "action": "notify",
            "message": message,
            "timestamp": datetime.now().isoformat(),
        })
        print(message)
        if self.notify_channel == "telegram":
            requests.post(f"https://api.telegram.org/bot{TOKEN}/sendMessage", ...)
            pass

import json
import os
from pathlib import Path

import requests

from constant import BASE_URL


class SuricataLogCollector:
    """Читает события из EVE JSON-лога Suricata."""

    def __init__(self, log_path: str):
        self.log_path = Path(log_path)

    def collect(self) -> list[dict]:
        if not self.log_path.exists():
            raise FileNotFoundError(f"Log not found: {self.log_path}")
        events = []
        with self.log_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return events


class VirusTotalCollector:
    """Проверка IP через VirusTotal API (v3). Без ключа — mock-режим."""
 

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.getenv("VT_API_KEY")
        self.headers = {"x-apikey": self.api_key} if self.api_key else {}

    def check_ip(self, ip: str) -> dict:
        if not self.api_key or self.api_key == "MOCK":
            return self._mock_ip(ip)
        try:
            r = requests.get(
                f"{self.BASE_URL}/ip_addresses/{ip}",
                headers=self.headers,
                timeout=10,
            )
            r.raise_for_status()
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            return {
                "ip": ip,
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": stats.get("harmless", 0),
                "score": malicious + suspicious,
            }
        except Exception as e:
            print(f"[VT] error for {ip}: {e} -> mock")
            return self._mock_ip(ip)

    @staticmethod
    def _mock_ip(ip: str) -> dict:
        """Детерминированный mock:
        последний октет нечётный => подозрительный."""
        try:
            last = int(ip.split(".")[-1])
        except Exception:
            last = 0
        if last % 2 == 1:
            malicious, suspicious, harmless = 5, 2, 70
        else:
            malicious, suspicious, harmless = 0, 0, 72
        return {
            "ip": ip,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "score": malicious + suspicious,
        }
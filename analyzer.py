from collections import Counter

from constant import HIGH_CVSS_THRESHOLD, DNS_QUERY_THRESHOLD


class ThreatAnalyzer:
    def __init__(self, events: list[dict], vt_results: dict, vulns: list[dict]):
        self.events = events
        self.vt_results = vt_results
        self.vulns = vulns

    def find_suspicious_dns(self) -> list[dict]:
        counter = Counter()
        for e in self.events:
            if e.get("event_type") == "dns":
                domain = (e.get("dns") or {}).get("rrname", "").rstrip(".")
                src = e.get("src_ip")
                if domain and src:
                    counter[(src, domain)] += 1

        out = []
        for (src, domain), count in counter.items():
            if count >= DNS_QUERY_THRESHOLD:
                out.append({
                    "type": "suspicious_dns",
                    "src_ip": src,
                    "domain": domain,
                    "count": count,
                    "severity": "high" if count > 20 else "medium",
                })
        return out

    def find_malicious_ips(self) -> list[dict]:
        out = []
        for ip, res in self.vt_results.items():
            if res.get("score", 0) >= 3:
                out.append({
                    "type": "malicious_ip",
                    "ip": ip,
                    "malicious_engines": res["malicious"],
                    "suspicious_engines": res["suspicious"],
                    "severity": "high" if res["malicious"] >= 5 else "medium",
                })
        return out

    def find_high_cvss_vulns(self) -> list[dict]:
        return [
            v for v in self.vulns if v.get("cvss", 0) >= HIGH_CVSS_THRESHOLD
        ]

    def run(self) -> dict:
        dns = self.find_suspicious_dns()
        ips = self.find_malicious_ips()
        vulns = self.find_high_cvss_vulns()
        return {
            "suspicious_dns": dns,
            "malicious_ips": ips,
            "high_cvss_vulns": vulns,
            "all_threats": dns + ips + vulns,
        }

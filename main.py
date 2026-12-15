import ipaddress
import json
from datetime import datetime
from pathlib import Path

from analyzer import ThreatAnalyzer
from collector import SuricataLogCollector, VirusTotalCollector
from constant import  SURICATA_LOG, VULNS_FILE
from report import ReportBuilder
from responder import ThreatResponder


def is_external(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def main():
    print("=== Automated Threat Monitoring & Response ===\n")

    # ---------- 1) СБОР ДАННЫХ ----------
    print("[1] Collecting data ...")
    events = SuricataLogCollector(SURICATA_LOG).collect()
    print(f"    Loaded {len(events)} events from {SURICATA_LOG}")

    external_ips = set()
    for e in events:
        for key in ("src_ip", "dest_ip"):
            ip = e.get(key)
            if ip and is_external(ip):
                external_ips.add(ip)

    vt = VirusTotalCollector()  # ключ: env VT_API_KEY (иначе mock)
    vt_results = {ip: vt.check_ip(ip) for ip in external_ips}
    print(f"    Checked {len(vt_results)} external IPs via VirusTotal API")

    vulns = []
    if Path(VULNS_FILE).exists():
        vulns = json.loads(Path(VULNS_FILE).read_text(encoding="utf-8"))
        for v in vulns:
            v["type"] = "vulnerability"
    print(f"    Loaded {len(vulns)} vulnerabilities (Vulners-like feed)")

    # ---------- 2) АНАЛИЗ ----------
    print("\n[2] Analyzing ...")
    analysis = ThreatAnalyzer(events, vt_results, vulns).run()
    print(f"    Suspicious DNS  : {len(analysis['suspicious_dns'])}")
    print(f"    Malicious IPs   : {len(analysis['malicious_ips'])}")
    print(f"    High-CVSS vulns : {len(analysis['high_cvss_vulns'])}")

    # ---------- 3) РЕАГИРОВАНИЕ ----------
    print("\n[3] Responding ...")
    responder = ThreatResponder(
        notify_channel="console",
        chain="INPUT",
        blocked_file="blocked_ips.json",
        # dry_run берётся из env DRY_RUN (по умолчанию True)
    )
    actions = responder.respond(analysis["all_threats"])
    print(f"    Actions taken   : {len(actions)}")
    print(f"    Blocked IPs now : {len(responder.blocked_ips)}")

    # ---------- 4) ОТЧЁТ + ГРАФИК ----------
    print("\n[4] Building report & chart ...")
    report = {
        "generated_at": datetime.now().isoformat(),
        "summary": {
            "events_processed": len(events),
            "external_ips_checked": len(vt_results),
            "suspicious_dns": len(analysis["suspicious_dns"]),
            "malicious_ips": len(analysis["malicious_ips"]),
            "high_cvss_vulns": len(analysis["high_cvss_vulns"]),
            "actions_taken": len(actions),
            "blocked_ips_total": len(responder.blocked_ips),
        },
        "threats": analysis,
        "actions": actions,
        "blocked_ips": responder.blocked_ips,
        "vt_results": vt_results,
    }

    rb = ReportBuilder("report.json", "threats.csv", "chart.png")
    rb.save_json(report)
    rb.save_csv(analysis["all_threats"])
    rb.build_chart(analysis, actions)

    # ---------- 5) УВЕДОМЛЕНИЕ ПО ПОЧТЕ ----------
    print("\n[5] Sending summary email ...")
    responder.send_summary_email()

    print("\n=== Done ===")



if __name__ == "__main__":
    main()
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
    print("=Прога по мониторингу угроз и реагирование на них=\n")

    # ---------- 1) СБОР ДАННЫХ ----------
    print("[1] Сбор данных...")
    events = SuricataLogCollector(SURICATA_LOG).collect()
    print(f"Загрузка {len(events)} событий из файла {SURICATA_LOG}")

    external_ips = set()
    for e in events:
        for key in ("src_ip", "dest_ip"):
            ip = e.get(key)
            if ip and is_external(ip):
                external_ips.add(ip)

    vt = VirusTotalCollector()
    vt_results = {ip: vt.check_ip(ip) for ip in external_ips}
    print(f"Проверка {len(vt_results)} IP-адреса через VirusTotal API")

    vulns = []
    if Path(VULNS_FILE).exists():
        vulns = json.loads(Path(VULNS_FILE).read_text(encoding="utf-8"))
        for v in vulns:
            v["type"] = "vulnerability"
    print(f"Загрузка {len(vulns)} уязвимостей (Vulners-like feed)")

    # ---------- 2) АНАЛИЗ ----------
    print("\n[2] Начало анализа...")
    analysis = ThreatAnalyzer(events, vt_results, vulns).run()
    print(f"Подозрительный DNS: {len(analysis['suspicious_dns'])}")
    print(f"Вредоносныq IP-адрес: {len(analysis['malicious_ips'])}")
    print(
        f"""Уязвимости с высоким уровнем опасности: {
            len(analysis['high_cvss_vulns'])
        }"""
    )

    # ---------- 3) РЕАГИРОВАНИЕ ----------
    print("\n[3] Реагирование...")
    responder = ThreatResponder(
        notify_channel="console",
        chain="INPUT",
        blocked_file="blocked_ips.json",
        # dry_run берётся из env DRY_RUN (по умолчанию True)
    )
    actions = responder.respond(analysis["all_threats"])
    print(f"Принятые меры: {len(actions)}")
    print(f"Заблокированы IP-адреса: {len(responder.blocked_ips)}")

    # ---------- 4) ОТЧЁТ + ГРАФИК ----------
    print("\n[4] Формирование отчета и графика...")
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
    print("\n[5] Отправка письма на почту..")
    responder.send_summary_email()

    print("\n===Конец!===")



if __name__ == "__main__":
    main()

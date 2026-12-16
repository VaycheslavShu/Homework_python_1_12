import json
from collections import Counter
import pandas as pd
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


class ReportBuilder:
    def __init__(self, report_path="report.json", csv_path="threats.csv",
                 graph_path="chart.png"):
        self.report_path = Path(report_path)
        self.csv_path = Path(csv_path)
        self.graph_path = Path(graph_path)

    def save_json(self, data: dict):
        self.report_path.write_text(
            json.dumps(data, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        print(f"Отчет сохранен-> {self.report_path}")

    def save_csv(self, threats: list[dict]):
        if not threats:
            print("Угроз нет — CSV-файл не создан.")
            return
        df = pd.DataFrame(threats)
        df.to_csv(self.csv_path, index=False, encoding="utf-8")
        print(f"CSV файл сохранен-> {self.csv_path}")

    def build_chart(self, analysis: dict, actions: list[dict]):
        dns = analysis["suspicious_dns"]
        vulns = analysis["high_cvss_vulns"]

        ip_counter = Counter({t["src_ip"]: t["count"] for t in dns})
        cvss_values = [v["cvss"] for v in vulns]

        fig, axes = plt.subplots(1, 2, figsize=(13, 5))

        # --- График 1: топ-5 IP по числу подозрительных DNS-запросов
        if ip_counter:
            top = ip_counter.most_common(5)
            ips = [ip for ip, _ in top][::-1]
            counts = [c for _, c in top][::-1]
            axes[0].barh(ips, counts, color="tomato")
            axes[0].set_title("Топ-5 IP по числу подозрительных DNS-запросов")
            axes[0].set_xlabel("Количество запросов")
        else:
            axes[0].text(
                0.5, 0.5, "Нет DNS аномалий", ha="center", va="center"
            )
            axes[0].axis("off")

        # --- График 2: распределение CVSS
        if cvss_values:
            bins = min(max(len(cvss_values), 3), 10)
            axes[1].hist(cvss_values, bins=bins, color="steelblue",
                         edgecolor="black")
            axes[1].set_title(
                "CVSS распредление по степени угрозы (high severity)"
            )
            axes[1].set_xlabel("CVSS")
            axes[1].set_ylabel("Количество")
        else:
            axes[1].text(0.5, 0.5, "Нет высоких-CVSS",
                         ha="center", va="center")
            axes[1].axis("off")

        plt.tight_layout()
        plt.savefig(self.graph_path, dpi=120)
        plt.close()
        print(f"График сохранен-> {self.graph_path}")
from __future__ import annotations

import json
import os
import smtplib
import subprocess
import sys
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path


SMTP_HOST = os.getenv("SMTP_HOST", "smtp.yandex.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "465"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")
EMAIL_FROM = os.getenv("EMAIL_FROM", SMTP_USER)
EMAIL_TO = os.getenv("EMAIL_TO", "vashulika@edu.hse.ru")
DRY_RUN = os.getenv("DRY_RUN", "true").lower() in ("1", "true", "yes")


class ThreatResponder:
    def __init__(
        self,
        notify_channel: str = "console",
        chain: str = "INPUT",
        blocked_file: str = "blocked_ips.json",
        dry_run: bool | None = None,
    ):
        self.notify_channel = notify_channel
        self.chain = chain
        self.blocked_file = Path(blocked_file)
        self.dry_run = DRY_RUN if dry_run is None else dry_run

        self.blocked_ips: list[str] = self._load_blocked()
        self.actions: list[dict] = []
        self._email_buffer: list[str] = []

        if self.dry_run:
            print("[responder] DRY-RUN: команды iptables будут только печататься "
                  "(экспортируйте DRY_RUN=false и запускайте под root)")
        else:
            print(f"[responder] LIVE: iptables chain={self.chain}")

    # ---------- персистентность ----------
    def _load_blocked(self) -> list[str]:
        if self.blocked_file.exists():
            try:
                data = json.loads(self.blocked_file.read_text(encoding="utf-8"))
                return data.get("blocked_ips", [])
            except Exception:
                return []
        return []

    def _save_blocked(self):
        self.blocked_file.write_text(
            json.dumps(
                {
                    "updated_at": datetime.now().isoformat(),
                    "blocked_ips": self.blocked_ips,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    # ---------- iptables helpers ----------
    def _iptables_rule_exists(self, ip: str) -> bool:
        """True, если правило уже присутствует (требует прав root при CHECK)."""
        try:
            r = subprocess.run(
                ["iptables", "-C", self.chain, "-s", ip, "-j", "DROP"],
                capture_output=True,
                text=True,
            )
            return r.returncode == 0
        except FileNotFoundError:
            return False

    def _iptables_add_rule(self, ip: str) -> bool:
        cmd = ["iptables", "-I", self.chain, "1", "-s", ip, "-j", "DROP"]
        if self.dry_run:
            print(f"[DRY-RUN] {' '.join(cmd)}")
            return True
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            print(f"[iptables] rule added: {self.chain} DROP {ip}")
            return True
        except FileNotFoundError:
            print("[iptables] binary not found — установите пакет iptables",
                  file=sys.stderr)
            return False
        except subprocess.CalledProcessError as e:
            print(f"[iptables] ERROR for {ip}: {e.stderr.strip()}", file=sys.stderr)
            return False

    def unblock_ip(self, ip: str):
        """Удалить правило блокировки и запись из списка."""
        cmd = ["iptables", "-D", self.chain, "-s", ip, "-j", "DROP"]
        if self.dry_run:
            print(f"[DRY-RUN] {' '.join(cmd)}")
        else:
            subprocess.run(cmd, capture_output=True, text=True)
        if ip in self.blocked_ips:
            self.blocked_ips.remove(ip)
            self._save_blocked()
            print(f"[unblock] {ip} removed")

    # ---------- публичный API ----------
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
        # idempotency: уже в нашем списке
        if ip in self.blocked_ips:
            print(f"[BLOCK] {ip} already tracked — skip")
            return

        # уже в iptables (например, добавлено вне скрипта)
        if self._iptables_rule_exists(ip):
            self.blocked_ips.append(ip)
            self._save_blocked()
            msg = f"[BLOCK] {ip} already in iptables chain {self.chain} — tracked"
            print(msg)
            self._email_buffer.append(msg)
            self.actions.append({
                "action": "block_ip_already_present",
                "ip": ip,
                "timestamp": datetime.now().isoformat(),
            })
            return

        # пробуем добавить
        ok = self._iptables_add_rule(ip)
        if ok:
            self.blocked_ips.append(ip)
            self._save_blocked()
            msg = (f"[BLOCK] IP {ip} blocked in chain {self.chain} "
                   f"(VT engines: {engines})")
        else:
            msg = (f"[BLOCK-FAIL] IP {ip} — не удалось добавить правило "
                   f"(нужен root / iptables отсутствует)")

        print(msg)
        self._email_buffer.append(msg)
        self.actions.append({
            "action": "block_ip" if ok else "block_ip_failed",
            "ip": ip,
            "success": ok,
            "vt_engines": engines,
            "timestamp": datetime.now().isoformat(),
        })

    def _notify(self, message: str):
        self.actions.append({
            "action": "notify",
            "message": message,
            "timestamp": datetime.now().isoformat(),
        })
        print(message)
        self._email_buffer.append(message)

    # ---------- email ----------
    def send_summary_email(self):
        """Отправить одно сводное письмо со всеми действиями."""
        if not self._email_buffer:
            print("[email] no events to report — skip")
            return

        if not SMTP_USER or not SMTP_PASS:
            print("[email] SMTP_USER / SMTP_PASS не заданы — письмо не отправлено")
            return

        subject = (
            f"[Threat Monitor] {len(self._email_buffer)} event(s) "
            f"@ {datetime.now():%Y-%m-%d %H:%M}"
        )
        body = (
            "Automated threat monitoring report\n"
            f"Generated: {datetime.now().isoformat()}\n"
            f"Dry-run: {self.dry_run}\n"
            f"Blocked IPs (total): {len(self.blocked_ips)}\n\n"
            + "\n".join(self._email_buffer)
        )

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = EMAIL_FROM
        msg["To"] = EMAIL_TO
        msg.set_content(body, charset="utf-8")

        try:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=15) as s:
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
            print(f"[email] sent -> {EMAIL_TO}")
        except smtplib.SMTPAuthenticationError as e:
            print(f"[email] auth failed: {e}", file=sys.stderr)
            print("[email] используйте app-password / пароль приложения", file=sys.stderr)
        except Exception as e:
            print(f"[email] ERROR: {e}", file=sys.stderr)
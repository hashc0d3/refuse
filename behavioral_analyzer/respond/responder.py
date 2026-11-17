from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import subprocess
import sys

from behavioral_analyzer.config import Settings
from behavioral_analyzer.detect.paths import is_global_ip, normalize_name
from behavioral_analyzer.models import Alert

logger = logging.getLogger(__name__)

PROTECTED_NAMES = {
    "systemd",
    "init",
    "kernel",
    "kthreadd",
    "system",
    "idle",
    "xorg",
    "xwayland",
    "gnome-shell",
    "kwin_wayland",
    "csrss",
    "wininit",
    "services",
    "lsass",
}

COLORS = {
    "critical": "\033[91m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
}
RESET = "\033[0m"


def suspend_allowed(pid: int, name: str, own_pids: set[int]) -> bool:
    if pid <= 1 or pid in own_pids:
        return False
    return normalize_name(name) not in PROTECTED_NAMES


def block_allowed(ip: str) -> bool:
    return is_global_ip(ip)


def remote_ips(alert: Alert) -> list[str]:
    found: list[str] = []
    for item in alert.evidence.get("remotes") or []:
        host = str(item).rsplit(":", 1)[0].strip("[]")
        if host and host not in found:
            found.append(host)
    return found


class Responder:
    def __init__(self, settings: Settings, echo: bool = True):
        self.settings = settings
        self.echo = echo
        self.path = settings.log_dir / "alerts.jsonl"
        self._color = bool(echo and sys.stdout.isatty())

    def handle(self, alerts: list[Alert]) -> None:
        for alert in alerts:
            self._write(alert)
            if self.echo:
                print(self.format_alert(alert), flush=True)
            if self.settings.respond_notify:
                self._notify(alert)
            if self.settings.respond_suspend:
                self._suspend(alert)
            if self.settings.respond_block_ip:
                for ip in remote_ips(alert):
                    self._block(ip)

    def format_alert(self, alert: Alert) -> str:
        head = (
            f"[{alert.severity.upper()}] {alert.timestamp} {alert.rule_id} "
            f"pid={alert.pid} {alert.process_name}"
        )
        if self._color:
            head = f"{COLORS.get(alert.severity, '')}{head}{RESET}"
        lines = [head, f"  {alert.title}. {alert.message}"]
        if alert.chain:
            lines.append(f"  Цепочка: {alert.chain}")
        return "\n".join(lines)

    def _write(self, alert: Alert) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")
        except OSError as exc:
            logger.error("не удалось записать журнал тревог: %s", exc)

    def _notify(self, alert: Alert) -> None:
        binary = shutil.which("notify-send")
        if not binary:
            return
        text = f"{alert.title}. {alert.message}"[:240]
        subprocess.run([binary, "--urgency=critical", "Поведенческий анализатор", text], check=False)

    def _suspend(self, alert: Alert) -> None:
        if os.name != "posix":
            logger.info("приостановка процесса доступна только в Linux, pid=%s пропущен", alert.pid)
            return
        if not suspend_allowed(alert.pid, alert.process_name, self.settings.own_pids):
            logger.info("приостановка pid=%s запрещена предохранителем", alert.pid)
            return
        try:
            os.kill(alert.pid, signal.SIGSTOP)
            logger.warning("процесс %s приостановлен (SIGSTOP). Продолжить: kill -CONT %s", alert.pid, alert.pid)
        except OSError as exc:
            logger.error("не удалось приостановить pid=%s: %s", alert.pid, exc)

    def _block(self, ip: str) -> None:
        if not block_allowed(ip):
            logger.info("IP %s не блокируется: допускаются только глобальные адреса", ip)
            return
        if os.name != "posix" or shutil.which("iptables") is None:
            logger.info("iptables недоступен, адрес %s не заблокирован", ip)
            return
        result = subprocess.run(
            ["iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP"],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            logger.warning("исходящие пакеты на %s запрещены правилом iptables", ip)
        else:
            logger.error("iptables не принял блокировку %s: %s", ip, result.stderr.strip())

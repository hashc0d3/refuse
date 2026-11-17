from __future__ import annotations

import threading
from datetime import datetime

import pandas as pd

from behavioral_analyzer.models import Alert


def summarize(alerts: list[dict]) -> dict:
    if not alerts:
        return {"total": 0, "by_rule": {}, "by_severity": {}}
    frame = pd.DataFrame(alerts)
    by_rule = frame.groupby("rule_id").size().astype(int).to_dict() if "rule_id" in frame else {}
    by_severity = (
        frame.groupby("severity").size().astype(int).to_dict() if "severity" in frame else {}
    )
    return {
        "total": int(len(frame)),
        "by_rule": {str(key): int(value) for key, value in by_rule.items()},
        "by_severity": {str(key): int(value) for key, value in by_severity.items()},
    }


class StateStore:
    def __init__(self):
        self._lock = threading.Lock()
        self.alerts: list[dict] = []
        self.processes: list[dict] = []
        self.started = datetime.now().astimezone().isoformat(timespec="seconds")
        self.ticks = 0

    def add_alerts(self, alerts: list[Alert]) -> None:
        if not alerts:
            return
        with self._lock:
            self.alerts.extend(alert.to_dict() for alert in alerts)
            del self.alerts[:-500]

    def set_processes(self, rows: list[dict]) -> None:
        with self._lock:
            self.processes = rows
            self.ticks += 1

    def snapshot(self) -> dict:
        with self._lock:
            alerts = list(self.alerts)
            processes = list(self.processes)
            ticks = self.ticks
            started = self.started
        return {
            "started_at": started,
            "ticks": ticks,
            "alerts": list(reversed(alerts[-200:])),
            "processes": processes[:80],
            "stats": summarize(alerts),
        }

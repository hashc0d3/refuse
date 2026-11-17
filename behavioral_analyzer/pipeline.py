from __future__ import annotations

import os
import time

from behavioral_analyzer.collect.merge import attach_children
from behavioral_analyzer.config import Settings
from behavioral_analyzer.detect.isolation_forest import IsolationForestDetector
from behavioral_analyzer.detect.paths import is_input_path, is_sensitive, path_is_staging
from behavioral_analyzer.detect.rules import evaluate_rules
from behavioral_analyzer.models import Alert, Observation, ProcessView, format_chain
from behavioral_analyzer.respond.responder import Responder
from behavioral_analyzer.state import StateStore


class _Hist:
    def __init__(self) -> None:
        self.files: dict[str, float] = {}
        self.inputs: set[str] = set()
        self.input_until = 0.0
        self.ts = 0.0


class Deduper:
    def __init__(self, window: float):
        self.window = window
        self.seen: dict[tuple[str, int], float] = {}

    def filter(self, alerts: list[Alert]) -> list[Alert]:
        now = time.time()
        kept: list[Alert] = []
        for alert in alerts:
            key = (alert.rule_id, alert.pid)
            previous = self.seen.get(key)
            if previous is not None and now - previous < self.window:
                continue
            self.seen[key] = now
            kept.append(alert)
        return kept


def summarize_view(view: ProcessView, settings: Settings) -> dict:
    obs = view.obs
    flagged: list[str] = []
    for path in sorted(set(view.seen_paths) | set(view.input_paths)):
        if (
            is_input_path(path)
            or path_is_staging(path, settings.staging_prefixes)
            or is_sensitive(path, settings.sensitive_markers)
        ):
            flagged.append(path)
    remotes = [f"{conn.raddr}:{conn.rport}" for conn in obs.connections if conn.raddr]
    return {
        "pid": obs.pid,
        "ppid": obs.ppid,
        "name": obs.name,
        "exe": obs.exe,
        "user": obs.username,
        "chain": view.chain,
        "n_open_files": len(view.seen_paths),
        "n_connections": len(remotes),
        "reads_input": bool(view.input_paths),
        "flagged_paths": flagged[:6],
        "remotes": remotes[:6],
    }


class Pipeline:
    def __init__(
        self,
        settings: Settings,
        collector,
        detector: IsolationForestDetector,
        responder: Responder,
        store: StateStore,
    ):
        self.settings = settings
        self.collector = collector
        self.detector = detector
        self.responder = responder
        self.store = store
        self.deduper = Deduper(settings.dedupe_seconds)
        self.history: dict[int, _Hist] = {}

    def tick(self) -> list[Alert]:
        self._refresh_own_pids()
        observations = attach_children(self.collector.collect())
        views = self._views(observations)
        hard: list[Alert] = []
        hard_pids: set[int] = set()
        for view in views:
            found = evaluate_rules(view, self.settings)
            if found:
                hard.extend(found)
                hard_pids.add(view.obs.pid)
        ml_alerts = self.detector.score_views(views, hard_pids)
        alerts = self.deduper.filter([*hard, *ml_alerts])
        blocked = set(hard_pids)
        blocked.update(alert.pid for alert in ml_alerts)
        self.detector.observe_benign(views, blocked)
        self.responder.handle(alerts)
        self.store.add_alerts(alerts)
        self.store.set_processes([summarize_view(view, self.settings) for view in views])
        return alerts

    def _refresh_own_pids(self) -> None:
        self.settings.own_pids.add(os.getpid())
        try:
            import psutil

            for child in psutil.Process().children(recursive=True):
                self.settings.own_pids.add(child.pid)
        except Exception:
            return

    def _views(self, observations: list[Observation]) -> list[ProcessView]:
        now = time.time()
        by_pid = {item.pid: item for item in observations}
        alive = set(by_pid)
        memory = self.settings.file_memory_seconds
        views: list[ProcessView] = []
        for obs in observations:
            hist = self.history.setdefault(obs.pid, _Hist())
            for path in obs.open_paths:
                hist.files[path] = now
            for path, seen in list(hist.files.items()):
                if now - seen > memory:
                    del hist.files[path]
            if obs.input_paths:
                hist.inputs = set(obs.input_paths)
                hist.input_until = now + 30
            elif now > hist.input_until:
                hist.inputs = set()
            hist.ts = now
            inputs = set(obs.input_paths)
            if now <= hist.input_until:
                inputs |= hist.inputs
            views.append(
                ProcessView(
                    obs=obs,
                    seen_paths=frozenset(hist.files),
                    input_paths=frozenset(inputs),
                    chain=format_chain(obs, by_pid),
                )
            )
        for pid, hist in list(self.history.items()):
            if pid not in alive and now - hist.ts > memory:
                del self.history[pid]
        return views

from __future__ import annotations

import logging

from behavioral_analyzer.collect.auditd import AuditTail
from behavioral_analyzer.collect.bpftrace import BpftraceRunner
from behavioral_analyzer.collect.merge import merge_observations, raw_events_to_observations
from behavioral_analyzer.collect.psutil_collector import PsutilCollector
from behavioral_analyzer.config import Settings
from behavioral_analyzer.models import Observation

logger = logging.getLogger(__name__)


class CompositeCollector:
    def __init__(self, settings: Settings, use_bpftrace: bool = False):
        self.psutil = PsutilCollector()
        self.audit = AuditTail(settings.auditd_log)
        self.bpf = (
            BpftraceRunner(settings.bpftrace_path, settings.bpftrace_script) if use_bpftrace else None
        )

    def collect(self) -> list[Observation]:
        try:
            live = self.psutil.collect()
        except Exception:
            logger.exception("сбор процессов через psutil не удался")
            live = []
        extras = raw_events_to_observations(self.audit.poll())
        if self.bpf is not None:
            extras.extend(raw_events_to_observations(self.bpf.poll()))
        return merge_observations(live, extras)

    def close(self) -> None:
        if self.bpf is not None:
            self.bpf.close()

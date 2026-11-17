from __future__ import annotations

from collections import Counter
from dataclasses import replace

from behavioral_analyzer.collect.events import RawEvent
from behavioral_analyzer.models import Observation


def union_observations(left: Observation, right: Observation) -> Observation:
    return Observation(
        pid=left.pid,
        ppid=left.ppid or right.ppid,
        name=left.name or right.name,
        exe=left.exe or right.exe,
        cmdline=left.cmdline or right.cmdline,
        username=left.username or right.username,
        cwd=left.cwd or right.cwd,
        open_paths=tuple(dict.fromkeys((*left.open_paths, *right.open_paths))),
        input_paths=tuple(dict.fromkeys((*left.input_paths, *right.input_paths))),
        connections=tuple(dict.fromkeys((*left.connections, *right.connections))),
        children=max(left.children, right.children),
        cpu_percent=max(left.cpu_percent, right.cpu_percent),
        num_fds=max(left.num_fds, right.num_fds),
        create_time=left.create_time or right.create_time,
        source=left.source if left.source != "audit" else right.source or left.source,
        files_checked=left.files_checked or right.files_checked,
    )


def raw_events_to_observations(events: list[RawEvent]) -> list[Observation]:
    merged: dict[int, Observation] = {}
    for event in events:
        if event.pid <= 0:
            continue
        current = Observation(
            pid=event.pid,
            ppid=0,
            name=event.comm or "unknown",
            exe=event.exe,
            cmdline=event.exe or event.comm,
            open_paths=tuple(dict.fromkeys(event.paths)),
            input_paths=tuple(dict.fromkeys(event.input_paths)),
            connections=tuple(event.connections),
            source="audit",
        )
        existing = merged.get(event.pid)
        merged[event.pid] = current if existing is None else union_observations(existing, current)
    return list(merged.values())


def merge_observations(live: list[Observation], extras: list[Observation]) -> list[Observation]:
    by_pid = {item.pid: item for item in live}
    for extra in extras:
        current = by_pid.get(extra.pid)
        by_pid[extra.pid] = extra if current is None else union_observations(current, extra)
    return list(by_pid.values())


def attach_children(observations: list[Observation]) -> list[Observation]:
    counts = Counter(item.ppid for item in observations)
    return [replace(item, children=max(item.children, counts[item.pid])) for item in observations]

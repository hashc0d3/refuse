from __future__ import annotations

from dataclasses import dataclass, field

from behavioral_analyzer.models import Connection


@dataclass
class RawEvent:
    pid: int
    comm: str
    exe: str = ""
    paths: list[str] = field(default_factory=list)
    input_paths: list[str] = field(default_factory=list)
    connections: list[Connection] = field(default_factory=list)

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class Connection:
    laddr: str
    lport: int
    raddr: str
    rport: int
    status: str


@dataclass
class Observation:
    pid: int
    ppid: int
    name: str
    exe: str = ""
    cmdline: str = ""
    username: str = ""
    cwd: str = ""
    open_paths: tuple[str, ...] = ()
    input_paths: tuple[str, ...] = ()
    connections: tuple[Connection, ...] = ()
    children: int = 0
    cpu_percent: float = 0.0
    num_fds: int = 0
    create_time: float = 0.0
    source: str = "psutil"
    files_checked: bool = True


@dataclass
class ProcessView:
    obs: Observation
    seen_paths: frozenset[str]
    input_paths: frozenset[str]
    chain: str


@dataclass
class Alert:
    timestamp: str
    severity: str
    rule_id: str
    title: str
    message: str
    pid: int
    process_name: str
    exe: str
    chain: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def format_chain(obs: Observation, by_pid: dict[int, Observation], depth: int = 6) -> str:
    parts: list[str] = []
    current: Observation | None = obs
    seen: set[int] = set()
    while current is not None and len(parts) < depth and current.pid not in seen:
        seen.add(current.pid)
        parts.append(f"{current.name}({current.pid})")
        if current.ppid == current.pid:
            break
        current = by_pid.get(current.ppid)
    return " ← ".join(parts)

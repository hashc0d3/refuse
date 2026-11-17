from __future__ import annotations

import re
from pathlib import Path

from behavioral_analyzer.collect.events import RawEvent
from behavioral_analyzer.detect.paths import is_input_path
from behavioral_analyzer.models import Connection

RECORD_RE = re.compile(r"type=(\w+)\s+msg=audit\(([^)]+)\):(.*)")
FIELD_RE = re.compile(r'(\w+)=(".*?"|\S+)')


def parse_sockaddr(hexstr: str) -> tuple[str, int] | None:
    cleaned = (hexstr or "").strip().strip('"')
    if len(cleaned) < 16 or len(cleaned) % 2:
        return None
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return None
    if len(raw) < 8:
        return None
    family = int.from_bytes(raw[0:2], "little")
    if family != 2:
        return None
    port = int.from_bytes(raw[2:4], "big")
    ip = ".".join(str(byte) for byte in raw[4:8])
    return ip, port


def parse_audit_chunk(text: str) -> list[RawEvent]:
    groups: dict[str, list[dict[str, str]]] = {}
    order: list[str] = []
    for line in text.splitlines():
        match = RECORD_RE.search(line.strip())
        if not match:
            continue
        audit_id, rest = match.group(2), match.group(3)
        fields = {key: value.strip('"') for key, value in FIELD_RE.findall(rest)}
        if audit_id not in groups:
            groups[audit_id] = []
            order.append(audit_id)
        groups[audit_id].append(fields)

    events: list[RawEvent] = []
    for audit_id in order:
        records = groups[audit_id]
        merged: dict[str, str] = {}
        paths: list[str] = []
        sockaddr: tuple[str, int] | None = None
        key = ""
        for fields in records:
            if fields.get("key", "").startswith("bha_"):
                key = fields["key"]
            name = fields.get("name")
            if name and name != "(null)":
                paths.append(name)
            if "saddr" in fields:
                sockaddr = parse_sockaddr(fields["saddr"])
            merged.update(fields)
        if not key.startswith("bha_"):
            continue
        pid_text = merged.get("pid", "")
        if not pid_text.isdigit():
            continue
        event = RawEvent(
            pid=int(pid_text),
            comm=merged.get("comm") or "unknown",
            exe=merged.get("exe") or "",
        )
        if key == "bha_exec" and event.exe:
            event.paths.append(event.exe)
        for path in paths:
            if is_input_path(path):
                event.input_paths.append(path)
            else:
                event.paths.append(path)
        if key == "bha_connect" and sockaddr is not None:
            ip, port = sockaddr
            event.connections.append(Connection("", 0, ip, port, "AUDIT"))
        events.append(event)
    return events


class AuditTail:
    """Читает только новые записи audit.log, чтобы не поднимать старые тревоги."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.pos: int | None = None

    def poll(self) -> list[RawEvent]:
        if not self.path.is_file():
            return []
        size = self.path.stat().st_size
        if self.pos is None or self.pos > size:
            self.pos = size
            return []
        with self.path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(self.pos)
            chunk = handle.read()
            self.pos = handle.tell()
        if not chunk.strip():
            return []
        return parse_audit_chunk(chunk)

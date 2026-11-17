from __future__ import annotations

import logging
import queue
import re
import shutil
import subprocess
import threading
from pathlib import Path

from behavioral_analyzer.collect.events import RawEvent
from behavioral_analyzer.detect.paths import is_input_path
from behavioral_analyzer.models import Connection

logger = logging.getLogger(__name__)

LINE_RE = re.compile(r"^(EXEC|OPEN|CONNECT) (\d+) (\S+)(?: (.*))?$")


def parse_bpf_line(line: str) -> RawEvent | None:
    match = LINE_RE.match(line.strip())
    if not match:
        return None
    kind, pid_text, comm, payload = match.group(1), match.group(2), match.group(3), match.group(4) or ""
    pid = int(pid_text)
    if kind == "EXEC":
        return RawEvent(pid=pid, comm=comm, exe=payload, paths=[payload] if payload else [])
    if kind == "OPEN":
        if is_input_path(payload):
            return RawEvent(pid=pid, comm=comm, paths=[payload], input_paths=[payload])
        return RawEvent(pid=pid, comm=comm, paths=[payload] if payload else [])
    parts = payload.split()
    connections: list[Connection] = []
    if len(parts) >= 2 and parts[1].isdigit():
        connections.append(Connection("", 0, parts[0], int(parts[1]), "BPF"))
    return RawEvent(pid=pid, comm=comm, connections=connections)


class BpftraceRunner:
    def __init__(self, binary: str, script: Path):
        self.binary = binary
        self.script = Path(script)
        self.queue: queue.Queue[RawEvent] = queue.Queue()
        self.proc: subprocess.Popen[str] | None = None
        self._started = False
        self._failed = False

    def start(self) -> bool:
        if self._started or self._failed:
            return self._started
        if not self.script.is_file() or shutil.which(self.binary) is None:
            logger.warning("bpftrace недоступен, сбор через BPF пропущен")
            self._failed = True
            return False
        try:
            self.proc = subprocess.Popen(
                [self.binary, str(self.script)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
        except OSError as exc:
            logger.warning("не удалось запустить bpftrace: %s", exc)
            self._failed = True
            return False
        self._started = True
        threading.Thread(target=self._read, daemon=True).start()
        return True

    def _read(self) -> None:
        if self.proc is None or self.proc.stdout is None:
            return
        for line in self.proc.stdout:
            event = parse_bpf_line(line)
            if event is not None:
                self.queue.put(event)

    def poll(self) -> list[RawEvent]:
        if not self._started:
            self.start()
        items: list[RawEvent] = []
        while True:
            try:
                items.append(self.queue.get_nowait())
            except queue.Empty:
                break
        return items

    def close(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()

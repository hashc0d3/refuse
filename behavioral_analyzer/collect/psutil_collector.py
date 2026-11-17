from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path

from behavioral_analyzer.collect.procfs import read_fd_targets
from behavioral_analyzer.detect.paths import is_input_path
from behavioral_analyzer.models import Connection, Observation

logger = logging.getLogger(__name__)


def _endpoint(addr) -> tuple[str, int]:
    if not addr:
        return "", 0
    ip = getattr(addr, "ip", None)
    port = getattr(addr, "port", None)
    if ip is None and isinstance(addr, tuple) and len(addr) >= 2:
        ip, port = addr[0], addr[1]
    if not ip:
        return "", 0
    return str(ip), int(port or 0)


def _unique(items: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(item for item in items if item))


class PsutilCollector:
    """Срез процессов.

    В Linux дескрипторы читаются из /proc для всех pid. В Windows полный обход
    файловых хендлов занимает десятки секунд, поэтому файлы читаются у процессов
    с соединениями и у небольшой смены остальных.
    """

    def __init__(self, proc_root: Path | None = None):
        self.proc_root = proc_root or Path("/proc")
        self._cursor = 0
        self._slow_until: dict[tuple[int, float], float] = {}

    def collect(self) -> list[Observation]:
        import psutil

        grouped = self._connections(psutil)
        procs = []
        for proc in psutil.process_iter(
            ["pid", "ppid", "name", "username", "create_time", "exe", "cmdline"]
        ):
            if proc.info.get("pid"):
                procs.append(proc)
        use_procfs = self._use_procfs()
        chosen = {proc.info["pid"] for proc in procs} if use_procfs else self._file_sample(procs, grouped)
        observations: list[Observation] = []
        for proc in procs:
            info = proc.info
            pid = int(info["pid"])
            try:
                observations.append(
                    self._one(
                        psutil,
                        proc,
                        info,
                        grouped.get(pid, ()),
                        read_files=pid in chosen,
                        use_procfs=use_procfs,
                    )
                )
            except (psutil.Error, OSError):
                continue
        return observations

    def _use_procfs(self) -> bool:
        return (self.proc_root / "self" / "fd").is_dir() or (self.proc_root / "1" / "fd").is_dir()

    def _file_sample(self, procs, grouped: dict[int, tuple[Connection, ...]]) -> set[int]:
        connected: list[int] = []
        rest: list[int] = []
        for proc in procs:
            pid = int(proc.info["pid"])
            if pid in grouped:
                connected.append(pid)
            else:
                rest.append(pid)
        extra: list[int] = []
        if rest:
            start = self._cursor % len(rest)
            count = min(8, len(rest))
            extra = [rest[(start + offset) % len(rest)] for offset in range(count)]
            self._cursor = start + count
        return set(connected + extra)

    def _open_files_bounded(self, proc) -> tuple[list[str], bool]:
        try:
            created = float(proc.create_time())
        except Exception:
            created = 0.0
        key = (int(proc.pid), created)
        if self._slow_until.get(key, 0.0) > time.monotonic():
            return [], False
        box: dict[str, list[str]] = {}

        def work() -> None:
            try:
                box["paths"] = [item.path for item in proc.open_files()]
            except Exception:
                box["paths"] = []

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        thread.join(0.45)
        if thread.is_alive():
            self._slow_until[key] = time.monotonic() + 120
            return [], False
        return box.get("paths", []), True

    def _one(
        self,
        psutil,
        proc,
        info: dict,
        connections: tuple[Connection, ...],
        read_files: bool,
        use_procfs: bool,
    ) -> Observation:
        pid = int(info["pid"])
        cmdline_raw = info.get("cmdline") or []
        if isinstance(cmdline_raw, list):
            cmdline = " ".join(str(part) for part in cmdline_raw)
        else:
            cmdline = str(cmdline_raw)
        exe = info.get("exe") or ""
        exe_link = self.proc_root / str(pid) / "exe"
        if exe_link.exists():
            try:
                exe = os.readlink(exe_link)
            except OSError:
                pass
        cwd = ""
        try:
            cwd = proc.cwd() or ""
        except (psutil.Error, OSError):
            cwd = ""
        paths: list[str] = []
        files_ok = False
        if read_files and use_procfs:
            paths.extend(read_fd_targets(pid, self.proc_root))
            files_ok = True
        elif read_files:
            found, files_ok = self._open_files_bounded(proc)
            paths.extend(found)
        inputs = [path for path in paths if is_input_path(path)]
        regular = [path for path in paths if not is_input_path(path)]
        cpu = 0.0
        try:
            cpu = float(proc.cpu_percent(interval=None) or 0.0)
        except (psutil.Error, OSError):
            cpu = 0.0
        num_fds = len(paths)
        if use_procfs:
            try:
                num_fds = int(proc.num_fds())
            except (psutil.Error, OSError, AttributeError):
                num_fds = len(paths)
        return Observation(
            pid=pid,
            ppid=int(info.get("ppid") or 0),
            name=str(info.get("name") or ""),
            exe=str(exe or ""),
            cmdline=cmdline,
            username=str(info.get("username") or ""),
            cwd=str(cwd or ""),
            open_paths=_unique(regular),
            input_paths=_unique(inputs),
            connections=connections,
            cpu_percent=cpu,
            num_fds=num_fds,
            create_time=float(info.get("create_time") or 0.0),
            source="psutil",
            files_checked=files_ok,
        )

    def _connections(self, psutil) -> dict[int, tuple[Connection, ...]]:
        grouped: dict[int, list[Connection]] = {}
        try:
            self._pack(grouped, psutil.net_connections(kind="inet"), fallback_pid=None)
        except (psutil.Error, OSError) as exc:
            logger.debug("общий список соединений недоступен: %s", exc)
            for proc in psutil.process_iter(["pid"]):
                pid = proc.info.get("pid")
                if not pid:
                    continue
                try:
                    self._pack(grouped, proc.net_connections(kind="inet"), fallback_pid=int(pid))
                except (psutil.Error, OSError):
                    continue
        return {pid: tuple(items) for pid, items in grouped.items()}

    @staticmethod
    def _pack(grouped: dict[int, list[Connection]], connections, fallback_pid: int | None) -> None:
        for conn in connections:
            pid = getattr(conn, "pid", None) or fallback_pid
            if not pid or not getattr(conn, "raddr", None):
                continue
            remote_ip, remote_port = _endpoint(conn.raddr)
            local_ip, local_port = _endpoint(getattr(conn, "laddr", None))
            if not remote_ip:
                continue
            grouped.setdefault(int(pid), []).append(
                Connection(local_ip, local_port, remote_ip, remote_port, str(conn.status))
            )

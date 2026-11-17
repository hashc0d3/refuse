from __future__ import annotations

from behavioral_analyzer.config import RULE_EXFIL, RULE_EXEC, RULE_INPUT, RULE_ML, RULE_QUIET
from behavioral_analyzer.models import Connection, Observation

PID_STAGING = 41001
PID_INPUT = 41002
PID_QUIET = 41003
PID_EXFIL = 41004
PID_ML = 41005
PID_MASQUERADE = 41006
PID_BROWSER = 41007

EXPECTED = {
    PID_STAGING: RULE_EXEC,
    PID_INPUT: RULE_INPUT,
    PID_QUIET: RULE_QUIET,
    PID_EXFIL: RULE_EXFIL,
    PID_ML: RULE_ML,
    PID_MASQUERADE: RULE_EXFIL,
}
CLEAN_PIDS = {1, 800, PID_BROWSER}


def _conn(local_port: int, ip: str, port: int) -> Connection:
    return Connection("192.0.2.10", local_port, ip, port, "ESTABLISHED")


def demo_observations() -> list[Observation]:
    """Один снимок системы: нормальные процессы и шесть подозрительных."""
    browser_conns = tuple(_conn(41000 + index, f"203.0.113.{index}", 443) for index in range(1, 16))
    outlier_conns = tuple(
        _conn(46000 + index, f"198.51.100.{(index % 20) + 1}", 443) for index in range(40)
    )
    return [
        Observation(
            pid=1,
            ppid=0,
            name="systemd",
            exe="/usr/lib/systemd/systemd",
            cmdline="/usr/lib/systemd/systemd",
            username="root",
        ),
        Observation(
            pid=800,
            ppid=1,
            name="bash",
            exe="/usr/bin/bash",
            cmdline="bash",
            username="user",
            cwd="/home/user",
        ),
        Observation(
            pid=PID_BROWSER,
            ppid=800,
            name="firefox",
            exe="/usr/lib/firefox/firefox",
            cmdline="firefox",
            username="user",
            open_paths=("/home/user/.mozilla/firefox/profile/places.sqlite",),
            connections=browser_conns,
            cpu_percent=6,
            num_fds=40,
        ),
        Observation(
            pid=PID_STAGING,
            ppid=800,
            name="evil",
            exe="/tmp/evil",
            cmdline="/tmp/evil",
            username="user",
        ),
        Observation(
            pid=PID_INPUT,
            ppid=800,
            name="python",
            exe="/usr/bin/python3",
            cmdline="python3 /opt/tools/reader.py",
            username="user",
            input_paths=("/dev/input/event0",),
        ),
        Observation(
            pid=PID_QUIET,
            ppid=800,
            name="gedit",
            exe="/usr/bin/gedit",
            cmdline="gedit /home/user/notes.txt",
            username="user",
            open_paths=("/home/user/notes.txt",),
            connections=(_conn(45500, "203.0.113.50", 443),),
        ),
        Observation(
            pid=PID_EXFIL,
            ppid=800,
            name="python",
            exe="/usr/bin/python3",
            cmdline="python3 /opt/tools/send.py",
            username="user",
            open_paths=("/home/user/secret_marker.txt",),
            connections=(_conn(45501, "198.51.100.10", 8443),),
        ),
        Observation(
            pid=PID_ML,
            ppid=800,
            name="updater",
            exe="/usr/bin/updater",
            cmdline="updater " + ("a" * 180),
            username="user",
            open_paths=tuple(f"/var/lib/updater/file{index}" for index in range(70)),
            connections=outlier_conns,
            children=20,
            cpu_percent=92,
            num_fds=120,
        ),
        Observation(
            pid=PID_MASQUERADE,
            ppid=800,
            name="firefox",
            exe="/usr/lib/firefox/firefox",
            cmdline="firefox",
            username="user",
            open_paths=("/home/user/.ssh/id_rsa", "/home/user/secret_marker.txt"),
            connections=(_conn(47000, "203.0.113.80", 443),),
            cpu_percent=4,
            num_fds=20,
        ),
    ]


class FrameCollector:
    def __init__(self, frames: list[list[Observation]]):
        self.frames = frames
        self.index = 0

    def collect(self) -> list[Observation]:
        if self.index >= len(self.frames):
            return []
        frame = self.frames[self.index]
        self.index += 1
        return frame

    def close(self) -> None:
        return None

from __future__ import annotations

import os
from pathlib import Path

from behavioral_analyzer.detect.paths import is_input_path


def read_fd_targets(pid: int, proc_root: Path = Path("/proc")) -> list[str]:
    directory = proc_root / str(pid) / "fd"
    if not directory.is_dir():
        return []
    targets: list[str] = []
    for entry in directory.iterdir():
        try:
            targets.append(os.readlink(entry))
        except OSError:
            continue
    return targets


def classify_fd_targets(targets: list[str]) -> tuple[list[str], list[str]]:
    inputs: list[str] = []
    others: list[str] = []
    for target in targets:
        if is_input_path(target):
            inputs.append(target)
        else:
            others.append(target)
    return inputs, others

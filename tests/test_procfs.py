import os
from pathlib import Path

import pytest

from behavioral_analyzer.collect.procfs import classify_fd_targets, read_fd_targets


def test_classify_input_devices():
    inputs, others = classify_fd_targets(
        ["/dev/input/event0", "/home/user/secret_marker.txt", "socket:[12]"]
    )
    assert inputs == ["/dev/input/event0"]
    assert "/home/user/secret_marker.txt" in others


def test_read_fd_targets(tmp_path: Path):
    folder = tmp_path / "42" / "fd"
    folder.mkdir(parents=True)
    link = folder / "4"
    try:
        os.symlink("/dev/input/event3", link)
    except OSError:
        pytest.skip("в этой среде нельзя создавать символические ссылки")
    assert read_fd_targets(42, tmp_path) == ["/dev/input/event3"]

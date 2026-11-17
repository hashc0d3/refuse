from __future__ import annotations

import random

import pandas as pd

from behavioral_analyzer.config import Settings
from behavioral_analyzer.detect.paths import (
    is_loopback,
    is_sensitive,
    name_in,
    staging_hit,
)
from behavioral_analyzer.models import ProcessView

FEATURE_COLUMNS = [
    "exe_in_staging",
    "reads_input",
    "n_open_files",
    "n_sensitive_files",
    "n_connections",
    "n_remote_conns",
    "n_children",
    "is_quiet_name",
    "fd_count",
    "cpu_percent",
    "cmdline_len",
    "known_network_app",
    "has_net_and_sensitive",
]

FEATURE_LABELS = {
    "exe_in_staging": "запуск из временного каталога",
    "reads_input": "чтение устройства ввода",
    "n_open_files": "число открытых файлов",
    "n_sensitive_files": "число чувствительных файлов",
    "n_connections": "число сетевых соединений",
    "n_remote_conns": "число внешних соединений",
    "n_children": "число дочерних процессов",
    "is_quiet_name": "имя тихой программы",
    "fd_count": "число дескрипторов",
    "cpu_percent": "загрузка CPU",
    "cmdline_len": "длина командной строки",
    "known_network_app": "известное сетевое приложение",
    "has_net_and_sensitive": "сеть вместе с чувствительным файлом",
}


def vectorize(view: ProcessView, settings: Settings) -> dict:
    obs = view.obs
    paths = list(view.seen_paths)
    sensitive = [path for path in paths if is_sensitive(path, settings.sensitive_markers)]
    connections = [conn for conn in obs.connections if conn.raddr]
    remote = [conn for conn in connections if not is_loopback(conn.raddr)]
    return {
        "exe_in_staging": int(bool(staging_hit(obs.exe, obs.cmdline, settings.staging_prefixes))),
        "reads_input": int(bool(view.input_paths)),
        "n_open_files": len(paths),
        "n_sensitive_files": len(sensitive),
        "n_connections": len(connections),
        "n_remote_conns": len(remote),
        "n_children": int(obs.children),
        "is_quiet_name": int(name_in(obs.name, settings.quiet_processes)),
        "fd_count": int(max(obs.num_fds, len(paths))),
        "cpu_percent": float(obs.cpu_percent),
        "cmdline_len": len(obs.cmdline or ""),
        "known_network_app": int(name_in(obs.name, settings.network_allowlist)),
        "has_net_and_sensitive": int(bool(sensitive) and bool(connections)),
    }


def ml_suppressed(view: ProcessView, vector: dict, settings: Settings) -> bool:
    """Не слать в модель заведомо штатные сочетания, чтобы не шуметь на Xorg и браузере."""
    trusted_net = (
        vector["known_network_app"] == 1
        and vector["n_sensitive_files"] == 0
        and vector["reads_input"] == 0
        and vector["exe_in_staging"] == 0
    )
    if trusted_net:
        return True
    if name_in(view.obs.name, settings.input_allowlist) and vector["reads_input"] == 1:
        suspicious_extra = (
            vector["n_sensitive_files"]
            or vector["exe_in_staging"]
            or vector["n_remote_conns"]
            or vector["has_net_and_sensitive"]
        )
        if not suspicious_extra:
            return True
    quiet_offline = (
        vector["is_quiet_name"] == 1
        and vector["n_connections"] == 0
        and vector["n_sensitive_files"] == 0
        and vector["exe_in_staging"] == 0
        and vector["reads_input"] == 0
        and vector["n_open_files"] < 30
    )
    if quiet_offline:
        return True
    # Много сокетов без других странностей — обычная картина для VPN и мессенджера.
    # Модель оставляем для сочетаний вроде «куча файлов + дети + CPU».
    return (
        vector["n_sensitive_files"] == 0
        and vector["reads_input"] == 0
        and vector["exe_in_staging"] == 0
        and vector["has_net_and_sensitive"] == 0
        and vector["n_children"] < 10
        and vector["cpu_percent"] < 50
        and vector["n_open_files"] < 45
    )


def frame_from_rows(rows: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS)


def synthetic_baseline() -> pd.DataFrame:
    """Стартовая норма, пока на машине ещё нет своей истории безопасных процессов."""
    rng = random.Random(42)
    rows: list[dict] = []

    def row(**overrides) -> dict:
        base = {column: 0 for column in FEATURE_COLUMNS}
        base.update(overrides)
        return base

    for _ in range(280):
        files = rng.randrange(0, 18)
        conns = rng.randrange(0, 3)
        rows.append(
            row(
                n_open_files=files,
                n_connections=conns,
                n_remote_conns=rng.randrange(0, conns + 1),
                n_children=rng.randrange(0, 4),
                fd_count=files + rng.randrange(4, 24),
                cpu_percent=round(rng.uniform(0, 18), 2),
                cmdline_len=rng.randrange(4, 70),
            )
        )
    for _ in range(80):
        files = rng.randrange(8, 40)
        conns = rng.randrange(12, 70)
        rows.append(
            row(
                n_open_files=files,
                n_connections=conns,
                n_remote_conns=rng.randrange(conns // 3, conns + 1),
                n_children=rng.randrange(0, 6),
                fd_count=files + rng.randrange(10, 40),
                cpu_percent=round(rng.uniform(1, 35), 2),
                cmdline_len=rng.randrange(20, 120),
                known_network_app=1,
            )
        )
    for _ in range(50):
        conns = rng.randrange(8, 45)
        rows.append(
            row(
                n_open_files=rng.randrange(0, 12),
                n_connections=conns,
                n_remote_conns=rng.randrange(conns // 2, conns + 1),
                n_children=rng.randrange(0, 3),
                fd_count=rng.randrange(8, 40),
                cpu_percent=round(rng.uniform(0, 8), 2),
                cmdline_len=rng.randrange(10, 90),
            )
        )
    for _ in range(40):
        files = rng.randrange(1, 8)
        rows.append(
            row(
                n_open_files=files,
                is_quiet_name=1,
                fd_count=files + rng.randrange(3, 12),
                cpu_percent=round(rng.uniform(0, 8), 2),
                cmdline_len=rng.randrange(4, 40),
            )
        )
    return frame_from_rows(rows)

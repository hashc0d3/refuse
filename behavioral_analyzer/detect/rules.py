from __future__ import annotations

from datetime import datetime

from behavioral_analyzer.config import RULE_EXFIL, RULE_EXEC, RULE_INPUT, RULE_QUIET, Settings
from behavioral_analyzer.detect.paths import (
    is_loopback,
    is_sensitive,
    name_in,
    remote_endpoints,
    staging_hit,
)
from behavioral_analyzer.models import Alert, ProcessView


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _base(view: ProcessView, settings: Settings) -> dict:
    obs = view.obs
    return {
        "exe": obs.exe,
        "cmdline": (obs.cmdline or "")[:300],
        "user": obs.username,
        "paths": sorted(view.seen_paths)[:30],
        "remotes": remote_endpoints(obs.connections),
    }


def evaluate_rules(view: ProcessView, settings: Settings) -> list[Alert]:
    obs = view.obs
    if obs.pid in settings.own_pids:
        return []

    alerts: list[Alert] = []
    evidence = _base(view, settings)
    launched = staging_hit(obs.exe, obs.cmdline, settings.staging_prefixes)
    if launched:
        alerts.append(
            Alert(
                timestamp=_now(),
                severity="high",
                rule_id=RULE_EXEC,
                title="Запуск из временного каталога",
                message=(
                    f"Процесс «{obs.name}» запущен из временного каталога: {launched}. "
                    "В /tmp, /var/tmp и /dev/shm обычно не должно быть исполняемых файлов."
                ),
                pid=obs.pid,
                process_name=obs.name,
                exe=obs.exe,
                chain=view.chain,
                evidence={**evidence, "staging_path": launched},
            )
        )

    if view.input_paths and not name_in(obs.name, settings.input_allowlist):
        devices = ", ".join(sorted(view.input_paths))
        alerts.append(
            Alert(
                timestamp=_now(),
                severity="critical",
                rule_id=RULE_INPUT,
                title="Чтение клавиатуры посторонним процессом",
                message=(
                    f"Процесс «{obs.name}» читает устройство ввода ({devices}). "
                    "Имя не входит в список системных программ ввода (Xorg, libinput и композиторы)."
                ),
                pid=obs.pid,
                process_name=obs.name,
                exe=obs.exe,
                chain=view.chain,
                evidence={**evidence, "input_paths": sorted(view.input_paths)},
            )
        )

    endpoints = remote_endpoints(obs.connections)
    if endpoints and name_in(obs.name, settings.quiet_processes):
        outer = [item for item in endpoints if not is_loopback(item.rsplit(":", 1)[0])]
        alerts.append(
            Alert(
                timestamp=_now(),
                severity="critical" if outer else "high",
                rule_id=RULE_QUIET,
                title="Тихая программа открыла сеть",
                message=(
                    f"Процесс «{obs.name}» похож на текстовый редактор и держит сетевые соединения: "
                    + ", ".join(endpoints)
                    + "."
                ),
                pid=obs.pid,
                process_name=obs.name,
                exe=obs.exe,
                chain=view.chain,
                evidence=evidence,
            )
        )

    sensitive = sorted(
        path for path in view.seen_paths if is_sensitive(path, settings.sensitive_markers)
    )
    # Список сетевых программ не освобождает от проверки: браузер с ключом SSH
    # и открытым соединением — тот же канал утечки, только под чужим именем.
    if sensitive and endpoints:
        outer = [item for item in endpoints if not is_loopback(item.rsplit(":", 1)[0])]
        shown = ", ".join(sensitive[:5])
        alerts.append(
            Alert(
                timestamp=_now(),
                severity="critical" if outer else "high",
                rule_id=RULE_EXFIL,
                title="Файл и сеть в одном процессе",
                message=(
                    f"Процесс «{obs.name}» открывал чувствительные файлы ({shown}) "
                    f"и одновременно сетевые соединения: {', '.join(endpoints)}."
                ),
                pid=obs.pid,
                process_name=obs.name,
                exe=obs.exe,
                chain=view.chain,
                evidence={**evidence, "sensitive_paths": sensitive[:20]},
            )
        )
    return alerts

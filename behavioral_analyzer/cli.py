from __future__ import annotations

import argparse
import logging
import sys
import time
from collections import Counter
from pathlib import Path

from behavioral_analyzer.config import Settings, load_settings, project_root
from behavioral_analyzer.demo.scenario import CLEAN_PIDS, EXPECTED, FrameCollector, demo_observations
from behavioral_analyzer.detect.isolation_forest import IsolationForestDetector
from behavioral_analyzer.pipeline import Pipeline
from behavioral_analyzer.respond.responder import Responder
from behavioral_analyzer.state import StateStore


def _stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="behavioral-analyzer",
        description="Поведенческий анализатор процессов: кейлоггеры и каналы утечки.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    monitor = sub.add_parser("monitor", help="Следить за текущей системой")
    _common(monitor)
    monitor.add_argument("--cycles", type=int, default=0, help="Сколько срезов снять. 0 — без остановки")
    monitor.add_argument("--interval", type=float, default=None, help="Пауза между срезами, секунды")
    monitor.add_argument("--bpftrace", action="store_true", help="Дополнительно запустить deploy/probes.bt")
    monitor.add_argument("--web", action="store_true", help="Открыть локальную сводку в браузере")
    monitor.add_argument(
        "--respond",
        default=None,
        help="Действия через запятую: notify, suspend, block-ip. По умолчанию берутся из config.yaml",
    )

    demo = sub.add_parser("demo", help="Прогнать учебный снимок и проверить, что тревоги на месте")
    _common(demo)
    demo.add_argument("--web", action="store_true", help="Показать результат в локальной сводке")
    demo.add_argument(
        "--web-seconds",
        type=float,
        default=0,
        help="Сколько секунд держать сводку. 0 и --web — пока не нажмут Ctrl+C",
    )

    train = sub.add_parser("train", help="Обучить Isolation Forest на стартовой норме и сохранить модель")
    _common(train)
    return parser


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", type=Path, default=None, help="Путь к config.yaml")
    parser.add_argument("--verbose", action="store_true")


def _settings(path: Path | None) -> Settings:
    root = project_root()
    config_path = path
    if config_path is None:
        candidate = root / "config.yaml"
        config_path = candidate if candidate.exists() else None
    return load_settings(config_path, root)


def _logging(settings: Settings, verbose: bool) -> None:
    settings.log_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(settings.log_dir / "analyzer.log", encoding="utf-8"),
        ],
    )


def _apply_respond(settings: Settings, raw: str | None) -> None:
    if raw is None:
        return
    chosen = {item.strip() for item in raw.split(",") if item.strip()}
    unknown = chosen - {"notify", "suspend", "block-ip"}
    if unknown:
        raise SystemExit(f"Неизвестные действия: {', '.join(sorted(unknown))}")
    settings.respond_notify = "notify" in chosen
    settings.respond_suspend = "suspend" in chosen
    settings.respond_block_ip = "block-ip" in chosen


def _detector(settings: Settings, *, fresh: bool, persist: bool) -> IsolationForestDetector:
    detector = IsolationForestDetector(settings, persist=persist)
    if settings.enable_ml and not fresh and detector.load():
        return detector
    if settings.enable_ml:
        detector.fit_baseline()
        if persist:
            detector.save()
    return detector


def _banner(settings: Settings, mode: str) -> None:
    actions = []
    if settings.respond_notify:
        actions.append("уведомление")
    if settings.respond_suspend:
        actions.append("пауза процесса")
    if settings.respond_block_ip:
        actions.append("блокировка глобального IP")
    action_text = ", ".join(actions) if actions else "только журнал"
    print(f"Поведенческий анализатор, режим «{mode}».")
    print(f"Журнал: {settings.log_dir / 'alerts.jsonl'}")
    print(f"Ответ: {action_text}.")


def run_demo(settings: Settings, echo: bool = True) -> tuple[int, list]:
    store = StateStore()
    responder = Responder(settings, echo=echo)
    detector = _detector(settings, fresh=True, persist=False)
    pipeline = Pipeline(
        settings,
        FrameCollector([demo_observations()]),
        detector,
        responder,
        store,
    )
    alerts = pipeline.tick()
    found: dict[int, set[str]] = {}
    for alert in alerts:
        found.setdefault(alert.pid, set()).add(alert.rule_id)
    missing = []
    for pid, rule_id in EXPECTED.items():
        if rule_id not in found.get(pid, set()):
            missing.append(f"pid {pid}: нет {rule_id}")
    unexpected = sorted(pid for pid in CLEAN_PIDS if pid in found)
    if echo:
        counts = Counter(alert.rule_id for alert in alerts)
        print(f"Тревог в учебном снимке: {len(alerts)}")
        for rule_id, count in sorted(counts.items()):
            print(f"  {rule_id}: {count}")
    if missing or unexpected:
        if echo:
            for item in missing:
                print(f"Ошибка проверки: {item}")
            if unexpected:
                print(f"Лишние тревоги по спокойным pid: {unexpected}")
        return 2, alerts
    if echo:
        print("Учебный снимок разобран: все ожидаемые тревоги на месте.")
    return 0, alerts


def main(argv: list[str] | None = None) -> int:
    _stdio()
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "train":
        settings = _settings(args.config)
        _logging(settings, False)
        detector = _detector(settings, fresh=True, persist=True)
        print(f"Модель сохранена: {settings.model_path}")
        return 0 if detector.model is not None else 1

    settings = _settings(getattr(args, "config", None))
    _logging(settings, bool(getattr(args, "verbose", False)))
    if args.command == "demo":
        _banner(settings, "демонстрация")
        code, _alerts = _run_demo_maybe_web(settings, args.web)
        if args.web and code == 0:
            if args.web_seconds > 0:
                time.sleep(args.web_seconds)
            else:
                print("Сводка открыта. Остановка: Ctrl+C.")
                try:
                    while True:
                        time.sleep(1)
                except KeyboardInterrupt:
                    print("\nОстановлено.")
        return code

    _apply_respond(settings, args.respond)
    if args.interval is not None:
        settings.interval_seconds = args.interval
    from behavioral_analyzer.collect.composite import CompositeCollector

    _banner(settings, "наблюдение")
    store = StateStore()
    if args.web:
        from behavioral_analyzer.web.server import start_web

        _server, port = start_web(store, settings)
        print(f"Сводка: http://{settings.web_host}:{port}/")
    collector = CompositeCollector(settings, use_bpftrace=args.bpftrace)
    pipeline = Pipeline(
        settings,
        collector,
        _detector(settings, fresh=False, persist=True),
        Responder(settings, echo=True),
        store,
    )
    cycles = args.cycles
    try:
        while True:
            pipeline.tick()
            if cycles:
                cycles -= 1
                if cycles <= 0:
                    break
            time.sleep(settings.interval_seconds)
    except KeyboardInterrupt:
        print("\nОстановлено.")
    finally:
        collector.close()
    return 0


def _run_demo_maybe_web(settings: Settings, use_web: bool) -> tuple[int, list]:
    if not use_web:
        return run_demo(settings, echo=True)
    from behavioral_analyzer.web.server import start_web

    store = StateStore()
    server, port = start_web(store, settings)
    responder = Responder(settings, echo=True)
    pipeline = Pipeline(
        settings,
        FrameCollector([demo_observations()]),
        _detector(settings, fresh=True, persist=False),
        responder,
        store,
    )
    alerts = pipeline.tick()
    found: dict[int, set[str]] = {}
    for alert in alerts:
        found.setdefault(alert.pid, set()).add(alert.rule_id)
    missing = [f"pid {pid}: нет {rule_id}" for pid, rule_id in EXPECTED.items() if rule_id not in found.get(pid, set())]
    unexpected = sorted(pid for pid in CLEAN_PIDS if pid in found)
    counts = Counter(alert.rule_id for alert in alerts)
    print(f"Тревог в учебном снимке: {len(alerts)}")
    for rule_id, count in sorted(counts.items()):
        print(f"  {rule_id}: {count}")
    print(f"Сводка: http://{settings.web_host}:{port}/")
    if missing or unexpected:
        for item in missing:
            print(f"Ошибка проверки: {item}")
        if unexpected:
            print(f"Лишние тревоги по спокойным pid: {unexpected}")
        return 2, alerts
    print("Учебный снимок разобран: все ожидаемые тревоги на месте.")
    # server удерживается демоном, пока жив процесс
    del server
    return 0, alerts

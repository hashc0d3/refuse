from behavioral_analyzer.config import RULE_EXFIL, Settings
from behavioral_analyzer.demo.scenario import CLEAN_PIDS, EXPECTED, FrameCollector, demo_observations
from behavioral_analyzer.detect.isolation_forest import IsolationForestDetector
from behavioral_analyzer.models import Connection, Observation
from behavioral_analyzer.pipeline import Pipeline
from behavioral_analyzer.respond.responder import Responder
from behavioral_analyzer.state import StateStore


def pipeline_for(tmp_path, frames):
    settings = Settings(
        log_dir=tmp_path,
        model_path=tmp_path / "iforest.joblib",
        respond_notify=False,
        respond_suspend=False,
        respond_block_ip=False,
        dedupe_seconds=60,
        file_memory_seconds=120,
    )
    detector = IsolationForestDetector(settings, persist=False)
    detector.fit_baseline()
    store = StateStore()
    pipe = Pipeline(settings, FrameCollector(frames), detector, Responder(settings, echo=False), store)
    return pipe, store


def test_demo_snapshot_covers_every_required_signal(tmp_path):
    pipe, store = pipeline_for(tmp_path, [demo_observations()])
    alerts = pipe.tick()
    found: dict[int, set[str]] = {}
    for alert in alerts:
        found.setdefault(alert.pid, set()).add(alert.rule_id)
    for pid, rule_id in EXPECTED.items():
        assert rule_id in found.get(pid, set())
    assert CLEAN_PIDS.isdisjoint(found)
    assert store.snapshot()["stats"]["total"] == len(alerts)
    assert (tmp_path / "alerts.jsonl").is_file()


def test_file_opened_earlier_still_correlates_with_later_connection(tmp_path):
    first = [
        Observation(
            pid=555,
            ppid=1,
            name="python",
            exe="/usr/bin/python3",
            cmdline="python3 send.py",
            open_paths=("/home/user/secret_marker.txt",),
        )
    ]
    second = [
        Observation(
            pid=555,
            ppid=1,
            name="python",
            exe="/usr/bin/python3",
            cmdline="python3 send.py",
            connections=(Connection("127.0.0.1", 3333, "127.0.0.1", 18765, "ESTABLISHED"),),
        )
    ]
    pipe, _store = pipeline_for(tmp_path, [first, second])
    assert pipe.tick() == []
    alerts = pipe.tick()
    assert RULE_EXFIL in {alert.rule_id for alert in alerts}

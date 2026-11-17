from behavioral_analyzer.config import RULE_ML, Settings
from behavioral_analyzer.demo.scenario import PID_BROWSER, PID_ML, demo_observations
from behavioral_analyzer.detect.isolation_forest import IsolationForestDetector
from behavioral_analyzer.models import Connection, Observation, ProcessView


def as_view(obs: Observation) -> ProcessView:
    return ProcessView(obs, frozenset(obs.open_paths), frozenset(obs.input_paths), obs.name)


def test_forest_flags_outlier_and_skips_ordinary_shapes():
    settings = Settings(enable_ml=True)
    detector = IsolationForestDetector(settings, persist=False)
    detector.fit_baseline()
    by_pid = {item.pid: item for item in demo_observations()}
    outlier = detector.score_views([as_view(by_pid[PID_ML])], set())
    browser = detector.score_views([as_view(by_pid[PID_BROWSER])], set())
    display = detector.score_views(
        [
            as_view(
                Observation(
                    pid=90,
                    ppid=1,
                    name="Xorg",
                    exe="/usr/lib/xorg/Xorg",
                    input_paths=("/dev/input/event0",),
                )
            )
        ],
        set(),
    )
    busy_daemon = detector.score_views(
        [
            as_view(
                Observation(
                    pid=91,
                    ppid=1,
                    name="routex",
                    exe="/usr/sbin/routex",
                    cmdline="routex --daemon",
                    connections=tuple(
                        Connection("10.0.0.8", 20000 + index, f"203.0.113.{index}", 443, "ESTABLISHED")
                        for index in range(1, 21)
                    ),
                    num_fds=24,
                )
            )
        ],
        set(),
    )
    vpn = detector.score_views(
        [
            as_view(
                Observation(
                    pid=92,
                    ppid=1,
                    name="routex",
                    exe="/usr/sbin/routex",
                    cmdline="routex",
                    connections=tuple(
                        Connection("10.0.0.8", 30000 + index, f"198.51.100.{(index % 20) + 1}", 443, "ESTABLISHED")
                        for index in range(126)
                    ),
                    num_fds=30,
                )
            )
        ],
        set(),
    )
    assert [alert.rule_id for alert in outlier] == [RULE_ML]
    assert browser == []
    assert display == []
    assert busy_daemon == []
    assert vpn == []
    assert "score=" in outlier[0].message

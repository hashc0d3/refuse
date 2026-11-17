from behavioral_analyzer.config import RULE_EXFIL, RULE_EXEC, RULE_INPUT, RULE_QUIET, Settings, load_settings, project_root
from behavioral_analyzer.detect.paths import path_is_staging
from behavioral_analyzer.detect.rules import evaluate_rules
from behavioral_analyzer.models import Connection, Observation, ProcessView


def view(obs: Observation) -> ProcessView:
    return ProcessView(
        obs=obs,
        seen_paths=frozenset(obs.open_paths),
        input_paths=frozenset(obs.input_paths),
        chain=f"{obs.name}({obs.pid})",
    )


def rules(obs: Observation, settings: Settings | None = None) -> set[str]:
    return {alert.rule_id for alert in evaluate_rules(view(obs), settings or Settings())}


def test_staging_executable_and_deleted_suffix():
    assert RULE_EXEC in rules(Observation(pid=10, ppid=1, name="evil", exe="/tmp/evil"))
    assert RULE_EXEC in rules(
        Observation(pid=11, ppid=1, name="evil", exe="/tmp/evil (deleted)", cmdline="/tmp/evil")
    )
    assert RULE_EXEC in rules(
        Observation(
            pid=12,
            ppid=1,
            name="python",
            exe="/usr/bin/python3",
            cmdline="python3 /dev/shm/payload.py",
        )
    )
    assert rules(Observation(pid=13, ppid=1, name="bash", exe="/usr/bin/bash", cwd="/tmp")) == set()


def test_input_allowlist():
    bad = Observation(pid=20, ppid=1, name="python", input_paths=("/dev/input/event2",))
    good = Observation(pid=21, ppid=1, name="Xorg", input_paths=("/dev/input/event2",))
    helper = Observation(pid=22, ppid=1, name="libinput-debug-events", input_paths=("/dev/input/event1",))
    assert rules(bad) == {RULE_INPUT}
    assert rules(good) == set()
    assert rules(helper) == set()


def test_quiet_editor_network():
    offline = Observation(pid=30, ppid=1, name="vim", open_paths=("/home/user/notes.txt",))
    online = Observation(
        pid=31,
        ppid=1,
        name="gedit",
        connections=(Connection("10.0.0.8", 4000, "203.0.113.9", 443, "ESTABLISHED"),),
    )
    listening = Observation(
        pid=32,
        ppid=1,
        name="nano",
        connections=(Connection("0.0.0.0", 9, "", 0, "LISTEN"),),
    )
    assert rules(offline) == set()
    assert rules(online) == {RULE_QUIET}
    assert rules(listening) == set()


def test_sensitive_file_and_network_including_browser_name():
    leaked = Observation(
        pid=40,
        ppid=1,
        name="firefox",
        open_paths=("/home/user/.ssh/id_rsa",),
        connections=(Connection("10.0.0.8", 4001, "198.51.100.4", 443, "ESTABLISHED"),),
    )
    local = Observation(
        pid=41,
        ppid=1,
        name="python",
        open_paths=("/tmp/secret_marker.txt",),
        connections=(Connection("127.0.0.1", 4002, "127.0.0.1", 18765, "ESTABLISHED"),),
    )
    browser = Observation(
        pid=42,
        ppid=1,
        name="firefox",
        open_paths=("/home/user/.mozilla/places.sqlite",),
        connections=(Connection("10.0.0.8", 4003, "203.0.113.8", 443, "ESTABLISHED"),),
    )
    assert RULE_EXFIL in rules(leaked)
    assert RULE_EXFIL in rules(local)
    assert rules(browser) == set()


def test_os_temp_is_not_treated_as_linux_staging():
    settings = load_settings(project_root() / "config.yaml", project_root())
    assert path_is_staging("/tmp/evil", settings.staging_prefixes)
    assert path_is_staging("/dev/shm/payload.py", settings.staging_prefixes)
    assert not path_is_staging(
        r"C:\Users\jasper\AppData\Local\Temp\ps-script.ps1",
        settings.staging_prefixes,
    )


def test_own_pid_is_ignored():
    settings = Settings(own_pids={7})
    obs = Observation(pid=7, ppid=1, name="python", exe="/tmp/self.py")
    assert evaluate_rules(view(obs), settings) == []

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from behavioral_analyzer.detect.paths import normalize_name

RULE_EXEC = "EXEC_FROM_STAGING"
RULE_INPUT = "INPUT_READ_NONSYSTEM"
RULE_QUIET = "QUIET_APP_NETWORK"
RULE_EXFIL = "SENSITIVE_FILE_NETWORK"
RULE_ML = "ML_ANOMALY"


def project_root() -> Path:
    return Path(__file__).resolve().parent.parent


@dataclass
class Settings:
    interval_seconds: float = 2.0
    web_host: str = "127.0.0.1"
    web_port: int = 8080
    log_dir: Path = field(default_factory=lambda: Path("logs"))
    model_path: Path = field(default_factory=lambda: Path("data/iforest.joblib"))
    staging_prefixes: list[str] = field(
        default_factory=lambda: ["/tmp", "/var/tmp", "/dev/shm", "/run/shm"]
    )
    input_allowlist: set[str] = field(
        default_factory=lambda: {
            "xorg",
            "x",
            "xwayland",
            "libinput",
            "systemd-logind",
            "gnome-shell",
            "mutter",
            "kwin_wayland",
            "kwin_x11",
            "sway",
            "hyprland",
            "labwc",
            "weston",
        }
    )
    quiet_processes: set[str] = field(
        default_factory=lambda: {
            "nano",
            "vim",
            "vi",
            "nvim",
            "gvim",
            "gedit",
            "kate",
            "mousepad",
            "leafpad",
            "pluma",
            "xed",
        }
    )
    network_allowlist: set[str] = field(
        default_factory=lambda: {
            "firefox",
            "firefox-bin",
            "chrome",
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
            "msedge",
            "brave",
            "systemd-resolved",
            "networkmanager",
        }
    )
    sensitive_markers: list[str] = field(
        default_factory=lambda: [
            "/.ssh/",
            "/.gnupg/",
            "secret_marker",
            "/id_rsa",
            "/id_dsa",
            "/id_ed25519",
            ".kdbx",
        ]
    )
    auditd_log: Path = field(default_factory=lambda: Path("/var/log/audit/audit.log"))
    bpftrace_path: str = "bpftrace"
    bpftrace_script: Path = field(default_factory=lambda: Path("deploy/probes.bt"))
    ml_contamination: float = 0.02
    ml_n_estimators: int = 120
    ml_random_state: int = 42
    ml_retrain_every: int = 60
    ml_max_benign: int = 1500
    ml_score_cutoff: float = -0.05
    enable_ml: bool = True
    respond_notify: bool = True
    respond_suspend: bool = False
    respond_block_ip: bool = False
    dedupe_seconds: float = 60.0
    file_memory_seconds: float = 120.0
    own_pids: set[int] = field(default_factory=set)
    root: Path = field(default_factory=project_root)

    def finalize(self, root: Path) -> None:
        self.root = root
        if not Path(self.log_dir).is_absolute():
            self.log_dir = root / self.log_dir
        if not Path(self.model_path).is_absolute():
            self.model_path = root / self.model_path
        if not Path(self.bpftrace_script).is_absolute():
            self.bpftrace_script = root / self.bpftrace_script
        prefixes: list[str] = []
        seen: set[str] = set()
        for prefix in self.staging_prefixes:
            key = str(prefix).replace("\\", "/").rstrip("/").lower()
            if key and key not in seen:
                seen.add(key)
                prefixes.append(str(prefix))
        self.staging_prefixes = prefixes
        self.input_allowlist = {normalize_name(item) for item in self.input_allowlist}
        self.quiet_processes = {normalize_name(item) for item in self.quiet_processes}
        self.network_allowlist = {normalize_name(item) for item in self.network_allowlist}
        self.sensitive_markers = [item.lower() for item in self.sensitive_markers]
        self.own_pids.add(os.getpid())


def load_settings(path: Path | None, root: Path | None = None) -> Settings:
    root = root or project_root()
    raw: dict = {}
    if path is not None and Path(path).exists():
        loaded = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"Файл конфигурации должен быть словарём: {path}")
        raw = loaded
    ml = raw.get("ml") or {}
    respond = raw.get("respond") or {}
    settings = Settings(
        interval_seconds=float(raw.get("interval_seconds", 2)),
        web_host=str(raw.get("web_host", "127.0.0.1")),
        web_port=int(raw.get("web_port", 8080)),
        log_dir=Path(raw.get("log_dir", "logs")),
        model_path=Path(raw.get("model_path", "data/iforest.joblib")),
        staging_prefixes=list(raw.get("staging_prefixes", Settings().staging_prefixes)),
        input_allowlist=set(raw.get("input_allowlist", Settings().input_allowlist)),
        quiet_processes=set(raw.get("quiet_processes", Settings().quiet_processes)),
        network_allowlist=set(raw.get("network_allowlist", Settings().network_allowlist)),
        sensitive_markers=list(raw.get("sensitive_markers", Settings().sensitive_markers)),
        auditd_log=Path(raw.get("auditd_log", "/var/log/audit/audit.log")),
        bpftrace_path=str(raw.get("bpftrace_path", "bpftrace")),
        bpftrace_script=Path(raw.get("bpftrace_script", "deploy/probes.bt")),
        ml_contamination=float(ml.get("contamination", 0.02)),
        ml_n_estimators=int(ml.get("n_estimators", 120)),
        ml_random_state=int(ml.get("random_state", 42)),
        ml_retrain_every=int(ml.get("retrain_every", 60)),
        ml_max_benign=int(ml.get("max_benign", 1500)),
        ml_score_cutoff=float(ml.get("score_cutoff", -0.05)),
        respond_notify=bool(respond.get("notify", True)),
        respond_suspend=bool(respond.get("suspend", False)),
        respond_block_ip=bool(respond.get("block_ip", False)),
        dedupe_seconds=float(raw.get("dedupe_seconds", 60)),
        file_memory_seconds=float(raw.get("file_memory_seconds", 120)),
    )
    settings.finalize(root)
    return settings

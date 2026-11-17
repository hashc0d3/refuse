from __future__ import annotations

import logging

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

from behavioral_analyzer.config import RULE_ML, Settings
from behavioral_analyzer.detect.features import (
    FEATURE_COLUMNS,
    FEATURE_LABELS,
    frame_from_rows,
    ml_suppressed,
    synthetic_baseline,
    vectorize,
)
from behavioral_analyzer.models import Alert, ProcessView


def _now() -> str:
    from datetime import datetime

    return datetime.now().astimezone().isoformat(timespec="seconds")

logger = logging.getLogger(__name__)


class IsolationForestDetector:
    def __init__(self, settings: Settings, persist: bool = False):
        self.settings = settings
        self.persist = persist
        self.model: IsolationForest | None = None
        self.medians: dict[str, float] = {}
        self.stds: dict[str, float] = {}
        self._constant: dict[str, float] = {}
        self._benign: list[dict] = []
        self._ticks = 0

    def fit_frame(self, frame: pd.DataFrame) -> None:
        matrix = frame.loc[:, FEATURE_COLUMNS]
        self.model = IsolationForest(
            n_estimators=self.settings.ml_n_estimators,
            contamination=self.settings.ml_contamination,
            random_state=self.settings.ml_random_state,
            n_jobs=1,
        )
        self.model.fit(matrix)
        self.medians = {column: float(matrix[column].median()) for column in FEATURE_COLUMNS}
        self.stds = {}
        self._constant = {}
        for column in FEATURE_COLUMNS:
            std = float(matrix[column].std(ddof=0))
            if std <= 1e-9:
                self.stds[column] = 1.0
                self._constant[column] = self.medians[column]
            else:
                self.stds[column] = std

    def fit_baseline(self) -> None:
        frame = synthetic_baseline()
        if self._benign:
            frame = pd.concat([frame, frame_from_rows(self._benign)], ignore_index=True)
        self.fit_frame(frame)

    def load(self) -> bool:
        path = self.settings.model_path
        if not path.exists():
            return False
        try:
            payload = joblib.load(path)
            self.model = payload["model"]
            self.medians = payload["medians"]
            self.stds = payload["stds"]
            self._constant = payload.get("constant", {})
            return True
        except Exception as exc:
            logger.warning("Не удалось загрузить модель %s: %s", path, exc)
            return False

    def save(self) -> None:
        if self.model is None:
            return
        path = self.settings.model_path
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "model": self.model,
                "medians": self.medians,
                "stds": self.stds,
                "constant": self._constant,
                "columns": FEATURE_COLUMNS,
            },
            path,
        )

    def explain(self, vector: dict) -> str:
        ranked: list[tuple[float, str]] = []
        for column in FEATURE_COLUMNS:
            value = float(vector[column])
            if column in self._constant:
                z = 0.0 if abs(value - self._constant[column]) < 1e-9 else 8.0
            else:
                z = (value - self.medians[column]) / self.stds[column]
            ranked.append((abs(z), z, column))
        ranked.sort(reverse=True)
        parts = []
        for magnitude, z, column in ranked[:3]:
            if magnitude < 1.2:
                continue
            parts.append(f"{FEATURE_LABELS[column]} (z={z:.1f})")
        return ", ".join(parts) if parts else "редкое сочетание признаков"

    def score_views(self, views: list[ProcessView], skip_pids: set[int]) -> list[Alert]:
        if not self.settings.enable_ml or self.model is None:
            return []
        eligible: list[tuple[ProcessView, dict]] = []
        for view in views:
            if view.obs.pid in skip_pids or view.obs.pid in self.settings.own_pids:
                continue
            if not view.obs.files_checked:
                continue
            vector = vectorize(view, self.settings)
            if ml_suppressed(view, vector, self.settings):
                continue
            eligible.append((view, vector))
        if not eligible:
            return []
        frame = frame_from_rows([vector for _, vector in eligible])
        flags = self.model.predict(frame.loc[:, FEATURE_COLUMNS])
        scores = self.model.decision_function(frame.loc[:, FEATURE_COLUMNS])
        alerts: list[Alert] = []
        for (view, vector), flag, score in zip(eligible, flags, scores):
            if int(flag) != -1:
                continue
            obs = view.obs
            numeric = float(score)
            if numeric > self.settings.ml_score_cutoff:
                continue
            alerts.append(
                Alert(
                    timestamp=_now(),
                    severity="high" if numeric < -0.08 else "medium",
                    rule_id=RULE_ML,
                    title="Аномальное поведение процесса",
                    message=(
                        f"Isolation Forest пометил «{obs.name}» как отклонение от нормы "
                        f"(score={numeric:.3f}). Сильнее всего выбивается: {self.explain(vector)}."
                    ),
                    pid=obs.pid,
                    process_name=obs.name,
                    exe=obs.exe,
                    chain=view.chain,
                    evidence={
                        "exe": obs.exe,
                        "cmdline": (obs.cmdline or "")[:300],
                        "user": obs.username,
                        "score": round(numeric, 4),
                        "features": {key: vector[key] for key in FEATURE_COLUMNS},
                    },
                )
            )
        return alerts

    def observe_benign(self, views: list[ProcessView], blocked_pids: set[int]) -> None:
        if not self.settings.enable_ml:
            return
        added = 0
        for view in views:
            if view.obs.pid in blocked_pids or view.obs.pid in self.settings.own_pids:
                continue
            if not view.obs.files_checked:
                continue
            self._benign.append(vectorize(view, self.settings))
            added += 1
            if added >= 20:
                break
        overflow = len(self._benign) - self.settings.ml_max_benign
        if overflow > 0:
            del self._benign[:overflow]
        self._ticks += 1
        if self._benign and self._ticks >= self.settings.ml_retrain_every:
            self._ticks = 0
            self.refit()

    def refit(self) -> None:
        frame = synthetic_baseline()
        if self._benign:
            frame = pd.concat(
                [frame, frame_from_rows(self._benign[-self.settings.ml_max_benign :])],
                ignore_index=True,
            )
        self.fit_frame(frame)
        if self.persist:
            self.save()

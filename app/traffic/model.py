"""Loads the trained random forest and classifies flows."""
from __future__ import annotations

import json
import logging
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import settings

log = logging.getLogger("bnk.model")


class Detector:
    def __init__(self, model_dir: Path) -> None:
        import joblib

        bundle = joblib.load(model_dir / "ids_model.joblib")
        self.model = bundle["model"]
        self.model.n_jobs = 1  # small batches: threads cost more than they save
        self.features: list[str] = bundle["features"]
        self.classes: list[str] = list(bundle["classes"])
        self.trained_at: str = bundle.get("trained_at", "")
        metrics_path = model_dir / "metrics.json"
        self.metrics = json.loads(metrics_path.read_text()) if metrics_path.exists() else {}

    def frame(self, rows: list[dict]) -> pd.DataFrame:
        df = pd.DataFrame(rows, columns=self.features)
        return clean(df)

    def predict_df(self, df: pd.DataFrame) -> list[dict]:
        if len(df) == 0:
            return []
        proba = self.model.predict_proba(df[self.features])
        out = []
        for p in proba:
            order = np.argsort(p)[::-1][:3]
            out.append({
                "label": self.classes[order[0]],
                "confidence": round(float(p[order[0]]), 4),
                "top": [[self.classes[i], round(float(p[i]), 4)] for i in order if p[i] > 0.001],
            })
        return out

    def predict(self, rows: list[dict]) -> list[dict]:
        return self.predict_df(self.frame(rows))


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.apply(pd.to_numeric, errors="coerce")
    return df.replace([np.inf, -np.inf], np.nan).fillna(0.0)


_detector: Detector | None = None
_error: str | None = None


def load() -> Detector | None:
    global _detector, _error
    try:
        _detector = Detector(settings.model_dir)
        log.info("model loaded: %d features, classes %s", len(_detector.features), _detector.classes)
    except FileNotFoundError:
        _error = "No trained model found. Run: python ml/train.py"
        log.warning(_error)
    except Exception as exc:  # pragma: no cover
        _error = f"Model failed to load: {exc}"
        log.exception("model load failed")
    return _detector


def get() -> Detector | None:
    return _detector


def error() -> str | None:
    return _error

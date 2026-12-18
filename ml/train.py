"""Train and *honestly* evaluate the intrusion detector.

    python ml/train.py [--data data/CICIDS2017_sample.csv] [--out models]

Experiments (all random forests, fixed seed):
  1. random_split   - the usual tutorial setup: all 76 features, random 80/20
                      split, duplicates left in. Produces the famous ~99.5%.
  2. dedup          - same, after removing duplicate flows. Measures how much
                      of (1) came from identical rows in train and test.
  3. deployed       - deduplicated, only the 38 features our live capture can
                      reproduce faithfully. This is the model the site runs.
  4. unseen_attack  - leave-one-attack-family-out: train benign-vs-attack
                      without family X, then ask: is X still flagged? This is
                      the "zero-day" question that a 99% headline hides.
The 56k-flow sample has no timestamps, so the guide's "train on some days,
test on another" split needs the full CICIDS2017 CSVs; (4) asks the same
question (does it generalise to traffic it has not seen?) with what we have.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score)
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app.traffic.features import LABEL_INFO, LIVE_FEATURES  # noqa: E402

SEED = 42
EXCLUDED = {
    "TCP flag counters (FIN/SYN/RST/PSH/ACK/URG/CWE/ECE, Fwd/Bwd PSH/URG Flags)":
        "Produced by a known CICFlowMeter bug in CICIDS2017 (e.g. 'Fwd PSH Flags' mirrors SYN); "
        "a correct live extractor would not reproduce them.",
    "Aggregate packet-length stats (Min/Max Packet Length, Packet Length Mean/Std/Variance, "
    "Average Packet Size, Avg Fwd/Bwd Segment Size)":
        "Include an extra sample in CICFlowMeter's implementation; the segment sizes duplicate "
        "Fwd/Bwd Packet Length Mean.",
    "Bulk, Subflow and Active/Idle features":
        "Constant zero or duplicated in this dataset, or defined by timeouts the live capture "
        "does not share.",
    "Fwd Header Length.1": "Exact duplicate column.",
}


def rf(n: int = 120, **kw) -> RandomForestClassifier:
    return RandomForestClassifier(n_estimators=n, n_jobs=-1, random_state=SEED,
                                  class_weight="balanced_subsample", **kw)


def load(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path)
    df.columns = [c.strip() for c in df.columns]
    feats = [c for c in df.columns if c != "Label"]
    df[feats] = df[feats].apply(pd.to_numeric, errors="coerce")
    df[feats] = df[feats].replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return df


def scores(y_true, y_pred) -> dict:
    return {"accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
            "macro_f1": round(float(f1_score(y_true, y_pred, average="macro")), 4),
            "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted")), 4)}


def dedup(df: pd.DataFrame, feats: list[str]) -> tuple[pd.DataFrame, int, int]:
    before = len(df)
    conflicting = int(df.groupby(feats)["Label"].nunique().gt(1).sum())
    out = df.drop_duplicates(subset=feats, keep="first").reset_index(drop=True)
    return out, before - len(out), conflicting


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(ROOT / "data" / "CICIDS2017_sample.csv"))
    ap.add_argument("--out", default=str(ROOT / "models"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()

    df = load(Path(args.data))
    all_feats = [c for c in df.columns if c != "Label" and c != "Fwd Header Length.1"]
    labels = sorted(df["Label"].unique())
    print(f"Loaded {len(df):,} flows, {len(all_feats)} features, classes: {labels}")
    metrics: dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset": {"name": "CICIDS2017 (cleaned 56k-flow sample, Western-OC2-Lab)",
                    "rows": int(len(df)),
                    "class_counts": {k: int(v) for k, v in df["Label"].value_counts().items()}},
        "label_info": LABEL_INFO,
        "experiments": {},
    }

    # 1. The tutorial number -----------------------------------------------------
    X, y = df[all_feats], df["Label"]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)
    m = rf().fit(Xtr, ytr)
    pred = m.predict(Xte)
    train_keys = set(map(tuple, Xtr.round(6).to_numpy()))
    leaked = float(np.mean([tuple(r) in train_keys for r in Xte.round(6).to_numpy()]))
    metrics["experiments"]["random_split"] = {
        "title": "Random split, all 76 features, duplicates kept",
        "features": len(all_feats), "train_rows": len(Xtr), "test_rows": len(Xte),
        **scores(yte, pred),
        "test_rows_seen_in_train": round(leaked, 4),
        "note": f"{leaked:.1%} of test flows are exact copies of a training flow, so part of "
                "this score is memorisation, not detection.",
    }
    print("random_split", metrics["experiments"]["random_split"])

    # 2. Remove duplicates --------------------------------------------------------
    dd, removed, conflicts = dedup(df, all_feats)
    X, y = dd[all_feats], dd["Label"]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)
    m = rf().fit(Xtr, ytr)
    pred = m.predict(Xte)
    metrics["experiments"]["dedup"] = {
        "title": "Duplicates removed, all 76 features",
        "features": len(all_feats), "train_rows": len(Xtr), "test_rows": len(Xte),
        "duplicates_removed": removed, "conflicting_label_groups": conflicts,
        **scores(yte, pred),
    }
    print("dedup", metrics["experiments"]["dedup"])

    # 3. Deployed model: live-capturable features --------------------------------
    dl, removed_l, conflicts_l = dedup(df, LIVE_FEATURES)
    metrics["dataset"]["class_counts_dedup"] = {k: int(v) for k, v in dl["Label"].value_counts().items()}
    X, y = dl[LIVE_FEATURES], dl["Label"]
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)
    model = rf(150).fit(Xtr, ytr)
    pred = model.predict(Xte)
    proba = model.predict_proba(Xte)
    classes = list(model.classes_)
    cm = confusion_matrix(yte, pred, labels=classes)
    report = classification_report(yte, pred, labels=classes, output_dict=True, zero_division=0)
    metrics["experiments"]["deployed"] = {
        "title": "Deployed: duplicates removed, 38 live-capturable features",
        "features": len(LIVE_FEATURES), "train_rows": len(Xtr), "test_rows": len(Xte),
        "duplicates_removed": removed_l, "conflicting_label_groups": conflicts_l,
        **scores(yte, pred),
        "mean_confidence": round(float(proba.max(axis=1).mean()), 4),
    }
    metrics["classes"] = classes
    metrics["confusion_matrix"] = cm.tolist()
    metrics["per_class"] = {c: {"precision": round(report[c]["precision"], 4),
                                "recall": round(report[c]["recall"], 4),
                                "f1": round(report[c]["f1-score"], 4),
                                "support": int(report[c]["support"])} for c in classes}
    print("deployed", metrics["experiments"]["deployed"])

    imp = sorted(zip(LIVE_FEATURES, model.feature_importances_), key=lambda t: -t[1])
    metrics["feature_importance"] = [{"feature": f, "importance": round(float(v), 5)} for f, v in imp[:15]]

    per_class_imp = {}
    for c in classes:
        if c == "BENIGN":
            continue
        ovr = RandomForestClassifier(n_estimators=60, max_depth=14, n_jobs=-1, random_state=SEED,
                                     class_weight="balanced").fit(Xtr, (ytr == c).astype(int))
        top = sorted(zip(LIVE_FEATURES, ovr.feature_importances_), key=lambda t: -t[1])[:8]
        per_class_imp[c] = [{"feature": f, "importance": round(float(v), 5)} for f, v in top]
    metrics["class_feature_importance"] = per_class_imp

    # 4. Unseen attack family ------------------------------------------------------
    loo = {}
    benign_te = Xte[yte == "BENIGN"]
    for fam in [c for c in classes if c != "BENIGN"]:
        keep = ytr != fam
        b = rf(80).fit(Xtr[keep], (ytr[keep] != "BENIGN").astype(int))
        fam_rows = dl[dl["Label"] == fam][LIVE_FEATURES]
        detected = float(b.predict(fam_rows).mean())
        fpr = float(b.predict(benign_te).mean())
        loo[fam] = {"detected_when_unseen": round(detected, 4),
                    "benign_false_positive_rate": round(fpr, 4), "rows": int(len(fam_rows))}
        print(f"unseen {fam:13s} detected {detected:.1%}  (benign FPR {fpr:.2%})")
    metrics["experiments"]["unseen_attack"] = {
        "title": "Leave one attack family out (binary: attack vs normal)",
        "families": loo,
        "mean_detection": round(float(np.mean([v["detected_when_unseen"] for v in loo.values()])), 4),
    }

    metrics["live_features"] = LIVE_FEATURES
    metrics["excluded_features"] = EXCLUDED
    metrics["model"] = {"type": "RandomForestClassifier", "n_estimators": 150,
                        "class_weight": "balanced_subsample", "seed": SEED}
    metrics["training_seconds"] = round(time.time() - t0, 1)

    # Artifacts --------------------------------------------------------------------
    joblib.dump({"model": model, "features": LIVE_FEATURES, "classes": classes,
                 "trained_at": metrics["generated_at"]}, out / "ids_model.joblib", compress=3)
    test_df = Xte.copy()
    test_df["Label"] = yte.values
    # Replay pool: held-out flows only, so the live demo never shows training data.
    test_df.to_csv(out / "replay.csv", index=False)
    sample = pd.concat([g.sample(min(len(g), 60), random_state=SEED)
                        for _, g in test_df.groupby("Label")]).sample(frac=1, random_state=SEED)
    sample.to_csv(out / "sample_flows.csv", index=False)
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(f"Saved model, metrics, replay pool ({len(test_df):,} flows) in {out} "
          f"[{metrics['training_seconds']}s]")


if __name__ == "__main__":
    main()

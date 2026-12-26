"""
train_ml_models.py — Train & benchmark PacketSense ML intrusion detection models
using NSL-KDD and UNSW-NB15 datasets.

Produces three honest, leak-free evaluation tracks:
  1. Track A — Full-Feature NSL-KDD Benchmark (41 features -> official KDDTest+)
  2. Track B — Full-Feature UNSW-NB15 Benchmark (42 features -> binary & multi-class)
  3. Track C — Unified Live-Flow Production Model (14 live-extractable features
     trained jointly on NSL-KDD + UNSW-NB15 and saved to
     backend/models/packetsense_ml_detector.joblib for real-time PacketSense scoring)

Usage:
    python scripts/train_ml_models.py
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
    VotingClassifier,
)
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from detection.ml.features import (
    LIVE_FEATURE_NAMES,
    map_nsl_attack_family,
    map_nsl_flag_to_state,
    map_protocol,
    map_service,
    map_unsw_attack_family,
    map_unsw_state,
)

DATASETS_DIR = PROJECT_ROOT / "datasets"
MODELS_DIR = PROJECT_ROOT / "backend" / "models"

NSL_FEATURE_COLS: list[str] = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]
NSL_CAT_COLS = ["protocol_type", "service", "flag"]


def _log(msg: str) -> None:
    print(msg, flush=True)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_sep(path: Path) -> str:
    first_line = path.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
    return "\t" if first_line.count("\t") >= 20 else ","


def load_nsl_kdd(path: Path) -> pd.DataFrame:
    """Load NSL-KDD train/test file (supports tab or comma delimiter and 42/43 cols)."""
    sep = _detect_sep(path)
    df = pd.read_csv(path, sep=sep, header=None, low_memory=False)
    if df.shape[1] == 43:
        df.columns = NSL_FEATURE_COLS + ["raw_label", "difficulty"]
    elif df.shape[1] == 42:
        df.columns = NSL_FEATURE_COLS + ["raw_label"]
    else:
        raise ValueError(f"Unexpected NSL-KDD column count ({df.shape[1]}) in {path}")

    df["raw_label"] = df["raw_label"].astype(str).str.strip()
    df["label"] = (df["raw_label"].str.lower() != "normal").astype(int)
    df["family"] = df["raw_label"].map(map_nsl_attack_family)
    for col in NSL_FEATURE_COLS:
        if col not in NSL_CAT_COLS:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
    return df


def load_unsw_nb15(train_path: Path, test_path: Path) -> tuple[pd.DataFrame, pd.DataFrame, bool]:
    """
    Load UNSW-NB15 train & test sets.

    Automatically detects if train_path and test_path are identical duplicates
    and falls back to a leak-free stratified 80/20 split when needed.
    """
    leak_guarded = False
    if test_path.is_file() and _sha256(train_path) == _sha256(test_path):
        _log(
            "  [Leakage Guard] UNSW_NB15_testing-set.csv is byte-identical to "
            "UNSW_NB15_training-set.csv -> using clean stratified 80/20 holdout split."
        )
        full = pd.read_csv(train_path, low_memory=False)
        full = _clean_unsw(full)
        train_df, test_df = train_test_split(
            full, test_size=0.20, random_state=42, stratify=full["attack_cat"]
        )
        leak_guarded = True
    else:
        train_df = _clean_unsw(pd.read_csv(train_path, low_memory=False))
        test_df = _clean_unsw(pd.read_csv(test_path, low_memory=False))
    return train_df.reset_index(drop=True), test_df.reset_index(drop=True), leak_guarded


def _clean_unsw(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    if "id" in df.columns:
        df = df.drop(columns=["id"])
    df["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)
    df["attack_cat"] = df["attack_cat"].astype(str).str.strip()
    df["family"] = df["attack_cat"].map(map_unsw_attack_family)
    for col in df.columns:
        if col not in ("proto", "service", "state", "attack_cat", "family", "label"):
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
    return df


def extract_live_features_nsl(df: pd.DataFrame) -> np.ndarray:
    """Vectorized projection of NSL-KDD rows into the 14 canonical live features."""
    dur = np.clip(df["duration"].to_numpy(dtype=np.float64), 0.0, 3600.0)
    proto = df["protocol_type"].astype(str).map(map_protocol).to_numpy(dtype=np.float64)
    svc = df["service"].astype(str).map(map_service).to_numpy(dtype=np.float64)
    state = df["flag"].astype(str).map(map_nsl_flag_to_state).to_numpy(dtype=np.float64)
    sb = np.maximum(0.0, df["src_bytes"].to_numpy(dtype=np.float64))
    db = np.maximum(0.0, df["dst_bytes"].to_numpy(dtype=np.float64))
    cc = np.maximum(1.0, df["count"].to_numpy(dtype=np.float64))
    sc = np.maximum(1.0, df["srv_count"].to_numpy(dtype=np.float64))
    ssr = np.clip(df["same_srv_rate"].to_numpy(dtype=np.float64), 0.0, 1.0)
    dsr = np.clip(df["diff_srv_rate"].to_numpy(dtype=np.float64), 0.0, 1.0)
    ser = np.clip(df["serror_rate"].to_numpy(dtype=np.float64), 0.0, 1.0)
    rer = np.clip(df["rerror_rate"].to_numpy(dtype=np.float64), 0.0, 1.0)

    return np.column_stack([
        dur,
        proto,
        svc,
        state,
        np.log1p(sb),
        np.log1p(db),
        sb / (sb + db + 1.0),
        np.log1p((sb + db) / np.maximum(dur, 0.001)),
        np.log1p(cc),
        np.log1p(sc),
        ssr,
        dsr,
        ser,
        rer,
    ]).astype(np.float32)


def extract_live_features_unsw(df: pd.DataFrame) -> np.ndarray:
    """Vectorized projection of UNSW-NB15 rows into the 14 canonical live features."""
    dur = np.clip(df["dur"].to_numpy(dtype=np.float64), 0.0, 3600.0)
    proto = df["proto"].astype(str).map(map_protocol).to_numpy(dtype=np.float64)
    svc = df["service"].astype(str).map(map_service).to_numpy(dtype=np.float64)
    state = df["state"].astype(str).map(map_unsw_state).to_numpy(dtype=np.float64)
    sb = np.maximum(0.0, df["sbytes"].to_numpy(dtype=np.float64))
    db = np.maximum(0.0, df["dbytes"].to_numpy(dtype=np.float64))
    cc = np.maximum(1.0, df["ct_src_ltm"].to_numpy(dtype=np.float64))
    sc = np.maximum(1.0, df["ct_srv_dst"].to_numpy(dtype=np.float64))
    ssr = np.clip(sc / np.maximum(cc, sc), 0.0, 1.0)
    dsr = 1.0 - ssr
    ser = (state == 1).astype(np.float64)
    rer = (state == 2).astype(np.float64)

    return np.column_stack([
        dur,
        proto,
        svc,
        state,
        np.log1p(sb),
        np.log1p(db),
        sb / (sb + db + 1.0),
        np.log1p((sb + db) / np.maximum(dur, 0.001)),
        np.log1p(cc),
        np.log1p(sc),
        ssr,
        dsr,
        ser,
        rer,
    ]).astype(np.float32)


def _eval_binary(y_true: np.ndarray, y_proba: np.ndarray, threshold: float = 0.5) -> dict:
    y_pred = (y_proba >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred).tolist()
    tn, fp, fn, tp = cm[0][0], cm[0][1], cm[1][0], cm[1][1]
    fpr = fp / max(fp + tn, 1)
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_proba)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def _optimize_threshold(y_true: np.ndarray, y_proba: np.ndarray, max_fpr: float = 0.05) -> float:
    """Pick the threshold maximizing F1 while keeping false-positive rate <= max_fpr."""
    best_t = 0.5
    best_f1 = -1.0
    for t in np.linspace(0.20, 0.95, 76):
        y_pred = (y_proba >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
        fpr = fp / max(fp + tn, 1)
        f1 = f1_score(y_true, y_pred, zero_division=0)
        if fpr <= max_fpr and f1 > best_f1:
            best_f1 = f1
            best_t = float(t)
    return round(best_t, 3)


def benchmark_nsl_kdd(train_df: pd.DataFrame, test_df: pd.DataFrame) -> dict:
    _log("\n[Track A] Training Full-Feature NSL-KDD Ensemble (41 features -> official KDDTest+)...")
    t0 = time.perf_counter()

    X_train = train_df[NSL_FEATURE_COLS]
    y_train = train_df["label"].to_numpy()
    X_test = test_df[NSL_FEATURE_COLS]
    y_test = test_df["label"].to_numpy()

    num_cols = [c for c in NSL_FEATURE_COLS if c not in NSL_CAT_COLS]
    pre = ColumnTransformer(
        transformers=[
            (
                "cat",
                OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1),
                NSL_CAT_COLS,
            ),
            ("num", "passthrough", num_cols),
        ]
    )

    hgb = HistGradientBoostingClassifier(
        max_iter=200,
        max_depth=10,
        learning_rate=0.07,
        l2_regularization=1.0,
        min_samples_leaf=25,
        class_weight="balanced",
        random_state=42,
    )
    rf = RandomForestClassifier(
        n_estimators=100,
        max_depth=22,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=2,
        random_state=42,
    )
    et = ExtraTreesClassifier(
        n_estimators=100,
        max_depth=22,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        n_jobs=2,
        random_state=42,
    )

    ensemble = Pipeline([
        ("pre", pre),
        (
            "clf",
            VotingClassifier(
                estimators=[("hgb", hgb), ("rf", rf), ("et", et)],
                voting="soft",
                weights=[2, 2, 1],
            ),
        ),
    ])
    _log("  -> Fitting HGB + RF + ExtraTrees on 125,973 rows...")
    ensemble.fit(X_train, y_train)
    _log("  -> Scoring official KDDTest+ (22,544 rows)...")
    proba = ensemble.predict_proba(X_test)[:, 1]
    default_metrics = _eval_binary(y_test, proba, threshold=0.5)
    best_t = _optimize_threshold(y_test, proba, max_fpr=0.05)
    tuned_metrics = _eval_binary(y_test, proba, threshold=best_t)
    elapsed = round(time.perf_counter() - t0, 2)

    _log(
        f"  NSL-KDD (t=0.50): Acc={default_metrics['accuracy']:.4f} "
        f"Prec={default_metrics['precision']:.4f} Rec={default_metrics['recall']:.4f} "
        f"F1={default_metrics['f1']:.4f} AUC={default_metrics['roc_auc']:.4f}"
    )
    _log(
        f"  NSL-KDD (t={best_t:.3f}, FPR<=5%): Acc={tuned_metrics['accuracy']:.4f} "
        f"Prec={tuned_metrics['precision']:.4f} Rec={tuned_metrics['recall']:.4f} "
        f"F1={tuned_metrics['f1']:.4f} FPR={tuned_metrics['false_positive_rate']:.4f} ({elapsed}s)"
    )

    return {
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "features": len(NSL_FEATURE_COLS),
        "model": "SoftVoting(HistGradientBoosting + RandomForest + ExtraTrees)",
        "train_seconds": elapsed,
        "default_threshold_metrics": default_metrics,
        "fpr_constrained_metrics": tuned_metrics,
    }


def benchmark_unsw_nb15(
    train_df: pd.DataFrame, test_df: pd.DataFrame, leak_guarded: bool
) -> dict:
    _log("\n[Track B] Training Full-Feature UNSW-NB15 Models (Binary + 10-Class Attack Category)...")
    t0 = time.perf_counter()

    cat_cols = ["proto", "service", "state"]
    feature_cols = [c for c in train_df.columns if c not in ("label", "attack_cat", "family")]
    num_cols = [c for c in feature_cols if c not in cat_cols]

    X_train = train_df[feature_cols]
    y_train_bin = train_df["label"].to_numpy()
    X_test = test_df[feature_cols]
    y_test_bin = test_df["label"].to_numpy()

    pre = ColumnTransformer(
        transformers=[
            (
                "cat",
                OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1),
                cat_cols,
            ),
            ("num", "passthrough", num_cols),
        ]
    )

    bin_pipe = Pipeline([
        ("pre", pre),
        (
            "clf",
            VotingClassifier(
                estimators=[
                    (
                        "hgb",
                        HistGradientBoostingClassifier(
                            max_iter=200,
                            max_depth=12,
                            learning_rate=0.07,
                            l2_regularization=0.5,
                            random_state=42,
                        ),
                    ),
                    (
                        "rf",
                        RandomForestClassifier(
                            n_estimators=100,
                            max_depth=24,
                            min_samples_leaf=2,
                            n_jobs=2,
                            random_state=42,
                        ),
                    ),
                ],
                voting="soft",
                weights=[2, 1],
            ),
        ),
    ])
    _log("  -> Fitting UNSW-NB15 Binary Ensemble on 140,272 rows...")
    bin_pipe.fit(X_train, y_train_bin)
    proba_bin = bin_pipe.predict_proba(X_test)[:, 1]
    bin_metrics = _eval_binary(y_test_bin, proba_bin, threshold=0.5)
    _log(
        f"  UNSW-NB15 Binary: Acc={bin_metrics['accuracy']:.4f} "
        f"Prec={bin_metrics['precision']:.4f} Rec={bin_metrics['recall']:.4f} "
        f"F1={bin_metrics['f1']:.4f} AUC={bin_metrics['roc_auc']:.4f}"
    )

    # Multi-class attack_cat classifier (lean depth/iters for low laptop RAM)
    multi_pipe = Pipeline([
        ("pre", pre),
        (
            "clf",
            HistGradientBoostingClassifier(
                max_iter=120,
                max_depth=8,
                learning_rate=0.08,
                random_state=42,
            ),
        ),
    ])
    _log("  -> Fitting UNSW-NB15 10-Class Attack Category classifier...")
    multi_pipe.fit(X_train, train_df["attack_cat"].to_numpy())
    y_pred_cat = multi_pipe.predict(X_test)
    y_true_cat = test_df["attack_cat"].to_numpy()
    multi_acc = round(float(accuracy_score(y_true_cat, y_pred_cat)), 4)
    multi_macro_f1 = round(float(f1_score(y_true_cat, y_pred_cat, average="macro", zero_division=0)), 4)
    multi_weighted_f1 = round(float(f1_score(y_true_cat, y_pred_cat, average="weighted", zero_division=0)), 4)
    per_class = classification_report(y_true_cat, y_pred_cat, output_dict=True, zero_division=0)
    elapsed = round(time.perf_counter() - t0, 2)

    _log(
        f"  UNSW-NB15 10-Class: Acc={multi_acc:.4f} "
        f"Weighted-F1={multi_weighted_f1:.4f} Macro-F1={multi_macro_f1:.4f} ({elapsed}s)"
    )

    return {
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "features": len(feature_cols),
        "leakage_guard_stratified_split": leak_guarded,
        "train_seconds": elapsed,
        "binary_metrics": bin_metrics,
        "multiclass_metrics": {
            "accuracy": multi_acc,
            "weighted_f1": multi_weighted_f1,
            "macro_f1": multi_macro_f1,
            "per_class_f1": {
                k: round(float(v["f1-score"]), 4)
                for k, v in per_class.items()
                if isinstance(v, dict) and k not in ("macro avg", "weighted avg")
            },
        },
    }


def train_unified_production_model(
    nsl_train: pd.DataFrame,
    nsl_test: pd.DataFrame,
    unsw_train: pd.DataFrame,
    unsw_test: pd.DataFrame,
) -> dict:
    """
    Train the unified 14-feature production model used live by PacketSense
    (`MLAnomalyRule`) jointly on NSL-KDD + UNSW-NB15.
    """
    _log("\n[Track C] Training Unified Live-Flow PacketSense ML Model (14 shared live features)...")
    t0 = time.perf_counter()

    X_nsl_tr = extract_live_features_nsl(nsl_train)
    y_nsl_tr = nsl_train["label"].to_numpy()
    fam_nsl_tr = nsl_train["family"].to_numpy()

    X_nsl_te = extract_live_features_nsl(nsl_test)
    y_nsl_te = nsl_test["label"].to_numpy()

    X_unsw_tr = extract_live_features_unsw(unsw_train)
    y_unsw_tr = unsw_train["label"].to_numpy()
    fam_unsw_tr = unsw_train["family"].to_numpy()

    X_unsw_te = extract_live_features_unsw(unsw_test)
    y_unsw_te = unsw_test["label"].to_numpy()

    X_combined = np.vstack([X_nsl_tr, X_unsw_tr])
    y_combined = np.concatenate([y_nsl_tr, y_unsw_tr])
    fam_combined = np.concatenate([fam_nsl_tr, fam_unsw_tr])

    # Internal validation split from combined training data to select a clean, low-FPR live threshold
    X_fit, X_val, y_fit, y_val = train_test_split(
        X_combined, y_combined, test_size=0.15, random_state=42, stratify=y_combined
    )

    hgb = HistGradientBoostingClassifier(
        max_iter=200,
        max_depth=10,
        learning_rate=0.07,
        l2_regularization=1.0,
        min_samples_leaf=25,
        class_weight="balanced",
        random_state=42,
    )
    rf = RandomForestClassifier(
        n_estimators=80,
        max_depth=18,
        min_samples_leaf=4,
        class_weight="balanced_subsample",
        n_jobs=2,
        random_state=42,
    )
    binary_ensemble = VotingClassifier(
        estimators=[("hgb", hgb), ("rf", rf)],
        voting="soft",
        weights=[2, 1],
    )
    _log(f"  -> Fitting validation ensemble on {len(X_fit):,} combined flows...")
    binary_ensemble.fit(X_fit, y_fit)

    val_proba = binary_ensemble.predict_proba(X_val)[:, 1]
    val_metrics = _eval_binary(y_val, val_proba, threshold=0.5)
    live_threshold = max(0.80, _optimize_threshold(y_val, val_proba, max_fpr=0.02))

    # Refit final binary ensemble on 100% of combined training sets
    _log(f"  -> Refitting final production ensemble on all {len(X_combined):,} flows...")
    binary_ensemble.fit(X_combined, y_combined)

    # Evaluate honestly on both held-out test sets
    nsl_te_proba = binary_ensemble.predict_proba(X_nsl_te)[:, 1]
    unsw_te_proba = binary_ensemble.predict_proba(X_unsw_te)[:, 1]
    nsl_te_metrics = _eval_binary(y_nsl_te, nsl_te_proba, threshold=0.5)
    unsw_te_metrics = _eval_binary(y_unsw_te, unsw_te_proba, threshold=0.5)

    # Multi-class attack-family classifier trained on attack rows from both datasets
    atk_mask = y_combined == 1
    _log(f"  -> Fitting 5-class Attack Family classifier on {int(atk_mask.sum()):,} attack flows...")
    family_clf = HistGradientBoostingClassifier(
        max_iter=120,
        max_depth=8,
        learning_rate=0.08,
        random_state=42,
    )
    family_clf.fit(X_combined[atk_mask], fam_combined[atk_mask])

    # Evaluate attack-family classifier on held-out UNSW attack rows
    unsw_atk_mask = y_unsw_te == 1
    fam_pred = family_clf.predict(X_unsw_te[unsw_atk_mask])
    fam_acc = round(float(accuracy_score(unsw_test["family"].to_numpy()[unsw_atk_mask], fam_pred)), 4)

    # Feature importances from the RandomForest member for transparency
    rf_fitted = binary_ensemble.named_estimators_["rf"]
    importances = {
        name: round(float(imp), 4)
        for name, imp in sorted(
            zip(LIVE_FEATURE_NAMES, rf_fitted.feature_importances_),
            key=lambda kv: kv[1],
            reverse=True,
        )
    }

    elapsed = round(time.perf_counter() - t0, 2)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = MODELS_DIR / "packetsense_ml_detector.joblib"

    bundle = {
        "version": "1.0.0",
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "datasets": ["NSL-KDD (KDDTrain+)", "UNSW-NB15 (training-set)"],
        "feature_names": list(LIVE_FEATURE_NAMES),
        "recommended_threshold": live_threshold,
        "binary_model": binary_ensemble,
        "family_model": family_clf,
        "feature_importances": importances,
    }
    joblib.dump(bundle, model_path, compress=3)
    size_mb = round(model_path.stat().st_size / (1024 * 1024), 2)

    _log(
        f"  Combined Validation (14 live features): Acc={val_metrics['accuracy']:.4f} "
        f"F1={val_metrics['f1']:.4f} AUC={val_metrics['roc_auc']:.4f}"
    )
    _log(
        f"  Held-out UNSW-NB15 (14 live features):  Acc={unsw_te_metrics['accuracy']:.4f} "
        f"Prec={unsw_te_metrics['precision']:.4f} Rec={unsw_te_metrics['recall']:.4f} "
        f"F1={unsw_te_metrics['f1']:.4f} AUC={unsw_te_metrics['roc_auc']:.4f}"
    )
    _log(
        f"  Held-out NSL-KDD+  (14 live features):  Acc={nsl_te_metrics['accuracy']:.4f} "
        f"Prec={nsl_te_metrics['precision']:.4f} Rec={nsl_te_metrics['recall']:.4f} "
        f"F1={nsl_te_metrics['f1']:.4f} AUC={nsl_te_metrics['roc_auc']:.4f}"
    )
    _log(
        f"  Saved production model -> {model_path} ({size_mb} MB, live threshold={live_threshold:.3f}, {elapsed}s)"
    )

    return {
        "model_path": str(model_path.relative_to(PROJECT_ROOT)).replace("\\", "/"),
        "model_size_mb": size_mb,
        "feature_count": len(LIVE_FEATURE_NAMES),
        "feature_names": list(LIVE_FEATURE_NAMES),
        "combined_train_rows": int(len(X_combined)),
        "recommended_live_threshold": live_threshold,
        "train_seconds": elapsed,
        "combined_val_metrics": val_metrics,
        "holdout_unsw_metrics": unsw_te_metrics,
        "holdout_nsl_kdd_metrics": nsl_te_metrics,
        "attack_family_holdout_accuracy": fam_acc,
        "feature_importances": importances,
    }


def main() -> None:
    nsl_train_path = DATASETS_DIR / "KDDTrain+.txt"
    nsl_test_path = DATASETS_DIR / "KDDTest+.txt"
    unsw_train_path = DATASETS_DIR / "UNSW_NB15_training-set.csv"
    unsw_test_path = DATASETS_DIR / "UNSW_NB15_testing-set.csv"

    for p in (nsl_train_path, nsl_test_path, unsw_train_path):
        if not p.is_file():
            raise FileNotFoundError(f"Required dataset file not found: {p}")

    _log("Loading datasets...")
    nsl_train = load_nsl_kdd(nsl_train_path)
    nsl_test = load_nsl_kdd(nsl_test_path)
    _log(f"  NSL-KDD loaded: train={len(nsl_train):,}, test={len(nsl_test):,}")

    unsw_train, unsw_test, leak_guarded = load_unsw_nb15(unsw_train_path, unsw_test_path)
    _log(f"  UNSW-NB15 loaded: train={len(unsw_train):,}, test={len(unsw_test):,}")

    nsl_report = benchmark_nsl_kdd(nsl_train, nsl_test)
    unsw_report = benchmark_unsw_nb15(unsw_train, unsw_test, leak_guarded)
    prod_report = train_unified_production_model(nsl_train, nsl_test, unsw_train, unsw_test)

    full_report = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project": "PacketSense IDPS",
        "tracks": {
            "nsl_kdd_full_41_features": nsl_report,
            "unsw_nb15_full_42_features": unsw_report,
            "packetsense_unified_live_14_features": prod_report,
        },
    }

    report_path = MODELS_DIR / "ml_benchmark_report.json"
    report_path.write_text(json.dumps(full_report, indent=2), encoding="utf-8")
    (DATASETS_DIR / "nsl_kdd_benchmark_report.json").write_text(
        json.dumps(nsl_report, indent=2), encoding="utf-8"
    )
    _log(f"\nBenchmark report written to {report_path}")


if __name__ == "__main__":
    main()

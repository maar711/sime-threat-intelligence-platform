"""Train a leakage-safe network-flow anomaly model for the Threat Intel Platform.

The ALLinONE bundle contains a large nfdump-style flow CSV. Several columns in
that file are attack-derived and would leak the label into any model. This
script drops them explicitly, samples windows across the whole file, compares
several algorithms, tunes a decision threshold on a validation split and saves
the winning pipeline for the Project 2 API.

Usage (from the backend directory):
    python ml/train_network_model.py
    python ml/train_network_model.py --quick
    python ml/train_network_model.py --dataset "..\\ALLinONE\\allFlows.csv"
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

BACKEND_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET = BACKEND_ROOT.parent / "ALLinONE" / "allFlows.csv"
DEFAULT_OUTPUT = BACKEND_ROOT / "app" / "data" / "models" / "network_flow_model.joblib"
DEFAULT_REPORT = BACKEND_ROOT / "app" / "data" / "models" / "network_flow_model_report.json"

# Identifiers, timestamps, raw addresses and attack-derived indicator columns
# are excluded. Columns 64..82 in the ALLinONE file literally contain labels
# such as "tcp_syn_f" / "normal" and caused the old 100% accuracy result.
EXCLUDED_COLUMNS = {
    "ID",
    "ts_year",
    "ts_month",
    "ts_day",
    "ts_hour",
    "ts_min",
    "ts_second",
    "te_year",
    "te_month",
    "te_day",
    "te_hour",
    "te_min",
    "te_second",
    "sa",
    "da",
    "smk",
    "dmk",
    "dtos",
    "_dir",
    "nh",
    "nhb",
    "svln",
    "dvln",
    "ismc",
    "odmc",
    "idmc",
    "osmc",
    "ra",
    "eng",
    "exid",
    "tr",
    "icmp_dst_ip_b",
    "icmp_src_ip",
    "udp_dst_p",
    "tcp_f_s",
    "tcp_f_n_a",
    "tcp_f_n_f",
    "tcp_f_n_r",
    "tcp_f_n_p",
    "tcp_f_n_u",
    "tcp_dst_p",
    "tcp_src_dst_f_s",
    "tcp_src_tftp",
    "tcp_src_kerb",
    "tcp_src_rpc",
    "tcp_dst_p_src",
    "smtp_dst",
    "udp_p_r_range",
    "p_range_dst",
    "udp_src_p_0",
    "attack_t",
    "attack_a",
    *{f"mpls{i}" for i in range(1, 11)},
}


@dataclass
class Reservoir:
    capacity: int
    rng: random.Random
    seen: int = 0
    items: list[Any] = field(default_factory=list)

    def add(self, item: Any) -> None:
        self.seen += 1
        if len(self.items) < self.capacity:
            self.items.append(item)
            return
        index = self.rng.randrange(self.seen)
        if index < self.capacity:
            self.items[index] = item


@dataclass
class Sample:
    features: list[bytes]
    label: int
    attack_type: str


def _read_header(path: Path) -> list[str]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return next(csv.reader(handle))


def _split_row(line: bytes) -> list[bytes] | None:
    """Fast parser for the fully quoted ALLinONE CSV rows."""
    stripped = line.rstrip(b"\r\n")
    if not stripped or stripped[:1] != b'"':
        return None
    parts = stripped.split(b'","')
    if len(parts) < 85:
        return None
    parts[0] = parts[0][1:]
    parts[-1] = parts[-1].rstrip(b'"')
    return parts


def collect_full_scan(
    path: Path,
    *,
    normal_limit: int,
    attack_limit: int,
    per_class_limit: int,
    seed: int,
    chunk_mb: int = 128,
) -> tuple[list[str], list["Sample"], dict[str, Any]]:
    """Single pass over the entire file with reservoir sampling."""
    header = _read_header(path)
    feature_names = [name for name in header if name not in EXCLUDED_COLUMNS]
    if "attack_a" not in header or "attack_t" not in header:
        raise SystemExit("dataset must contain attack_t and attack_a columns")
    feature_indices = [header.index(name) for name in feature_names]
    label_index = header.index("attack_a")
    attack_index = header.index("attack_t")
    size = path.stat().st_size
    rng = random.Random(seed)

    normal = Reservoir(normal_limit, rng)
    attacks: dict[str, Reservoir] = defaultdict(lambda: Reservoir(per_class_limit, rng))
    attack_total = 0
    rows_seen = 0
    parse_errors = 0
    started = time.time()
    chunk_bytes = chunk_mb * 1024 * 1024
    processed = 0
    last_report = 0.0

    with path.open("rb") as handle:
        handle.readline()
        buffer = b""
        while True:
            chunk = handle.read(chunk_bytes)
            if not chunk:
                break
            buffer += chunk
            lines = buffer.split(b"\n")
            buffer = lines.pop()
            for line in lines:
                parts = _split_row(line)
                if parts is None:
                    parse_errors += 1
                    continue
                rows_seen += 1
                label = parts[label_index].strip(b'"')
                if label == b"1":
                    attack_type = parts[attack_index].strip(b'"').decode("utf-8", "ignore").lower() or "unknown"
                    attacks[attack_type].add([parts[i].strip(b'"') for i in feature_indices])
                    attack_total += 1
                elif label == b"0":
                    normal.add([parts[i].strip(b'"') for i in feature_indices])
            processed += len(chunk)
            now = time.time()
            if now - last_report >= 30:
                last_report = now
                pct = processed / size * 100
                print(
                    f"scan {pct:5.1f}% rows={rows_seen:,} normal={len(normal.items):,} "
                    f"attacks={attack_total:,} errors={parse_errors:,} "
                    f"elapsed={now - started:.0f}s",
                    flush=True,
                )

    attack_samples: list[tuple[list[bytes], str]] = []
    for attack_type, reservoir in attacks.items():
        attack_samples.extend((values, attack_type) for values in reservoir.items)

    if len(attack_samples) > attack_limit:
        grouped: dict[str, list[list[bytes]]] = defaultdict(list)
        for values, attack_type in attack_samples:
            grouped[attack_type].append(values)
        total = len(attack_samples)
        quotas = {
            attack_type: max(200, int(attack_limit * len(values) / total))
            for attack_type, values in grouped.items()
        }
        while sum(quotas.values()) > attack_limit:
            largest = max(quotas, key=quotas.get)
            if quotas[largest] <= 200:
                break
            quotas[largest] -= 1
        attack_samples = []
        for attack_type, values in grouped.items():
            quota = min(len(values), quotas[attack_type])
            attack_samples.extend(
                (value, attack_type) for value in rng.sample(values, quota)
            )

    rng.shuffle(attack_samples)
    normal_values = normal.items
    rng.shuffle(normal_values)
    samples = [Sample(values, 0, "none") for values in normal_values]
    samples.extend(Sample(values, 1, attack_type) for values, attack_type in attack_samples)
    rng.shuffle(samples)
    summary = {
        "mode": "full",
        "rows_scanned": rows_seen,
        "dataset_rows_estimate": 39603675,
        "parse_errors": parse_errors,
        "normal_sampled": len(normal_values),
        "attack_sampled": len(attack_samples),
        "attack_type_counts": dict(Counter(sample.attack_type for sample in samples if sample.label == 1)),
        "elapsed_seconds": round(time.time() - started, 2),
    }
    return feature_names, samples, summary


def collect_windows(
    path: Path,
    *,
    windows: int,
    rows_per_window: int,
    normal_limit: int,
    attack_limit: int,
    per_class_limit: int,
    seed: int,
) -> tuple[list[str], list[Sample], dict[str, Any]]:
    header = _read_header(path)
    feature_names = [name for name in header if name not in EXCLUDED_COLUMNS]
    if "attack_a" not in header or "attack_t" not in header:
        raise SystemExit("dataset must contain attack_t and attack_a columns")
    feature_indices = [header.index(name) for name in feature_names]
    label_index = header.index("attack_a")
    attack_index = header.index("attack_t")
    size = path.stat().st_size
    rng = random.Random(seed)

    normal = Reservoir(normal_limit, rng)
    attacks: dict[str, Reservoir] = defaultdict(lambda: Reservoir(per_class_limit, rng))
    attack_total = 0
    rows_seen = 0
    started = time.time()

    with path.open("rb") as handle:
        for window in range(windows):
            fraction = (window + rng.random() * 0.7) / windows
            handle.seek(min(size - 1, int(size * fraction)))
            handle.readline()
            for _ in range(rows_per_window):
                line = handle.readline()
                if not line:
                    break
                try:
                    row = next(csv.reader([line.decode("utf-8", "ignore")]))
                except (csv.Error, UnicodeDecodeError):
                    continue
                if len(row) < len(header):
                    continue
                rows_seen += 1
                try:
                    label = int(row[label_index].strip().strip('"'))
                except (TypeError, ValueError):
                    continue
                attack_type = row[attack_index].strip().lower() or "unknown"
                values = [row[index].strip() for index in feature_indices]
                if label == 0:
                    normal.add(values)
                else:
                    attacks[attack_type].add(values)
                    attack_total += 1
            if (window + 1) % 10 == 0:
                elapsed = time.time() - started
                print(
                    f"windows {window + 1}/{windows} rows={rows_seen:,} "
                    f"normal={len(normal.items):,} attacks={attack_total:,} "
                    f"elapsed={elapsed:.1f}s",
                    flush=True,
                )

    attack_samples: list[tuple[list[str], str]] = []
    for attack_type, reservoir in attacks.items():
        attack_samples.extend((values, attack_type) for values in reservoir.items)

    if len(attack_samples) > attack_limit:
        grouped: dict[str, list[list[str]]] = defaultdict(list)
        for values, attack_type in attack_samples:
            grouped[attack_type].append(values)
        total = len(attack_samples)
        quotas = {
            attack_type: max(150, int(attack_limit * len(values) / total))
            for attack_type, values in grouped.items()
        }
        while sum(quotas.values()) > attack_limit:
            largest = max(quotas, key=quotas.get)
            if quotas[largest] <= 150:
                break
            quotas[largest] -= 1
        attack_samples = []
        for attack_type, values in grouped.items():
            quota = min(len(values), quotas[attack_type])
            attack_samples.extend(
                (value, attack_type) for value in rng.sample(values, quota)
            )

    rng.shuffle(attack_samples)
    normal_values = normal.items
    rng.shuffle(normal_values)

    samples = [Sample(values, 0, "none") for values in normal_values]
    samples.extend(Sample(values, 1, attack_type) for values, attack_type in attack_samples)
    rng.shuffle(samples)

    summary = {
        "rows_scanned": rows_seen,
        "normal_sampled": len(normal_values),
        "attack_sampled": len(attack_samples),
        "attack_type_counts": dict(Counter(sample.attack_type for sample in samples if sample.label == 1)),
        "windows": windows,
        "rows_per_window": rows_per_window,
        "elapsed_seconds": round(time.time() - started, 2),
    }
    return feature_names, samples, summary


def prepare_frame(feature_names: list[str], samples: list[Sample]) -> tuple[pd.DataFrame, pd.Series, pd.Series, dict[str, Any]]:
    frame = pd.DataFrame(
        [
            [value.decode("utf-8", "ignore") if isinstance(value, bytes) else value for value in sample.features]
            for sample in samples
        ],
        columns=feature_names,
    )
    labels = pd.Series([sample.label for sample in samples], name="label")
    attack_types = pd.Series([sample.attack_type for sample in samples], name="attack_type")

    numeric: list[str] = []
    categorical: list[str] = []
    dropped: list[str] = []
    for column in feature_names:
        values = frame[column].astype("string").str.strip()
        numeric_values = pd.to_numeric(values, errors="coerce")
        if numeric_values.notna().mean() >= 0.95:
            frame[column] = numeric_values.astype(float)
            unique = numeric_values.nunique(dropna=True)
            if unique <= 1:
                dropped.append(column)
            else:
                numeric.append(column)
        else:
            cleaned = (
                values.str.lower()
                .replace({"": "missing", "nan": "missing", "none": "missing", "<na>": "missing"})
                .fillna("missing")
            )
            unique = cleaned.nunique(dropna=False)
            if unique <= 1 or unique > 40:
                dropped.append(column)
            else:
                frame[column] = cleaned.astype(str)
                categorical.append(column)

    features = numeric + categorical
    frame = frame[features].copy()
    frame["__label"] = labels.to_numpy()
    frame["__attack_type"] = attack_types.to_numpy()
    before = len(frame)
    frame = (
        frame.sort_values("__label", ascending=False)
        .drop_duplicates(subset=features, keep="first")
        .reset_index(drop=True)
    )
    duplicates = before - len(frame)
    summary = {
        "numeric_features": numeric,
        "categorical_features": categorical,
        "dropped_features": dropped,
        "duplicate_rows_removed": duplicates,
        "feature_count": len(features),
    }
    return frame, frame["__label"].astype(int), frame["__attack_type"], summary


def make_preprocessor(
    numeric: list[str], categorical: list[str], *, scale: bool
) -> ColumnTransformer:
    numeric_steps: list[tuple[str, Any]] = [
        ("imputer", SimpleImputer(strategy="median")),
    ]
    if scale:
        numeric_steps.append(("scaler", StandardScaler()))
    return ColumnTransformer(
        transformers=[
            ("num", Pipeline(numeric_steps), numeric),
            (
                "cat",
                Pipeline(
                    [
                        ("imputer", SimpleImputer(strategy="constant", fill_value="missing")),
                        (
                            "onehot",
                            OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                        ),
                    ]
                ),
                categorical,
            ),
        ],
        remainder="drop",
    )


def build_pipeline(kind: str, numeric: list[str], categorical: list[str]) -> Pipeline:
    pre = make_preprocessor(numeric, categorical, scale=kind == "logistic")
    if kind == "rf":
        model: Any = RandomForestClassifier(
            n_estimators=220,
            max_depth=22,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=-1,
        )
    elif kind == "et":
        model = ExtraTreesClassifier(
            n_estimators=300,
            max_depth=None,
            min_samples_leaf=1,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
    elif kind == "hgb":
        model = HistGradientBoostingClassifier(
            max_iter=300,
            learning_rate=0.08,
            max_leaf_nodes=31,
            early_stopping=True,
            validation_fraction=0.12,
            n_iter_no_change=25,
            random_state=42,
        )
    elif kind == "logistic":
        model = LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            random_state=42,
        )
    elif kind == "lgbm":
        from lightgbm import LGBMClassifier

        model = LGBMClassifier(
            n_estimators=450,
            learning_rate=0.05,
            num_leaves=63,
            subsample=0.9,
            colsample_bytree=0.9,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
            verbosity=-1,
        )
    else:
        raise ValueError(f"unknown model kind {kind}")
    return Pipeline([("preprocessor", pre), ("model", model)])


def tune_threshold(scores: np.ndarray, labels: np.ndarray, *, max_fpr: float) -> float:
    best = (0.5, -1.0, 1.0)
    for threshold in np.linspace(0.05, 0.95, 91):
        predictions = (scores >= threshold).astype(int)
        tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
        if fpr <= max_fpr and f1 > best[1]:
            best = (float(threshold), float(f1), float(fpr))
    if best[1] < 0:
        for threshold in np.linspace(0.05, 0.95, 91):
            predictions = (scores >= threshold).astype(int)
            tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
            f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
            if f1 > best[1]:
                fpr = fp / (fp + tn) if (fp + tn) else 0.0
                best = (float(threshold), float(f1), float(fpr))
    return best[0]


def evaluate(
    labels: np.ndarray,
    attack_types: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    predictions = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
    precision = precision_score(labels, predictions, zero_division=0)
    recall = recall_score(labels, predictions, zero_division=0)
    f1 = f1_score(labels, predictions, zero_division=0)
    per_attack: dict[str, Any] = {}
    for attack_type in sorted({item for item in attack_types if item != "none"}):
        mask = (labels == 1) & (attack_types == attack_type)
        if mask.any():
            per_attack[str(attack_type)] = round(float(predictions[mask].mean()), 4)
    try:
        auc = float(roc_auc_score(labels, scores))
    except ValueError:
        auc = 0.0
    try:
        ap = float(average_precision_score(labels, scores))
    except ValueError:
        ap = 0.0
    return {
        "accuracy": round(float(accuracy_score(labels, predictions)), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1_score": round(float(f1), 4),
        "fpr": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        "fnr": round(float(fn / (fn + tp)) if (fn + tp) else 0.0, 4),
        "roc_auc": round(auc, 4),
        "pr_auc": round(ap, 4),
        "threshold": round(float(threshold), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "total": len(labels),
        "normal": int((labels == 0).sum()),
        "attack": int((labels == 1).sum()),
        "per_attack_recall": per_attack,
    }


def train_candidate(
    kind: str,
    name: str,
    x_train: pd.DataFrame,
    y_train: np.ndarray,
    x_val: pd.DataFrame,
    y_val: np.ndarray,
    x_test: pd.DataFrame,
    y_test: np.ndarray,
    attack_test: np.ndarray,
    numeric: list[str],
    categorical: list[str],
    max_fpr: float,
) -> tuple[dict[str, Any], Pipeline | None]:
    started = time.time()
    pipeline = build_pipeline(kind, numeric, categorical)
    pipeline.fit(x_train, y_train)
    validation_scores = pipeline.predict_proba(x_val)[:, 1]
    threshold = tune_threshold(validation_scores, y_val, max_fpr=max_fpr)
    test_scores = pipeline.predict_proba(x_test)[:, 1]
    metrics = evaluate(y_test, attack_test, test_scores, threshold)
    metrics["train_seconds"] = round(time.time() - started, 2)
    metrics["model"] = name
    print(
        f"{name:<18} f1={metrics['f1_score']:.4f} recall={metrics['recall']:.4f} "
        f"fpr={metrics['fpr']:.4f} auc={metrics['roc_auc']:.4f} "
        f"threshold={threshold:.2f} time={metrics['train_seconds']}s",
        flush=True,
    )
    return metrics, pipeline


def train_isolation(
    x_train: pd.DataFrame,
    y_train: np.ndarray,
    x_val: pd.DataFrame,
    y_val: np.ndarray,
    x_test: pd.DataFrame,
    y_test: np.ndarray,
    attack_test: np.ndarray,
    numeric: list[str],
    categorical: list[str],
    max_fpr: float,
) -> dict[str, Any]:
    started = time.time()
    preprocessor = make_preprocessor(numeric, categorical, scale=False)
    preprocessor.fit(x_train)
    normal_matrix = preprocessor.transform(x_train[y_train == 0])
    model = IsolationForest(
        n_estimators=220,
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(normal_matrix)
    validation_scores = -model.score_samples(preprocessor.transform(x_val))
    candidates = np.quantile(validation_scores, np.linspace(0.5, 0.999, 120))
    best_threshold = float(candidates[0])
    best_f1 = -1.0
    for threshold in candidates:
        predictions = (validation_scores >= threshold).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_val, predictions, labels=[0, 1]).ravel()
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
        if fpr <= max_fpr and f1 > best_f1:
            best_f1 = f1
            best_threshold = float(threshold)
    if best_f1 < 0:
        for threshold in candidates:
            predictions = (validation_scores >= threshold).astype(int)
            tn, fp, fn, tp = confusion_matrix(y_val, predictions, labels=[0, 1]).ravel()
            f1 = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0
            if f1 > best_f1:
                best_f1 = f1
                best_threshold = float(threshold)
    test_scores = -model.score_samples(preprocessor.transform(x_test))
    metrics = evaluate(y_test, attack_test, test_scores, best_threshold)
    metrics["train_seconds"] = round(time.time() - started, 2)
    metrics["model"] = "Isolation Forest (unsupervised)"
    print(
        f"{metrics['model']:<18} f1={metrics['f1_score']:.4f} recall={metrics['recall']:.4f} "
        f"fpr={metrics['fpr']:.4f} auc={metrics['roc_auc']:.4f} "
        f"threshold={metrics['threshold']:.3f} time={metrics['train_seconds']}s",
        flush=True,
    )
    return metrics


def top_features(pipeline: Pipeline, limit: int = 20) -> list[dict[str, Any]]:
    try:
        names = list(pipeline.named_steps["preprocessor"].get_feature_names_out())
        estimator = pipeline.named_steps["model"]
        if hasattr(estimator, "feature_importances_"):
            values = estimator.feature_importances_
        elif hasattr(estimator, "coef_"):
            values = np.abs(estimator.coef_).ravel()
        else:
            return []
    except Exception:
        return []
    if len(names) != len(values):
        return []
    ordered = sorted(
        ({"feature": str(name), "importance": round(float(value), 5)} for name, value in zip(names, values, strict=True)),
        key=lambda item: item["importance"],
        reverse=True,
    )
    return ordered[:limit]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--scan", choices=["full", "windows"], default="full")
    parser.add_argument("--chunk-mb", type=int, default=128)
    parser.add_argument("--windows", type=int, default=80)
    parser.add_argument("--rows-per-window", type=int, default=30000)
    parser.add_argument("--normal-limit", type=int, default=400000)
    parser.add_argument("--attack-limit", type=int, default=400000)
    parser.add_argument("--per-class-limit", type=int, default=60000)
    parser.add_argument("--max-fpr", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()

    if args.quick:
        args.scan = "windows"
        args.windows = 24
        args.rows_per_window = 8000
        args.normal_limit = 30000
        args.attack_limit = 30000
        args.per_class_limit = 8000
        if args.output == DEFAULT_OUTPUT:
            args.output = args.output.with_name("quick-network_flow_model.joblib")
        if not args.report.name.startswith("quick-"):
            args.report = args.report.with_name(f"quick-{args.report.name}")

    if not args.dataset.exists():
        raise SystemExit(f"dataset not found: {args.dataset}")

    print(f"dataset={args.dataset} size={args.dataset.stat().st_size / (1024**3):.2f} GiB")
    if args.scan == "full":
        feature_names, samples, sampling = collect_full_scan(
            args.dataset,
            normal_limit=args.normal_limit,
            attack_limit=args.attack_limit,
            per_class_limit=args.per_class_limit,
            seed=args.seed,
            chunk_mb=args.chunk_mb,
        )
    else:
        feature_names, samples, sampling = collect_windows(
            args.dataset,
            windows=args.windows,
            rows_per_window=args.rows_per_window,
            normal_limit=args.normal_limit,
            attack_limit=args.attack_limit,
            per_class_limit=args.per_class_limit,
            seed=args.seed,
        )
    print(f"sampled {len(samples):,} rows: {sampling['attack_type_counts']}")

    frame, labels, attack_types, prep = prepare_frame(feature_names, samples)
    print(
        f"features={prep['feature_count']} numeric={len(prep['numeric_features'])} "
        f"categorical={len(prep['categorical_features'])} dropped={len(prep['dropped_features'])} "
        f"duplicates_removed={prep['duplicate_rows_removed']}"
    )
    numeric = prep["numeric_features"]
    categorical = prep["categorical_features"]
    features_matrix = frame[numeric + categorical]
    y = labels.to_numpy()
    attack_values = attack_types.to_numpy()

    train_x, test_x, train_y, test_y, _train_attack, attack_test = train_test_split(
        features_matrix, y, attack_values, test_size=0.25, stratify=y, random_state=args.seed
    )
    x_train, x_val, y_train, y_val = train_test_split(
        train_x, train_y, test_size=0.2, stratify=train_y, random_state=args.seed
    )

    candidates: list[dict[str, Any]] = []
    for kind, name in (
        ("hgb", "HistGradientBoosting"),
        ("lgbm", "LightGBM"),
        ("rf", "RandomForest"),
        ("et", "ExtraTrees"),
        ("logistic", "LogisticRegression"),
    ):
        try:
            metrics, _ = train_candidate(
                kind,
                name,
                x_train,
                y_train,
                x_val,
                y_val,
                test_x,
                test_y,
                attack_test,
                numeric,
                categorical,
                args.max_fpr,
            )
            candidates.append(metrics)
        except Exception as exc:  # optional dependency or model failure
            print(f"{name} skipped: {type(exc).__name__}: {exc}")
    candidates.append(
        train_isolation(
            x_train,
            y_train,
            x_val,
            y_val,
            test_x,
            test_y,
            attack_test,
            numeric,
            categorical,
            args.max_fpr,
        )
    )

    supervised = [item for item in candidates if "unsupervised" not in item["model"]]
    best = sorted(
        supervised,
        key=lambda item: (item["f1_score"], -item["fpr"], item["precision"]),
        reverse=True,
    )[0]
    kind_by_name = {
        "HistGradientBoosting": "hgb",
        "LightGBM": "lgbm",
        "RandomForest": "rf",
        "ExtraTrees": "et",
        "LogisticRegression": "logistic",
    }
    best_kind = kind_by_name[best["model"]]
    print(f"selected={best['model']} f1={best['f1_score']} fpr={best['fpr']}")

    final_pipeline = build_pipeline(best_kind, numeric, categorical)
    final_pipeline.fit(features_matrix, y)
    importance = top_features(final_pipeline)

    output = {
        "schema_version": 1,
        "model_type": best_kind,
        "model_name": best["model"],
        "pipeline": final_pipeline,
        "feature_names": numeric + categorical,
        "numeric_features": numeric,
        "categorical_features": categorical,
        "threshold": float(best["threshold"]),
        "metrics": best,
        "comparison": candidates,
        "per_attack_recall": best.get("per_attack_recall", {}),
        "top_features": importance,
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dataset": str(args.dataset),
        "sampling": sampling,
        "preparation": prep,
        "label_map": {"0": "normal", "1": "attack"},
        "notes": [
            "Attack-derived indicator columns 64..82 were excluded to prevent label leakage.",
            "The model expects nfdump/silk-style flow features and only scores events with sufficient feature coverage.",
        ],
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(output, args.output, compress=3)
    report = {key: value for key, value in output.items() if key != "pipeline"}
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"model saved: {args.output} ({args.output.stat().st_size / 1024 / 1024:.2f} MiB)")
    print(f"report saved: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Network-flow ML scoring for Project 2.

The model is a leakage-safe LightGBM pipeline trained by
``ml/train_network_model.py`` on the ALLinONE flow dataset. It only scores
events that carry enough nfdump/silk-style flow fields; ordinary syslog/EDR
events are left to the statistical anomaly detector.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import BACKEND_ROOT, get_settings
from app.models import Anomaly, Incident, utcnow

log = logging.getLogger(__name__)

_MODEL: dict[str, Any] | None = None
_MODEL_PATH: str | None = None
_MODEL_ERROR: str | None = None
_LOCK = threading.Lock()

FIELD_ALIASES: dict[str, list[str]] = {
    "td": [
        "duration",
        "flow_duration",
        "FlowDuration",
        "event_duration",
        "elapsed",
        "event.duration",
        "flow.duration",
    ],
    "sp": [
        "src_port",
        "source_port",
        "SourcePort",
        "sourcePort",
        "sport",
        "local_port",
        "LocalPort",
        "source.port",
        "Source Port",
    ],
    "dp": [
        "dst_port",
        "dest_port",
        "destination_port",
        "DestinationPort",
        "destinationPort",
        "dport",
        "remote_port",
        "RemotePort",
        "destination.port",
        "Destination Port",
    ],
    "pr": [
        "protocol",
        "proto",
        "ProtocolName",
        "network.transport",
        "Protocol",
        "transport",
        "network.protocol",
    ],
    "stos": ["tos", "src_tos", "ip_tos", "source.tos"],
    "ipkt": [
        "packets_in",
        "in_packets",
        "PacketsReceived",
        "bwd_packets",
        "destination.packets",
        "received_packets",
        "flow.packets_in",
    ],
    "ibyt": [
        "bytes_in",
        "in_bytes",
        "BytesReceived",
        "received_bytes",
        "destination.bytes",
        "flow.bytes_in",
    ],
    "opkt": [
        "packets_out",
        "out_packets",
        "PacketsSent",
        "fwd_packets",
        "source.packets",
        "sent_packets",
    ],
    "obyt": [
        "bytes_out",
        "out_bytes",
        "BytesSent",
        "sent_bytes",
        "source.bytes",
    ],
    "_in": ["in_iface", "input_interface", "ingress_interface", "in"],
    "out": ["out_iface", "output_interface", "egress_interface", "out"],
    "sas": ["src_asn", "source_asn", "source.as.number", "source.asn"],
    "das": ["dst_asn", "destination_asn", "destination.as.number", "destination.asn"],
    "_flag1": ["tcp_flag1", "flags.1", "tcp_flags.1"],
    "_flag2": ["tcp_flag2", "flags.2", "tcp_flags.2"],
    "_flag3": ["tcp_flag3", "flags.3", "tcp_flags.3"],
    "_flag4": ["tcp_flag4", "flags.4", "tcp_flags.4"],
    "_flag5": ["tcp_flag5", "flags.5", "tcp_flags.5"],
    "_flag6": ["tcp_flag6", "flags.6", "tcp_flags.6"],
}
TCP_FLAG_FIELDS = ["_flag1", "_flag2", "_flag3", "_flag4", "_flag5", "_flag6"]
FLAG_SOURCE_KEYS = ["flags", "tcp_flags", "TcpFlags", "tcp.flags", "network.tcp.flags"]
CATEGORICAL_FEATURES = {"pr", *TCP_FLAG_FIELDS}


def _resolve_model_path() -> Path:
    configured = Path(get_settings().ml_model_path)
    if configured.is_absolute():
        return configured
    return (BACKEND_ROOT / configured).resolve()


def load_model(force: bool = False) -> dict[str, Any] | None:
    """Load the joblib artifact once, returning None when unavailable."""
    global _MODEL, _MODEL_PATH, _MODEL_ERROR
    settings = get_settings()
    path = _resolve_model_path()
    with _LOCK:
        if not settings.ml_enabled:
            _MODEL = None
            _MODEL_PATH = str(path)
            _MODEL_ERROR = "ml_disabled"
            return None
        if not force and _MODEL is not None and str(path) == _MODEL_PATH:
            return _MODEL
        _MODEL = None
        _MODEL_PATH = str(path)
        _MODEL_ERROR = None
        if not path.exists():
            _MODEL_ERROR = f"model_not_found: {path}"
            return None
        try:
            artifact = joblib.load(path)
        except Exception as exc:
            _MODEL_ERROR = f"model_load_failed: {type(exc).__name__}: {exc}"
            log.exception("ml_model_load_failed")
            return None
        if not isinstance(artifact, dict) or "pipeline" not in artifact:
            _MODEL_ERROR = "invalid_model_artifact"
            return None
        _MODEL = artifact
        return _MODEL


def reload_model() -> dict[str, Any] | None:
    return load_model(force=True)


def model_status() -> dict[str, Any]:
    settings = get_settings()
    path = _resolve_model_path()
    model = load_model()
    if model is None:
        return {
            "enabled": settings.ml_enabled,
            "loaded": False,
            "path": str(path),
            "exists": path.exists(),
            "error": _MODEL_ERROR,
        }
    metadata = {key: value for key, value in model.items() if key != "pipeline"}
    metadata.update(
        {
            "enabled": settings.ml_enabled,
            "loaded": True,
            "path": str(path),
            "exists": True,
            "size_bytes": path.stat().st_size,
            "threshold": threshold_for(model),
            "feature_count": len(model.get("feature_names") or []),
            "min_features": settings.ml_min_features,
            "min_coverage": settings.ml_min_coverage,
            "error": _MODEL_ERROR,
        }
    )
    return metadata


def threshold_for(model: dict[str, Any] | None = None) -> float:
    settings = get_settings()
    active = model or load_model()
    default = float(active.get("threshold", 0.5)) if active else 0.5
    return float(settings.ml_threshold) if settings.ml_threshold > 0 else default


def _flatten(obj: Any, prefix: str = "", out: dict[str, Any] | None = None, depth: int = 0) -> dict[str, Any]:
    if out is None:
        out = {}
    if depth > 7 or not isinstance(obj, dict):
        return out
    for key, value in obj.items():
        full = f"{prefix}{key}"
        if isinstance(value, dict):
            _flatten(value, full + ".", out, depth + 1)
        elif isinstance(value, list):
            out[full] = value
        else:
            out[full] = value
            if full != key and key not in out:
                out[key] = value
    return out


def _expand_flags(flat: dict[str, Any]) -> None:
    for key in FLAG_SOURCE_KEYS:
        raw = flat.get(key)
        if raw is None:
            continue
        text = str(raw).strip()
        if len(text) >= 6:
            for index, char in enumerate(text[:6]):
                flat.setdefault(TCP_FLAG_FIELDS[index], char)
        return


def _lookup(flat: dict[str, Any], feature: str) -> Any:
    if feature in flat:
        return flat[feature]
    normalized = feature.lower().replace(" ", "").replace("_", "")
    for key, value in flat.items():
        if str(key).lower().replace(" ", "").replace("_", "") == normalized:
            return value
    for alias in FIELD_ALIASES.get(feature, []):
        if alias in flat:
            return flat[alias]
        alias_normalized = alias.lower().replace(" ", "").replace("_", "")
        for key, value in flat.items():
            if str(key).lower().replace(" ", "").replace("_", "") == alias_normalized:
                return value
    return None


def _extract_row(
    payload: dict[str, Any] | None,
    feature_names: list[str],
    explicit_features: dict[str, Any] | None = None,
) -> tuple[list[Any], int, list[str]]:
    flat = _flatten(payload or {})
    if explicit_features:
        flat.update(_flatten(explicit_features))
    _expand_flags(flat)
    row: list[Any] = []
    missing: list[str] = []
    used = 0
    for feature in feature_names:
        value = _lookup(flat, feature)
        if value is None or (isinstance(value, str) and not value.strip()):
            missing.append(feature)
            row.append("missing" if feature in CATEGORICAL_FEATURES else np.nan)
            continue
        used += 1
        if feature in CATEGORICAL_FEATURES:
            row.append(str(value).strip().lower())
            continue
        try:
            row.append(float(value))
        except (TypeError, ValueError):
            row.append(np.nan)
    return row, used, missing


def _severity(probability: float) -> str:
    if probability >= 0.95:
        return "critical"
    if probability >= 0.85:
        return "high"
    if probability >= 0.7:
        return "medium"
    return "low"


def _result_for(
    model: dict[str, Any],
    payload: dict[str, Any] | None,
    *,
    explicit_features: dict[str, Any] | None = None,
    threshold: float | None = None,
) -> dict[str, Any]:
    settings = get_settings()
    feature_names = list(model.get("feature_names") or [])
    row, used, missing = _extract_row(payload, feature_names, explicit_features)
    coverage = used / max(1, len(feature_names))
    if used < settings.ml_min_features or coverage < settings.ml_min_coverage:
        return {
            "status": "insufficient_features",
            "score": None,
            "is_anomaly": False,
            "features_used": used,
            "feature_count": len(feature_names),
            "coverage": round(coverage, 4),
            "missing_features": missing[:12],
            "threshold": threshold_for(model),
            "model": model.get("model_name", model.get("model_type", "unknown")),
        }
    cut = threshold if threshold is not None else threshold_for(model)
    frame = pd.DataFrame([row], columns=feature_names)
    probability = float(model["pipeline"].predict_proba(frame)[0][1])
    is_anomaly = probability >= cut
    return {
        "status": "ok",
        "score": round(probability, 6),
        "is_anomaly": bool(is_anomaly),
        "severity": _severity(probability) if is_anomaly else "low",
        "label": "attack" if is_anomaly else "normal",
        "features_used": used,
        "feature_count": len(feature_names),
        "coverage": round(coverage, 4),
        "missing_features": missing[:12],
        "threshold": round(float(cut), 6),
        "model": model.get("model_name", model.get("model_type", "unknown")),
        "trained_at": model.get("trained_at"),
    }


def score_payload(
    payload: dict[str, Any] | None = None,
    *,
    features: dict[str, Any] | None = None,
    threshold: float | None = None,
) -> dict[str, Any]:
    model = load_model()
    if model is None:
        return {
            "status": "unavailable",
            "error": _MODEL_ERROR,
            "score": None,
            "is_anomaly": False,
        }
    return _result_for(model, payload, explicit_features=features, threshold=threshold)


def score_batch(
    payloads: list[dict[str, Any]],
    *,
    threshold: float | None = None,
) -> list[dict[str, Any]]:
    model = load_model()
    if model is None:
        return [
            {"status": "unavailable", "error": _MODEL_ERROR, "score": None, "is_anomaly": False}
            for _ in payloads
        ]
    return [_result_for(model, payload, threshold=threshold) for payload in payloads]


async def apply_ml_scores(session: AsyncSession, events: list[Any]) -> dict[str, Any]:
    """Score newly ingested events and persist ML anomalies/incidents.

    Returns a small counter bundle so the ingest ledger can expose ML activity.
    """
    settings = get_settings()
    stats: dict[str, Any] = {
        "available": False,
        "scored": 0,
        "insufficient": 0,
        "anomalies": 0,
        "incidents": 0,
        "max_score": 0.0,
    }
    if not settings.ml_enabled or not events:
        return stats
    model = load_model()
    if model is None:
        return stats
    stats["available"] = True
    threshold = threshold_for(model)

    for event in events:
        try:
            result = _result_for(model, event.payload or {}, threshold=threshold)
        except Exception:
            log.exception("ml_score_failed", extra={"event_id": getattr(event, "event_id", None)})
            continue
        if result["status"] != "ok":
            stats["insufficient"] += 1
            continue
        stats["scored"] += 1
        probability = float(result["score"])
        stats["max_score"] = max(stats["max_score"], round(probability, 4))
        event.anomaly_score = max(float(event.anomaly_score or 0.0), round(probability * 100, 2))
        tags = list(event.tags or [])
        if "ml:network" not in tags:
            tags.append("ml:network")
        if result["is_anomaly"]:
            for tag in (
                "ml:anomaly",
                f"ml:severity:{result['severity']}",
                f"ml:score:{int(probability * 100)}",
            ):
                if tag not in tags:
                    tags.append(tag)
        event.tags = tags
        payload = dict(event.payload or {})
        payload["ml"] = {
            "score": result["score"],
            "is_anomaly": result["is_anomaly"],
            "severity": result["severity"],
            "threshold": result["threshold"],
            "coverage": result["coverage"],
            "features_used": result["features_used"],
            "model": result["model"],
        }
        event.payload = payload

        if not result["is_anomaly"]:
            continue

        anomaly_key = f"ml:{event.event_id}"
        existing = (
            await session.execute(select(Anomaly).where(Anomaly.anomaly_key == anomaly_key))
        ).scalars().first()
        if existing is not None:
            continue

        entity_type = "source_ip" if getattr(event, "source_ip", None) else "host"
        entity_value = getattr(event, "source_ip", None) or getattr(event, "host_name", None) or "unknown"
        anomaly = Anomaly(
            anomaly_key=anomaly_key,
            entity_type=entity_type,
            entity_value=str(entity_value),
            signal="ml_network_flow",
            score=round(probability * 10, 2),
            observed=round(probability * 100, 2),
            baseline_mean=round(threshold * 10, 2),
            baseline_std=0.0,
            bucket_start=event.event_timestamp,
            created_at=utcnow(),
        )
        session.add(anomaly)
        await session.flush()
        stats["anomalies"] += 1

        incident_key = f"ml:{event.event_id}"
        incident = (
            await session.execute(select(Incident).where(Incident.incident_key == incident_key))
        ).scalars().first()
        if incident is None:
            incident = Incident(
                incident_key=incident_key,
                title=f"شذوذ حركة شبكة (ML): {entity_value}",
                description=(
                    f"احتمال الشذوذ {probability:.3f} مقابل عتبة {threshold:.3f}؛ "
                    f"تغطية الميزات {result['coverage'] * 100:.0f}% "
                    f"({result['features_used']}/{result['feature_count']})."
                ),
                source="ml",
                severity=result["severity"],
                risk_score=min(100, int(probability * 100)),
                confidence=min(100, int(probability * 100)),
                status="new",
                rule_id="ml-network-flow",
                mitre_tactics=[],
                mitre_techniques=[],
                entity_type=entity_type,
                entity_value=str(entity_value),
                event_count=1,
                first_seen=event.event_timestamp,
                last_seen=event.event_timestamp,
                created_at=utcnow(),
                updated_at=utcnow(),
            )
            session.add(incident)
            await session.flush()
            stats["incidents"] += 1
        else:
            incident.last_seen = max(incident.last_seen, event.event_timestamp)
            incident.risk_score = max(incident.risk_score, min(100, int(probability * 100)))
            incident.updated_at = utcnow()
        anomaly.incident_id = incident.id

    return stats


def report_json() -> str:
    status = model_status()
    return json.dumps(status, ensure_ascii=False, indent=2, default=str)

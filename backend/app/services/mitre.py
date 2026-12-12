"""MITRE ATT&CK mapping and coverage calculations."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import DATA_DIR
from app.models import Alert, Incident


@lru_cache(maxsize=1)
def _attack() -> dict[str, Any]:
    return json.loads((DATA_DIR / "attack.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def tactics() -> list[dict[str, Any]]:
    return list(_attack()["tactics"])


@lru_cache(maxsize=1)
def techniques() -> list[dict[str, Any]]:
    return list(_attack()["techniques"])


@lru_cache(maxsize=1)
def technique_map() -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in techniques()}


@lru_cache(maxsize=1)
def tactic_map() -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in tactics()}


def tactics_for(technique_ids: list[str]) -> list[str]:
    result: list[str] = []
    for technique_id in technique_ids:
        for tactic_id in technique_map().get(technique_id, {}).get("tactic_ids", []):
            if tactic_id not in result:
                result.append(tactic_id)
    return result


def _mapping_text(parts: list[Any]) -> str:
    cleaned: list[str] = []
    for part in parts:
        if part is None:
            continue
        if isinstance(part, (list, tuple, set)):
            cleaned.extend(str(item) for item in part)
        elif isinstance(part, dict):
            cleaned.extend(str(value) for value in part.values())
        else:
            cleaned.append(str(part))
    return " ".join(cleaned).lower()


def map_text_to_techniques(text: str, limit: int = 6) -> list[str]:
    haystack = text.lower()
    found: list[str] = []
    for technique in techniques():
        if any(keyword.lower() in haystack for keyword in technique.get("keywords", [])):
            found.append(technique["id"])
            if len(found) >= limit:
                break
    return found


def mitre_ids_for_event(record: dict[str, Any]) -> list[str]:
    rule = record.get("rule") or {}
    mitre = rule.get("mitre") or {}
    explicit = mitre.get("id") if isinstance(mitre, dict) else None
    if isinstance(explicit, list) and explicit:
        return [str(item) for item in explicit if str(item).startswith("T")][:10]
    if isinstance(explicit, str) and explicit.startswith("T"):
        return [explicit]

    text = _mapping_text(
        [
            record.get("message"),
            (record.get("event") or {}).get("action"),
            (record.get("event") or {}).get("type"),
            (record.get("event") or {}).get("category"),
            rule.get("name"),
            rule.get("groups"),
            record.get("tags"),
            (record.get("soc") or {}).get("source_category"),
        ]
    )
    return map_text_to_techniques(text)


def mitre_ids_for_alert(record: dict[str, Any]) -> list[str]:
    explicit = record.get("mitre") or record.get("mitre_ids") or []
    if isinstance(explicit, dict):
        explicit = explicit.get("id") or []
    if isinstance(explicit, list) and explicit:
        return [str(item) for item in explicit if str(item).startswith("T")][:10]

    text = _mapping_text(
        [
            record.get("title"),
            record.get("description"),
            record.get("rule_id"),
            record.get("tags"),
        ]
    )
    return map_text_to_techniques(text)


async def matrix(session: AsyncSession) -> dict[str, Any]:
    incident_rows = list(
        (
            await session.execute(
                select(Incident.mitre_techniques, Incident.severity, Incident.risk_score)
            )
        ).all()
    )
    alert_rows = list((await session.execute(select(Alert.mitre_ids))).scalars().all())

    counts: dict[str, int] = {}
    risk: dict[str, int] = {}
    for technique_ids, _severity, risk_score in incident_rows:
        for technique_id in technique_ids or []:
            counts[technique_id] = counts.get(technique_id, 0) + 1
            risk[technique_id] = max(risk.get(technique_id, 0), int(risk_score or 0))
    for technique_ids in alert_rows:
        for technique_id in technique_ids or []:
            counts[technique_id] = counts.get(technique_id, 0) + 1

    columns = []
    for tactic in tactics():
        column_techniques = []
        for technique in techniques():
            if tactic["id"] not in technique.get("tactic_ids", []):
                continue
            column_techniques.append(
                {
                    "id": technique["id"],
                    "name": technique["name"],
                    "name_ar": technique["name_ar"],
                    "count": counts.get(technique["id"], 0),
                    "max_risk": risk.get(technique["id"], 0),
                }
            )
        columns.append({**tactic, "techniques": column_techniques})

    covered = sum(1 for technique in techniques() if counts.get(technique["id"], 0) > 0)
    return {
        "version": _attack().get("version"),
        "columns": columns,
        "summary": {
            "tactics": len(tactics()),
            "techniques": len(techniques()),
            "covered_techniques": covered,
            "coverage_percent": round(covered / max(len(techniques()), 1) * 100, 1),
            "total_signals": sum(counts.values()),
        },
    }


async def technique_detail(session: AsyncSession, technique_id: str) -> dict[str, Any] | None:
    technique = technique_map().get(technique_id)
    if technique is None:
        return None
    rows = list(
        (
            await session.execute(
                select(Incident).order_by(Incident.last_seen.desc()).limit(500)
            )
        ).scalars()
    )
    related = [row for row in rows if technique_id in (row.mitre_techniques or [])]
    return {
        "technique": technique,
        "tactics": [
            tactic_map()[tactic_id]
            for tactic_id in technique.get("tactic_ids", [])
            if tactic_id in tactic_map()
        ],
        "incident_count": len(related),
        "incidents": [
            {
                "id": row.id,
                "title": row.title,
                "severity": row.severity,
                "status": row.status,
                "last_seen": row.last_seen.isoformat() if row.last_seen else None,
            }
            for row in related[:50]
        ],
    }

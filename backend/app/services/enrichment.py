"""CTI indicator matching and observable extraction."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import normalize_severity, risk_from_severity
from app.models import IOC


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def extract_observables(record: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return unique (ioc_type, normalized_value, source_field) triples."""
    found: list[tuple[str, str, str]] = []

    def add(ioc_type: str, value: Any, field: str) -> None:
        text = _text(value)
        if not text:
            return
        normalized = (
            text.lower().rstrip(".")
            if ioc_type in {"domain", "url", "email", "sha256", "md5"}
            else text
        )
        item = (ioc_type, normalized, field)
        if normalized and item not in found:
            found.append(item)

    source = record.get("source") or {}
    destination = record.get("destination") or {}
    host = record.get("host") or {}
    dns = record.get("dns") or {}
    question = dns.get("question") or {}
    file_data = record.get("file") or {}
    file_hash = file_data.get("hash") or {}
    labels = record.get("labels") or {}
    http = record.get("http") or {}
    request = http.get("request") or {}

    add("ip", source.get("ip"), "source.ip")
    add("ip", destination.get("ip"), "destination.ip")
    add("domain", source.get("domain"), "source.domain")
    add("domain", question.get("name"), "dns.question.name")
    for index, ip in enumerate(host.get("ip") or []):
        add("ip", ip, f"host.ip[{index}]")
    add("sha256", file_hash.get("sha256"), "file.hash.sha256")
    add("md5", file_hash.get("md5"), "file.hash.md5")
    add("url", labels.get("url"), "labels.url")
    add("url", request.get("url"), "http.request.url")
    add("url", (record.get("url") or {}).get("full") if isinstance(record.get("url"), dict) else None, "url.full")
    add("email", labels.get("email"), "labels.email")

    return found


async def load_ioc_index(session: AsyncSession) -> dict[tuple[str, str], IOC]:
    rows = list(
        (await session.execute(select(IOC).where(IOC.is_active.is_(True)))).scalars()
    )
    index: dict[tuple[str, str], IOC] = {}
    for ioc in rows:
        index[(ioc.ioc_type, ioc.value.lower())] = ioc
    return index


def match_observables(
    index: dict[tuple[str, str], IOC],
    observables: list[tuple[str, str, str]],
) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    for ioc_type, value, field in observables:
        ioc = index.get((ioc_type, value.lower()))
        if ioc is None:
            continue
        matches.append(
            {
                "ioc_id": ioc.id,
                "ioc_type": ioc.ioc_type,
                "value": ioc.value,
                "matched_field": field,
                "matched_value": value,
                "source": ioc.source,
                "severity": ioc.severity,
                "confidence": ioc.confidence,
                "tags": list(ioc.tags or []),
            }
        )
    return matches


def risk_with_cti(record: dict[str, Any], matches: list[dict[str, Any]]) -> int:
    severity_label = normalize_severity(
        (record.get("event") or {}).get("severity_label")
    )
    raw_score = (record.get("event") or {}).get("risk_score")
    try:
        base = int(raw_score) if raw_score is not None else risk_from_severity(severity_label)
    except (TypeError, ValueError):
        base = risk_from_severity(severity_label)
    if matches:
        boost = max(int(match.get("confidence") or 0) for match in matches) // 5
        base = max(base, 80) + max(5, boost)
    return max(0, min(100, base))


def tags_with_cti(record: dict[str, Any], matches: list[dict[str, Any]]) -> list[str]:
    tags = [str(item) for item in (record.get("tags") or [])]
    for match in matches:
        tag = f"cti:{match.get('source') or 'feed'}"
        if tag not in tags:
            tags.append(tag)
        for ioc_tag in match.get("tags") or []:
            prefixed = f"ioc:{ioc_tag}"
            if prefixed not in tags:
                tags.append(prefixed)
    if matches and "cti:match" not in tags:
        tags.append("cti:match")
    return tags

"""Request payloads. Responses are explicit dicts from serializers."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=10, max_length=256)


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=10, max_length=256)
    role: str = Field(default="viewer", pattern="^(admin|analyst|hunter|viewer)$")


class UserUpdateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    email: str | None = Field(default=None, min_length=3, max_length=255)
    role: str | None = Field(default=None, pattern="^(admin|analyst|hunter|viewer)$")
    is_active: bool | None = None


class AdminPasswordResetRequest(BaseModel):
    new_password: str = Field(min_length=10, max_length=256)


class ConnectorConfigRequest(BaseModel):
    enabled: bool | None = None
    base_url: str | None = Field(default=None, max_length=512)
    username: str | None = Field(default=None, max_length=128)
    password: str | None = Field(default=None, max_length=512)
    bearer_token: str | None = Field(default=None, max_length=2048)
    events_subscription_id: str | None = Field(default=None, max_length=64)
    alerts_subscription_id: str | None = Field(default=None, max_length=64)


class IncidentCreateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    title: str = Field(min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=8000)
    severity: str = Field(default="medium", pattern="^(critical|high|medium|low|info)$")
    risk_score: int | None = Field(default=None, ge=0, le=100)
    confidence: int = Field(default=60, ge=0, le=100)
    assignee: str | None = Field(default=None, max_length=64)
    entity_type: str | None = Field(default=None, max_length=40)
    entity_value: str | None = Field(default=None, max_length=255)
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list, max_length=500)


class IncidentEventLinkRequest(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=500)


class IncidentUpdateRequest(BaseModel):
    status: str | None = Field(
        default=None,
        pattern="^(new|triaged|investigating|contained|closed|false_positive)$",
    )
    assignee: str | None = Field(default=None, max_length=64)
    severity: str | None = Field(
        default=None, pattern="^(critical|high|medium|low|info)$"
    )


class NoteCreateRequest(BaseModel):
    body: str = Field(min_length=1, max_length=8000)


class AlertUpdateRequest(BaseModel):
    status: str = Field(pattern="^(new|acknowledged|in_progress|closed)$")


class IOCCreateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    ioc_type: str = Field(pattern="^(ip|domain|url|sha256|md5|email)$")
    value: str = Field(min_length=2, max_length=512)
    source: str = "manual"
    confidence: int = Field(default=70, ge=0, le=100)
    severity: str = Field(default="high", pattern="^(critical|high|medium|low|info)$")
    tags: list[str] = Field(default_factory=list)
    description: str | None = None


class IOCUpdateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    source: str | None = Field(default=None, max_length=128)
    confidence: int | None = Field(default=None, ge=0, le=100)
    severity: str | None = Field(
        default=None, pattern="^(critical|high|medium|low|info)$"
    )
    tags: list[str] | None = None
    description: str | None = Field(default=None, max_length=4000)
    is_active: bool | None = None


class MLScoreRequest(BaseModel):
    payload: dict[str, Any] = Field(default_factory=dict)
    features: dict[str, Any] | None = None
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)


class MLBatchScoreRequest(BaseModel):
    items: list[dict[str, Any]] = Field(min_length=1, max_length=500)
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)


class IOCBulkRequest(BaseModel):
    items: list[IOCCreateRequest] = Field(min_length=1, max_length=5000)


class IOCImportResponse(BaseModel):
    inserted: int
    updated: int
    rejected: int


class HuntQuery(BaseModel):
    q: str | None = None
    severities: list[str] = Field(default_factory=list)
    source_types: list[str] = Field(default_factory=list)
    host: str | None = None
    user: str | None = None
    source_ip: str | None = None
    technique: str | None = None
    tag: str | None = None
    outcome: str | None = None
    hours: int = Field(default=24, ge=1, le=24 * 90)
    time_from: datetime | None = None
    time_to: datetime | None = None
    limit: int = Field(default=100, ge=1, le=500)
    offset: int = Field(default=0, ge=0)


class SavedHuntCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    query: dict[str, Any] = Field(default_factory=dict)


class ReplayExportRequest(BaseModel):
    time_from: datetime
    time_to: datetime
    limit: int = Field(default=500, ge=1, le=5000)

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated

from pydantic import BaseModel, Field


class CaseStatus(str, Enum):
    IN_PROGRESS = "in_progress"
    REVIEW = "review"
    VERIFIED = "verified"
    ARCHIVED = "archived"


class Priority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CaseCreate(BaseModel):
    title: Annotated[str, Field(min_length=3, max_length=100)]
    category: Annotated[str, Field(min_length=3, max_length=80)]
    priority: Priority = Priority.MEDIUM
    lead_investigator: str = "Zuha Imran"


class CaseUpdate(BaseModel):
    title: Annotated[str | None, Field(min_length=3, max_length=100)] = None
    category: Annotated[str | None, Field(min_length=3, max_length=80)] = None
    priority: Priority | None = None
    status: CaseStatus | None = None
    lead_investigator: str | None = None


class Case(BaseModel):
    id: str
    title: str
    category: str
    priority: Priority
    status: CaseStatus
    evidence_count: int
    lead_investigator: str
    collaborators: list[str]
    created_at: datetime
    updated_at: datetime


class EvidenceCreate(BaseModel):
    name: Annotated[str, Field(min_length=1, max_length=180)]
    source: Annotated[str, Field(min_length=2, max_length=100)]
    sha256: Annotated[str, Field(min_length=16, max_length=128)]
    size_bytes: Annotated[int, Field(ge=0)]
    collected_at: datetime | None = None


class Evidence(EvidenceCreate):
    id: str
    case_id: str
    integrity_status: str = "verified"
    created_at: datetime


class AIInsight(BaseModel):
    id: str
    case_id: str
    kind: str
    title: str
    detail: str
    confidence: Annotated[float, Field(ge=0, le=1)]
    created_at: datetime


class Activity(BaseModel):
    id: str
    kind: str
    message: str
    case_id: str | None = None
    actor: str
    created_at: datetime


class EvidenceTrendPoint(BaseModel):
    day: str
    count: int


class DashboardSummary(BaseModel):
    open_cases: int
    evidence_items: int
    ai_insights: int
    integrity_verified_percent: float
    evidence_trend: list[EvidenceTrendPoint]
    active_cases: list[Case]
    insights: list[AIInsight]
    activities: list[Activity]


class AnalysisResult(BaseModel):
    insight: AIInsight
    message: str


class ModelMetric(BaseModel):
    accuracy: float
    precision: float
    recall: float
    f1: float


class ModelInfo(BaseModel):
    id: str
    name: str
    dataset: str
    task: str
    feature_count: int
    metrics: ModelMetric
    note: str
    artifact_available: bool


class ModelScoreRequest(BaseModel):
    features: dict[str, float]

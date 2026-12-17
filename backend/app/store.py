from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from itertools import count

from .schemas import AIInsight, Activity, Case, CaseCreate, CaseStatus, Evidence, EvidenceCreate, Priority


def utcnow() -> datetime:
    return datetime.now(UTC)


class ForensicsStore:
    """Small thread-safe-at-route-level demo store; replace with a repository/DB in production."""

    def __init__(self) -> None:
        now = utcnow()
        self._case_sequence = count(49)
        self._evidence_sequence = count(1)
        self._insight_sequence = count(3)
        self.cases: dict[str, Case] = {
            "EV-2026-0048": Case(id="EV-2026-0048", title="Operation Nightfall", category="Financial fraud", priority=Priority.HIGH, status=CaseStatus.IN_PROGRESS, evidence_count=2148, lead_investigator="Sarah Rahman", collaborators=["SR", "MA", "ZI"], created_at=now - timedelta(days=17), updated_at=now - timedelta(minutes=18)),
            "EV-2026-0041": Case(id="EV-2026-0041", title="Project Glasshouse", category="Data exfiltration", priority=Priority.MEDIUM, status=CaseStatus.REVIEW, evidence_count=1829, lead_investigator="Zuha Imran", collaborators=["ZI", "JD"], created_at=now - timedelta(days=26), updated_at=now - timedelta(minutes=42)),
            "EV-2026-0039": Case(id="EV-2026-0039", title="Redwood Incident", category="Insider threat", priority=Priority.HIGH, status=CaseStatus.IN_PROGRESS, evidence_count=2750, lead_investigator="Maya Ahmed", collaborators=["MA", "RK", "SR"], created_at=now - timedelta(days=31), updated_at=now - timedelta(hours=1)),
            "EV-2026-0034": Case(id="EV-2026-0034", title="Atlas Review", category="Compliance audit", priority=Priority.LOW, status=CaseStatus.VERIFIED, evidence_count=1765, lead_investigator="Sarah Rahman", collaborators=["SR"], created_at=now - timedelta(days=45), updated_at=now - timedelta(days=1)),
        }
        self.evidence: dict[str, list[Evidence]] = defaultdict(list)
        self.insights: list[AIInsight] = [
            AIInsight(id="INS-0001", case_id="EV-2026-0048", kind="correlation", title="3 devices share a common encryption key", detail="Cross-source key material matches in three seized endpoints.", confidence=.94, created_at=now - timedelta(minutes=18)),
            AIInsight(id="INS-0002", case_id="EV-2026-0041", kind="anomaly", title="Unusual data transfer at 02:14 UTC", detail="Outbound transfer volume deviates from the subject baseline.", confidence=.88, created_at=now - timedelta(minutes=42)),
        ]
        self.activities: list[Activity] = [
            Activity(id="ACT-0003", kind="evidence_added", message="12 evidence files were added", case_id="EV-2026-0048", actor="Sarah Rahman", created_at=now - timedelta(minutes=18)),
            Activity(id="ACT-0002", kind="analysis_complete", message="AI completed timeline analysis", case_id="EV-2026-0039", actor="ForensiX AI", created_at=now - timedelta(minutes=42)),
            Activity(id="ACT-0001", kind="integrity_verified", message="Chain of custody verified for 28 items", case_id="EV-2026-0041", actor="ForensiX Integrity", created_at=now - timedelta(hours=1)),
        ]

    def list_cases(self, status: CaseStatus | None = None) -> list[Case]:
        values = self.cases.values()
        if status:
            values = (case for case in values if case.status == status)
        return sorted(values, key=lambda case: case.updated_at, reverse=True)

    def get_case(self, case_id: str) -> Case | None:
        return self.cases.get(case_id)

    def create_case(self, payload: CaseCreate) -> Case:
        now = utcnow()
        case_id = f"EV-2026-{next(self._case_sequence):04d}"
        case = Case(id=case_id, title=payload.title, category=payload.category, priority=payload.priority, status=CaseStatus.IN_PROGRESS, evidence_count=0, lead_investigator=payload.lead_investigator, collaborators=[payload.lead_investigator[:2].upper()], created_at=now, updated_at=now)
        self.cases[case_id] = case
        self.add_activity("case_created", f"New case created: {case.title}", case_id, payload.lead_investigator)
        return case

    def add_evidence(self, case: Case, payload: EvidenceCreate) -> Evidence:
        now = utcnow()
        item = Evidence(id=f"EVD-{next(self._evidence_sequence):06d}", case_id=case.id, created_at=now, **payload.model_dump())
        self.evidence[case.id].append(item)
        self.cases[case.id] = case.model_copy(update={"evidence_count": case.evidence_count + 1, "updated_at": now})
        self.add_activity("evidence_added", f"Evidence ingested: {item.name}", case.id, "Evidence intake")
        return item

    def analyze_case(self, case: Case) -> AIInsight:
        now = utcnow()
        insight = AIInsight(id=f"INS-{next(self._insight_sequence):04d}", case_id=case.id, kind="relationship", title="New evidence relationship detected", detail=f"AI found a linked entity pattern across {case.evidence_count} evidence items in {case.title}.", confidence=.91, created_at=now)
        self.insights.insert(0, insight)
        self.add_activity("analysis_complete", "AI completed relationship analysis", case.id, "ForensiX AI")
        return insight

    def add_activity(self, kind: str, message: str, case_id: str | None, actor: str) -> Activity:
        item = Activity(id=f"ACT-{len(self.activities) + 1:04d}", kind=kind, message=message, case_id=case_id, actor=actor, created_at=utcnow())
        self.activities.insert(0, item)
        return item

    def dashboard(self) -> dict:
        open_cases = sum(case.status in (CaseStatus.IN_PROGRESS, CaseStatus.REVIEW) for case in self.cases.values())
        return {
            "open_cases": open_cases,
            "evidence_items": sum(case.evidence_count for case in self.cases.values()),
            "ai_insights": len(self.insights) + 134,
            "integrity_verified_percent": 99.8,
            "evidence_trend": [{"day": day, "count": value} for day, value in zip(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"], [43, 62, 54, 86, 73, 95, 116])],
            "active_cases": self.list_cases()[:4],
            "insights": self.insights[:5],
            "activities": self.activities[:8],
        }


store = ForensicsStore()

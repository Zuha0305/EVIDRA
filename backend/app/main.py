from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from .models import model_registry, predict
from .schemas import AIInsight, Activity, AnalysisResult, Case, CaseCreate, CaseStatus, CaseUpdate, DashboardSummary, Evidence, EvidenceCreate, ModelInfo, ModelScoreRequest
from .store import store
from .investigation import router as investigations_router
from .ntfs import router as ntfs_router
from .images import router as images_router
from .sequence import router as sequence_router
from .memory import router as memory_router
from .security import ResourceControls
from starlette.middleware.trustedhost import TrustedHostMiddleware

app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, title="ForensiX Forensics API", version="0.1.0", description="Digital-forensics case, evidence, and AI-intelligence service.")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
APP_DIR = Path(__file__).resolve().parent
app.add_middleware(ResourceControls)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
app.include_router(investigations_router)
app.include_router(images_router)
app.include_router(memory_router)
app.include_router(ntfs_router)
app.include_router(sequence_router)


def require_case(case_id: str) -> Case:
    case = store.get_case(case_id)
    if not case:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Case {case_id} was not found")
    return case


@app.get("/", include_in_schema=False)
def home():
    return RedirectResponse("/investigations")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "forensix-forensics-api"}


@app.get("/api/dashboard", response_model=DashboardSummary)
def dashboard() -> dict:
    return store.dashboard()


@app.get("/api/cases", response_model=list[Case])
def list_cases(status: CaseStatus | None = None) -> list[Case]:
    return store.list_cases(status)


@app.post("/api/cases", response_model=Case, status_code=status.HTTP_201_CREATED)
def create_case(payload: CaseCreate) -> Case:
    return store.create_case(payload)


@app.get("/api/cases/{case_id}", response_model=Case)
def get_case(case_id: str) -> Case:
    return require_case(case_id)


@app.patch("/api/cases/{case_id}", response_model=Case)
def update_case(case_id: str, payload: CaseUpdate) -> Case:
    case = require_case(case_id)
    update = payload.model_dump(exclude_unset=True)
    updated = case.model_copy(update=update | {"updated_at": datetime.now(UTC)})
    store.cases[case_id] = updated
    store.add_activity("case_updated", f"Case updated: {updated.title}", case_id, "Workspace")
    return updated


@app.get("/api/cases/{case_id}/evidence", response_model=list[Evidence])
def list_evidence(case_id: str) -> list[Evidence]:
    require_case(case_id)
    return store.evidence[case_id]


@app.post("/api/cases/{case_id}/evidence", response_model=Evidence, status_code=status.HTTP_201_CREATED)
def ingest_evidence(case_id: str, payload: EvidenceCreate) -> Evidence:
    return store.add_evidence(require_case(case_id), payload)


@app.post("/api/cases/{case_id}/analysis", response_model=AnalysisResult)
def analyze_case(case_id: str) -> AnalysisResult:
    insight = store.analyze_case(require_case(case_id))
    return AnalysisResult(insight=insight, message="Analysis queued and initial relationship insight generated")


@app.get("/api/insights", response_model=list[AIInsight])
def list_insights() -> list[AIInsight]:
    return store.insights


@app.get("/api/models", response_model=list[ModelInfo])
def list_models() -> list[dict]:
    return model_registry()


@app.post("/api/models/{model_id}/score")
def score_model(model_id: str, payload: ModelScoreRequest) -> dict:
    return predict(model_id, payload.features)


@app.get("/api/activity", response_model=list[Activity])
def list_activity() -> list[Activity]:
    return store.activities


@app.delete("/api/cases/{case_id}", status_code=status.HTTP_204_NO_CONTENT)
def archive_case(case_id: str) -> Response:
    case = require_case(case_id)
    store.cases[case_id] = case.model_copy(update={"status": CaseStatus.ARCHIVED})
    store.add_activity("case_archived", f"Case archived: {case.title}", case_id, "Workspace")
    return Response(status_code=status.HTTP_204_NO_CONTENT)

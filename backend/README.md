# Evidra Forensics API

Run from the repository root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --reload --port 8000
```

The Python-rendered Evidra website is available at `http://127.0.0.1:8000/`.
Interactive API documentation is available at `http://127.0.0.1:8000/docs`.

The current implementation uses an in-memory repository seeded with realistic dashboard data. It exposes case CRUD, evidence ingestion, AI-analysis generation, activity logs, trained-model metadata/scoring, and a dashboard summary endpoint. The FastAPI templates provide Overview, Cases, Evidence, AI Analysis, and Reports workspaces. Data resets whenever the service restarts.

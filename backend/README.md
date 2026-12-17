# ForensiX Forensics API

Run from the repository root:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --reload --port 8000
```

The Python-rendered ForensiX website is available at `http://127.0.0.1:8000/`.
The investigation workspace uses SQLite. The separate /api endpoints use an in-memory repository that resets on restart.

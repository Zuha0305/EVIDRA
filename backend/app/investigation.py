import csv
import hashlib
import io
import json
import os
import sqlite3
import textwrap
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import joblib
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.figure import Figure

from .auth_features import aggregate

router = APIRouter()
ROOT = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
LIMIT = 10 * 1024 * 1024


@contextmanager
def database():
    path = Path(os.environ.get("EVIDRA_DB", ROOT / "local-data/cases.sqlite"))
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.row_factory = sqlite3.Row
    try:
        with db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY, title TEXT);
                CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, cid INTEGER, name TEXT, digest TEXT, original BLOB);
                CREATE TABLE IF NOT EXISTS events(eid INTEGER, timestamp TEXT, seconds INTEGER, source TEXT, account TEXT, destination TEXT, event_id TEXT, outcome TEXT);
                CREATE TABLE IF NOT EXISTS scores(eid INTEGER, start INTEGER, source TEXT, features TEXT, score REAL, alert INTEGER);
                CREATE INDEX IF NOT EXISTS events_evidence ON events(eid);
                CREATE TABLE IF NOT EXISTS notes(cid INTEGER PRIMARY KEY, body TEXT);
            """)
            yield db
    finally:
        db.close()


def case_record(db, cid):
    case = db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
    if case is None:
        raise HTTPException(404, "Unknown investigation")
    return case


def parse(raw):
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    if reader.fieldnames and len(reader.fieldnames) == 9 and reader.fieldnames[0].isdigit():
        records = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        for rec in records:
            t, user, _, source, dest, _, _, action, result = rec
            if not t.isdecimal() or len(t) > 12:
                raise ValueError("Invalid LANL collection time")
            yield ("LANL +" + t, int(t), source if source != "?" else "", user, dest, action,
                   result if action == "LogOn" and result in {"Success", "Fail"} else "")
        return
    required = {"timestamp", "event_id", "username", "source_ip", "computer"}
    if not required.issubset(reader.fieldnames or []):
        raise ValueError("Required columns: " + ", ".join(sorted(required)))
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            raise ValueError(f"Wrong number of fields at line {reader.line_num}")
        original = row["timestamp"] or ""
        try:
            stamp = datetime.fromisoformat(original.replace("Z", "+00:00"))
            seconds = int(stamp.timestamp()) if stamp.tzinfo else None
        except (ValueError, OverflowError, OSError):
            seconds = None
        code = row["event_id"]
        outcome = {"4624": "Success", "4625": "Fail"}.get(code, "")
        yield original, seconds, row["source_ip"], row["username"], row["computer"], code, outcome


@router.get("/investigations")
def investigations(request: Request):
    with database() as db:
        cases = db.execute("SELECT * FROM cases ORDER BY id DESC").fetchall()
    return templates.TemplateResponse(request, "investigation.html", {"cases": cases})


@router.post("/investigations")
def create(title: str = Form(min_length=1, max_length=180)):
    with database() as db:
        cid = db.execute("INSERT INTO cases(title) VALUES(?)", (title,)).lastrowid
    return RedirectResponse(f"/investigations/{cid}", 303)


@router.post("/investigations/{cid}/upload")
def upload(cid: int, file: UploadFile = File()):
    name = file.filename or ""
    if not name.lower().endswith(".csv"):
        raise HTTPException(415, "Upload a UTF-8 CSV file")
    raw = file.file.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise HTTPException(413, "Maximum size is 10 MiB")
    try:
        rows = list(parse(raw))
    except (ValueError, csv.Error) as error:
        raise HTTPException(422, str(error)) from error
    if not rows:
        raise HTTPException(422, "CSV contains no events")
    windows = aggregate((t, s, u, d, o) for _, t, s, u, d, _, o in rows if t is not None and s and o)
    artifact = joblib.load(ROOT / "AI_Model/models/auth_isolation.joblib")
    scores = -artifact["model"].score_samples([w[2] for w in windows]) if windows else []
    with database() as db:
        case_record(db, cid)
        eid = db.execute("INSERT INTO evidence(cid,name,digest,original) VALUES(?,?,?,?)",
                         (cid, name, hashlib.sha256(raw).hexdigest(), raw)).lastrowid
        db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)", ((eid, *row) for row in rows))
        db.executemany("INSERT INTO scores VALUES(?,?,?,?,?,?)",
                       ((eid, t, s, json.dumps(f), float(v), int(v >= artifact["threshold"]))
                        for (t, s, f), v in zip(windows, scores)))
    return RedirectResponse(f"/investigations/{cid}", 303)


def evidence_list(db, cid):
    return db.execute("SELECT id,name,digest,length(original) AS size FROM evidence WHERE cid=?", (cid,)).fetchall()


@router.get("/investigations/{cid}")
def detail(request: Request, cid: int, q: str = "", page: int = 1):
    with database() as db:
        case = case_record(db, cid)
        evidence = evidence_list(db, cid)
        events = db.execute("""SELECT events.*, CASE WHEN timestamp LIKE 'LANL +%' THEN timestamp ELSE datetime(seconds,'unixepoch') END AS utc FROM events JOIN evidence ON evidence.id=eid
            WHERE cid=? AND (coalesce(account,'') LIKE ? OR coalesce(source,'') LIKE ? OR coalesce(event_id,'') LIKE ?)
            ORDER BY seconds IS NULL, seconds, events.rowid LIMIT 100 OFFSET ?""",
            (cid, *([f"%{q}%"] * 3), (max(1, page)-1)*100)).fetchall()
        note = db.execute("SELECT body FROM notes WHERE cid=?", (cid,)).fetchone()
        scores = db.execute("""SELECT scores.*,CASE WHEN (SELECT timestamp FROM events WHERE events.eid=scores.eid LIMIT 1) LIKE 'LANL +%' THEN 'LANL +' || start ELSE datetime(start,'unixepoch') END AS utc FROM scores JOIN evidence ON evidence.id=eid
            WHERE cid=? ORDER BY score DESC LIMIT 50""", (cid,)).fetchall()
    return templates.TemplateResponse(request, "investigation.html", dict(case=case, evidence=evidence, events=events, scores=scores, q=q, page=page, note=note[0] if note else ""))


@router.post("/investigations/{cid}/notes")
def notes(cid: int, body: str = Form("", max_length=5000)):
    with database() as db:
        case_record(db, cid)
        db.execute("INSERT OR REPLACE INTO notes VALUES(?,?)", (cid, body))
    return RedirectResponse(f"/investigations/{cid}", 303)


@router.get("/investigations/{cid}/report.pdf")
def report(cid: int):
    with database() as db:
        case = case_record(db, cid)
        lines = [case["title"], f"Investigation {cid}", "Model: LANL authentication Isolation Forest",
                 "Scores indicate unusual five-minute activity. Analyst review is required."]
        note = db.execute("SELECT body FROM notes WHERE cid=?", (cid,)).fetchone()
        if note:
            lines.extend(["Analyst notes and evidence provenance", note[0]])
        distribution = [r[0] for r in db.execute("SELECT score FROM scores JOIN evidence ON evidence.id=eid WHERE cid=?", (cid,))]
        for item in evidence_list(db, cid):
            original = db.execute("SELECT original FROM evidence WHERE id=?", (item["id"],)).fetchone()[0]
            verified = hashlib.sha256(original).hexdigest() == item["digest"]
            lines.extend([item["name"], f'{item["size"]} bytes | SHA-256 verified: {verified}', item["digest"]])
            summary = db.execute("SELECT count(*),min(seconds),max(seconds),max(timestamp LIKE 'LANL +%') FROM events WHERE eid=?", (item["id"],)).fetchone()
            def display(seconds):
                if seconds is None:
                    return "unknown"
                if summary[3]:
                    return f"LANL +{seconds}s"
                return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
            lines.append(f"{summary[0]} events | {display(summary[1])} to {display(summary[2])}")
            for row in db.execute("SELECT start,source,score FROM scores WHERE eid=? AND alert=1 ORDER BY start", (item["id"],)):
                lines.append(f"{display(row[0])} | {row[1]} | anomaly score {row[2]:.4f}")
    output = io.BytesIO()
    wrapped = [part for line in lines for part in textwrap.wrap(line, 85)]
    with PdfPages(output) as pdf:
        for start in range(0, len(wrapped), 42):
            fig = Figure(figsize=(8.27, 11.69))
            fig.text(.08, .94, "\n".join(wrapped[start:start+42]), va="top", fontsize=10, parse_math=False)
            pdf.savefig(fig)
        if distribution:
            fig = Figure(figsize=(8, 5))
            ax = fig.subplots()
            ax.hist(distribution, bins=20)
            ax.set(title="Authentication window scores", xlabel="Anomaly score", ylabel="Windows")
            pdf.savefig(fig)
    return Response(output.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="investigation-{cid}.pdf"'})


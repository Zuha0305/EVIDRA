import csv
import hashlib
import io
import json
import os
import sqlite3
import textwrap
from functools import lru_cache
from itertools import islice
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import joblib
from fastapi import APIRouter, BackgroundTasks, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.figure import Figure

from . import ntfs, ntfs_features
from .auth_features import aggregate
from .profile import unfamiliar_source

router = APIRouter()
ROOT = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
LIMIT = 10 * 1024 * 1024


@lru_cache(maxsize=1)
def authentication_model():
    return joblib.load(ROOT / "AI_Model/models/auth_isolation.joblib")


@contextmanager
def database():
    path = Path(os.getenv("FORENSIX_DB", os.getenv("EVIDRA_DB", ROOT / "local-data/cases.sqlite")))
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.row_factory = sqlite3.Row
    try:
        with db:
            db.executescript(ntfs.SCHEMA + """
                CREATE TABLE IF NOT EXISTS memory_jobs(id INTEGER PRIMARY KEY,cid INTEGER,name TEXT,
                    plugin TEXT,state TEXT,owner TEXT,message TEXT,digest TEXT,data TEXT);
                CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY, title TEXT);
                CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, cid INTEGER, name TEXT, digest TEXT, original BLOB);
                CREATE TABLE IF NOT EXISTS events(eid INTEGER, timestamp TEXT, seconds INTEGER, source TEXT, account TEXT, destination TEXT, event_id TEXT, outcome TEXT);
                CREATE TABLE IF NOT EXISTS scores(eid INTEGER, start INTEGER, source TEXT, features TEXT, score REAL, alert INTEGER);
                CREATE INDEX IF NOT EXISTS events_evidence ON events(eid);
                CREATE INDEX IF NOT EXISTS scores_evidence ON scores(eid,score);
                CREATE TABLE IF NOT EXISTS context_alerts(eid INTEGER,start INTEGER,source TEXT,account TEXT,
                    PRIMARY KEY(eid,start,source));
                CREATE TABLE IF NOT EXISTS notes(cid INTEGER PRIMARY KEY, body TEXT);
                CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,cid INTEGER,time TEXT,action TEXT,
                    detail TEXT,previous TEXT,digest TEXT);
                CREATE INDEX IF NOT EXISTS audit_case ON audit(cid,id);
                CREATE TABLE IF NOT EXISTS image_jobs(id INTEGER PRIMARY KEY,cid INTEGER,name TEXT,state TEXT,owner TEXT,
                    message TEXT,signature TEXT,manifest TEXT DEFAULT '[]');
                CREATE TABLE IF NOT EXISTS image_files(job INTEGER,offset INTEGER,path TEXT,size INTEGER,modified REAL);
                CREATE INDEX IF NOT EXISTS image_files_job ON image_files(job,modified);
                CREATE TABLE IF NOT EXISTS image_volumes(job INTEGER,offset INTEGER,status TEXT,eid INTEGER,path TEXT,
                    PRIMARY KEY(job,offset));
                CREATE TABLE IF NOT EXISTS record_refs(event_row INTEGER PRIMARY KEY,record_id TEXT);
                CREATE INDEX IF NOT EXISTS events_evidence_time ON events(eid,seconds);
                CREATE INDEX IF NOT EXISTS scores_window ON scores(eid,source,start);
            """)
            yield db
    finally:
        db.close()


def case_record(db, cid):
    case = db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
    if case is None:
        raise HTTPException(404, "Unknown investigation")
    return case


def audit_digest(cid, time, action, detail, previous):
    record = json.dumps([cid, time, action, detail, previous], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(record.encode()).hexdigest()


def record_action(db, cid, action, detail):
    last = db.execute("SELECT digest FROM audit WHERE cid=? ORDER BY id DESC LIMIT 1", (cid,)).fetchone()
    previous = last[0] if last else ""
    time = datetime.now(timezone.utc).isoformat()
    digest = audit_digest(cid, time, action, detail, previous)
    db.execute("INSERT INTO audit(cid,time,action,detail,previous,digest) VALUES(?,?,?,?,?,?)",
               (cid, time, action, detail, previous, digest))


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
def investigations(request: Request, search: str = ""):
    with database() as db:
        cases = db.execute("""
            SELECT c.*, count(e.id) files, coalesce(sum(w.flags),0) flags,
                   coalesce(sum(w.windows),0) windows
            FROM cases c LEFT JOIN evidence e ON c.id=e.cid
            LEFT JOIN (SELECT eid, sum(flag) flags, count(*) windows FROM ntfs_records GROUP BY eid) w ON w.eid=e.id
            WHERE instr(lower(c.title),lower(?)) OR cast(c.id AS TEXT)=?
            GROUP BY c.id ORDER BY c.id DESC""", (search,search)).fetchall()
        recent = db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 6").fetchall()
        top = []
        if request.query_params.get("view") == "analysis" and not search:
            top = db.execute("""SELECT e.cid,r.id,r.path,r.score,r.stamp,r.context
                FROM ntfs_records r JOIN evidence e ON e.id=r.eid
                WHERE r.flag=1 ORDER BY r.score DESC,r.id LIMIT 10""").fetchall()
    return templates.TemplateResponse(request, "investigation.html", dict(cases=cases, recent=recent, search=search,top=top))


def evaluation():
    path = ROOT / "submission/scenarios.json"
    if not path.exists():
        return []
    scenarios = json.loads(path.read_text(encoding="utf-8-sig"))
    results = []
    for key, name in [("flagged", "Isolation Forest"), ("baseline", "Five failures")]:
        tp, fp, fn, tn = [sum((r[key], r["positive"]) == pair for r in scenarios)
                          for pair in [(True,True),(True,False),(False,True),(False,False)]]
        results.append(dict(name=name, tp=tp, fp=fp, fn=fn, tn=tn,
                            precision=tp/max(1,tp+fp), recall=tp/max(1,tp+fn),
                            f1=2*tp/max(1,2*tp+fp+fn)))
    return results


@router.post("/investigations")
def create(title: str = Form(min_length=1, max_length=180)):
    with database() as db:
        cid = db.execute("INSERT INTO cases(title) VALUES(?)", (title,)).lastrowid
        record_action(db, cid, "Case opened", title)
    return RedirectResponse(f"/investigations/{cid}", 303)


@router.post("/investigations/{cid}/upload")
def upload(request: Request, cid: int, tasks: BackgroundTasks, file: list[UploadFile] = File()):
    def reject(status, message):
        if "text/html" in request.headers.get("accept", ""):
            with database() as db:
                case = case_record(db, cid)
            return templates.TemplateResponse(request, "upload_error.html",
                dict(case=case, error=message), status_code=status)
        raise HTTPException(status, message)
    name = file[0].filename or ""
    if len(file)>1 or name.lower().endswith((".dd",".e01")):
        from .images import accept_images
        try:
            return accept_images(cid,tasks,file)
        except ValueError as exc:
            return reject(422,str(exc))
        except OSError:
            return reject(422,"Cannot read or preserve this image. Check free space and the segment set.")
    if not name.lower().endswith(".csv"):
        return reject(415, "Choose an NTFS CSV, E01 or DD image")
    raw = file[0].file.read(LIMIT + 1)
    if len(raw) > LIMIT:
        return reject(413, "Maximum size is 10 MiB")
    try:
        header = next(csv.reader(io.StringIO(raw.decode("utf-8-sig"))), [])
        if not {"event_id","timestamp","username","source_ip","computer"}.issubset(header) and not (len(header)==9 and header[0].isdigit()):
            records, skipped = ntfs_features.read_csv(raw)
            with database() as db:
                ntfs.persist(db,cid,name,raw,records,skipped)
            return RedirectResponse(f"/investigations/{cid}#analysis",303)
        rows = list(islice(parse(raw), 100001))
        if len(rows) > 100000:
            return reject(413, "Maximum 100,000 events per upload")
    except UnicodeDecodeError:
        return reject(422, "Save the CSV as UTF-8 before uploading.")
    except (FileNotFoundError, RuntimeError):
        return reject(503, "The analysis model is unavailable. Check the trained model and its metadata.")
    except (ValueError, csv.Error) as error:
        return reject(422, str(error))
    if not rows:
        return reject(422, "CSV contains no events")
    with database() as db:
        persist_evidence(db, cid, name, raw, rows)
    return RedirectResponse(f"/investigations/{cid}", 303)


def persist_evidence(db, cid, name, raw, rows):
    windows = aggregate((t, s, u, d, o) for _, t, s, u, d, _, o in rows if t is not None and s and o)
    context = {}
    for original, t, s, u, _, _, o in rows:
        if original.startswith("LANL +") and t is not None and unfamiliar_source(t, u, s, o):
            context.setdefault((t // 300 * 300, s), u)
    artifact = authentication_model()
    scores = -artifact["model"].score_samples([w[2] for w in windows]) if windows else []
    case_record(db, cid)
    eid = db.execute("INSERT INTO evidence(cid,name,digest,original) VALUES(?,?,?,?)",
                     (cid, name, hashlib.sha256(raw).hexdigest(), raw)).lastrowid
    db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)", ((eid, *row) for row in rows))
    db.executemany("INSERT INTO scores VALUES(?,?,?,?,?,?)",
                   ((eid, t, s, json.dumps(f), float(v), int(v >= artifact["threshold"] or (t,s) in context))
                    for (t, s, f), v in zip(windows, scores)))
    db.executemany("INSERT INTO context_alerts VALUES(?,?,?,?)", ((eid,t,s,u) for (t,s),u in context.items()))
    record_action(db, cid, "Evidence analyzed", f"Evidence {eid} | SHA-256 {hashlib.sha256(raw).hexdigest()}")
    return eid


def evidence_list(db, cid):
    return db.execute("SELECT id,name,digest,length(original) AS size FROM evidence WHERE cid=?", (cid,)).fetchall()


@router.get("/investigations/{cid}")
def detail(request: Request, cid: int, q: str = "", page: int = 1, account: str = "",
           source: str = "", destination: str = "", event_id: str = "", day: str = "",
           flagged: bool = False, window_page: int = 1):
    page, window_page = max(page,1), max(window_page,1)
    filters = dict(account=account, source=source, destination=destination, event_id=event_id)
    where = ["cid=?"]
    params = [cid]
    for column, value in filters.items():
        if value:
            where.append(f"events.{column} = ? COLLATE NOCASE")
            params.append(value)
    if day:
        where.append("timestamp NOT LIKE 'LANL +%' AND date(seconds,'unixepoch')=?")
        params.append(day)
    if q:
        where.append("(" + " OR ".join(f"instr(lower(events.{key}),lower(?))" for key in filters) + ")")
        params.extend([q]*len(filters))
    if flagged:
        where.append("""EXISTS (SELECT 1 FROM scores s WHERE s.eid=events.eid AND s.source=events.source
                      AND s.start BETWEEN seconds-299 AND seconds AND s.alert=1)""")
    with database() as db:
        case = case_record(db, cid)
        evidence = evidence_list(db, cid)
        files = ntfs.dashboard(db,cid,q,flagged,page)
        legacy = db.execute("SELECT 1 FROM events JOIN evidence ON eid=evidence.id WHERE cid=? LIMIT 1",(cid,)).fetchone()
        events = db.execute("""SELECT events.rowid rid,events.*, CASE WHEN timestamp LIKE 'LANL +%' THEN timestamp
            ELSE datetime(seconds,'unixepoch') END AS utc FROM events JOIN evidence ON evidence.id=eid
            WHERE """ + " AND ".join(where) + """
            ORDER BY seconds IS NULL, timestamp LIKE 'LANL +%', seconds, events.rowid LIMIT 101 OFFSET ?""",
            (*params, (page-1)*100)).fetchall()
        types = db.execute("""SELECT event_id,count(*) n FROM events JOIN evidence ON evidence.id=eid
            WHERE cid=? GROUP BY event_id ORDER BY n DESC""", (cid,)).fetchall()
        stats = db.execute("""SELECT count(*) windows,coalesce(sum(alert),0) flags,
            count(distinct source) sources FROM scores JOIN evidence ON evidence.id=eid WHERE cid=?""",(cid,)).fetchone()
        note = db.execute("SELECT body FROM notes WHERE cid=?", (cid,)).fetchone()
        history = db.execute("SELECT time,action,detail FROM audit WHERE cid=? ORDER BY id DESC LIMIT 20", (cid,)).fetchall()
        scores = db.execute("""SELECT scores.*,context_alerts.account,CASE WHEN (SELECT timestamp FROM events WHERE events.eid=scores.eid LIMIT 1) LIKE 'LANL +%' THEN 'LANL +' || scores.start ELSE datetime(scores.start,'unixepoch') END AS utc FROM scores JOIN evidence ON evidence.id=scores.eid
            LEFT JOIN context_alerts USING(eid,start,source) WHERE cid=? ORDER BY alert DESC,score DESC,scores.rowid LIMIT 51 OFFSET ?""",
            (cid,(window_page-1)*50)).fetchall()
    return templates.TemplateResponse(request, "investigation.html", dict(case=case, **files, legacy=legacy, evidence=evidence, events=events[:100], more=len(events)>100,
        scores=scores[:50], more_scores=len(scores)>50, window_page=window_page, stats=stats, types=types,
        filters=filters, day=day, flagged=flagged, evaluation=evaluation() if legacy else [], threshold=authentication_model()["threshold"] if legacy else None,
        q=q, event_page=page, history=history, note=note[0] if note else ""))


@router.post("/investigations/{cid}/notes")
def notes(cid: int, body: str = Form("", max_length=5000)):
    with database() as db:
        case_record(db, cid)
        db.execute("INSERT OR REPLACE INTO notes VALUES(?,?)", (cid, body))
        record_action(db, cid, "Notes saved", "SHA-256 " + hashlib.sha256(body.encode()).hexdigest())
    return RedirectResponse(f"/investigations/{cid}", 303)


@router.get("/investigations/{cid}/report.pdf")
def report(cid: int):
    with database() as db:
        case = case_record(db, cid)
        lines = [case["title"], f"Investigation {cid}", f"Generated {datetime.now(timezone.utc).isoformat()}",
                 "Evidence review | Investigator conclusions are recorded separately."]
        lines.extend(ntfs.report_lines(db,cid))
        if db.execute("SELECT 1 FROM scores JOIN evidence ON eid=evidence.id WHERE cid=? LIMIT 1",(cid,)).fetchone():
            lines.extend(["Separate authentication analysis | LANL Isolation Forest",
                          f"Isolation Forest threshold: {authentication_model()['threshold']:.5f}",
                          "Anomalies alone cannot establish compromise."])
        note = db.execute("SELECT body FROM notes WHERE cid=?", (cid,)).fetchone()
        previous = ""
        audit_count = 0
        valid = True
        for entry in db.execute("SELECT * FROM audit WHERE cid=? ORDER BY id", (cid,)):
            valid &= entry["previous"] == previous and entry["digest"] == audit_digest(
                cid, entry["time"], entry["action"], entry["detail"], previous)
            previous = entry["digest"]
            audit_count += 1
        if audit_count:
            lines.extend([f"Audit chain: {audit_count} entries | verified: {bool(valid)}", previous])
        if note:
            lines.extend(["Analyst notes and evidence provenance", note[0]])
        ntfs_distribution = db.execute("SELECT r.score,r.flag"+ntfs.JOIN,(cid,)).fetchall()
        distribution = [r[0] for r in db.execute("SELECT score FROM scores JOIN evidence ON evidence.id=eid WHERE cid=?", (cid,))]
        from .sequence import sequence
        tracks = [(clock, *sequence(db,cid,clock,1,10)) for clock in ("utc","lanl","unknown")]
        for volume in db.execute("""SELECT j.name,j.state,j.manifest,v.offset,v.status,v.path,v.eid FROM image_jobs j
            LEFT JOIN image_volumes v ON v.job=j.id WHERE j.cid=? ORDER BY j.id,v.offset""",(cid,)):
            lines.append(f"Image {volume['name']} | {volume['state']}")
            for segment,digest in json.loads(volume["manifest"]):
                lines.extend([segment,digest])
            if volume["offset"] is not None:
                lines.append(f"Partition offset {volume['offset']} | {volume['status']}")
                if volume["eid"]:
                    lines.append(f"Artifact {volume['path']} | Evidence {volume['eid']}")
        for item in evidence_list(db, cid):
            original = db.execute("SELECT original FROM evidence WHERE id=?", (item["id"],)).fetchone()[0]
            verified = hashlib.sha256(original).hexdigest() == item["digest"]
            lines.extend([item["name"], f'{item["size"]} bytes | SHA-256 verified: {verified}', item["digest"]])
            if db.execute("SELECT 1 FROM ntfs_runs WHERE eid=?", (item["id"],)).fetchone():
                continue
            summary = db.execute("SELECT count(*),min(seconds),max(seconds),max(timestamp LIKE 'LANL +%') FROM events WHERE eid=?", (item["id"],)).fetchone()
            def display(seconds):
                if seconds is None:
                    return "unknown"
                if summary[3]:
                    return f"LANL +{seconds}s"
                return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
            lines.append(f"{summary[0]} events | {display(summary[1])} to {display(summary[2])}")
            for row in db.execute("SELECT start,source,score,account FROM scores LEFT JOIN context_alerts USING(eid,start,source) WHERE eid=? AND alert=1 ORDER BY start", (item["id"],)):
                reason = f"unfamiliar source for {row[3]}" if row[3] else "unusual logon activity"
                lines.append(f"{display(row[0])} | {row[1]} | anomaly score {row[2]:.4f} | {reason}")
                ref = db.execute("""SELECT record_id FROM events e JOIN record_refs r ON r.event_row=e.rowid
                    WHERE eid=? AND source=? AND seconds>=? AND seconds<? ORDER BY seconds,e.rowid LIMIT 1""",
                    (item["id"],row[1],row[0],row[0]+300)).fetchone()
                if ref:
                    lines.append(f"First observed source record in window: Windows record {ref[0]}")
    output = io.BytesIO()
    wrapped = [part for line in lines for part in textwrap.wrap(line, 85)]
    with PdfPages(output) as pdf:
        for start in range(0, len(wrapped), 42):
            fig = Figure(figsize=(8.27, 11.69))
            fig.text(.08, .94, "\n".join(wrapped[start:start+42]), va="top", fontsize=10, parse_math=False)
            pdf.savefig(fig)
        if ntfs_distribution:
            fig = Figure(figsize=(8.27, 6))
            ax = fig.subplots()
            groups = [[r["score"] for r in ntfs_distribution if r["flag"] == state] for state in (0,1)]
            ax.hist(groups, bins=24, stacked=True, color=["#327477","#873260"],
                    label=["Normal","Requires investigation"])
            ax.set(title="NTFS file activity | Isolation Forest",xlabel="Anomaly score",ylabel="Timeline records")
            ax.legend()
            fig.text(.12,.03,"Higher scores indicate unusual observations. Scores are not probabilities of malicious activity.",size=9)
            pdf.savefig(fig)
        if distribution:
            fig = Figure(figsize=(8, 5))
            ax = fig.subplots()
            ax.hist(distribution, bins=20)
            ax.set(title="Authentication window scores", xlabel="Anomaly score", ylabel="Windows")
            pdf.savefig(fig)
        for clock, groups, more in tracks:
            if not groups:
                continue
            fig = Figure(figsize=(8.27,11.69))
            fig.text(.08,.94,f"Event sequence | {clock.upper()}",size=16)
            y = .87
            for group in groups:
                from matplotlib.lines import Line2D
                flagged = any(event["alert"] for event in group["events"])
                height = .026 + .028 * len(group["events"])
                fig.add_artist(Line2D([.06,.06],[y+.006,y-height+.006],transform=fig.transFigure,color="#60919a",linewidth=1))
                fig.add_artist(Line2D([.06],[y+.006],transform=fig.transFigure,marker="o",color="#bc7417" if flagged else "#336c75"))
                fig.text(.08,y,group["time"],size=10,weight="bold")
                y -= .026
                for event in group["events"]:
                    ref = event["record_id"] or event["rid"]
                    fig.text(.12,y,f"{event['label']}  |  Evidence {event['eid']}  |  Record {ref}",size=9)
                    y -= .028
            if more:
                fig.text(.08,.08,"First ten records shown. The case workspace contains the full sequence.",size=9)
            pdf.savefig(fig)
    return Response(output.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="investigation-{cid}.pdf"'})


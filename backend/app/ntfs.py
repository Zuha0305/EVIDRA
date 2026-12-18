"""Case-scoped persistence and views for NTFS FILE timeline rows."""
import hashlib
import csv
import io
import json
from itertools import groupby, islice
from fastapi import APIRouter, HTTPException, Request
from .ntfs_features import ACTIVITY, score, ROOT, MODEL, FEATURES
from fastapi.responses import FileResponse

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS mft_batches(
    job INTEGER,offset INTEGER,stop INTEGER,eid INTEGER UNIQUE,scored INTEGER,flagged INTEGER,
    errors INTEGER,PRIMARY KEY(job,offset,stop));
CREATE TABLE IF NOT EXISTS image_uploads(job INTEGER PRIMARY KEY,folder TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ntfs_runs(
    eid INTEGER PRIMARY KEY, threshold REAL, model_hash TEXT, skipped INTEGER);
CREATE TABLE IF NOT EXISTS ntfs_records(
    id INTEGER PRIMARY KEY, eid INTEGER, line INTEGER, path TEXT, source TEXT,
    inode TEXT, stamp TEXT, original TEXT, macb TEXT, size INTEGER, allocation TEXT,
    score REAL, flag INTEGER, context TEXT, UNIQUE(eid,line));
CREATE INDEX IF NOT EXISTS ntfs_review ON ntfs_records(eid,flag,score);
CREATE INDEX IF NOT EXISTS ntfs_time ON ntfs_records(eid,stamp);
"""
JOIN = " FROM ntfs_records r JOIN evidence e ON e.id=r.eid WHERE e.cid=? "


@router.get("/api/ntfs/model")
def model_details():
    """Offline evaluation metadata, separate from the labeled classifier registry."""
    if not MODEL.is_file() or not MODEL.with_suffix(".json").is_file():
        raise HTTPException(503,"NTFS model unavailable")
    return dict(algorithm="Isolation Forest",features=FEATURES,doi="10.17632/8dfh724hvc.1",
                labeled=False,**json.loads(MODEL.with_suffix(".json").read_text()))


@router.get("/samples/ntfs_file.csv")
def sample():
    return FileResponse(ROOT/"samples/ntfs_file.csv",filename="ntfs_file.csv",media_type="text/csv")


def persist(db,cid,name,raw,rows,skipped):
    from .investigation import case_record,record_action
    case_record(db,cid)
    model=score(rows)
    digest=hashlib.sha256(raw).hexdigest()
    eid=db.execute("INSERT INTO evidence(cid,name,digest,original) VALUES(?,?,?,?)",
                   (cid,name,digest,raw)).lastrowid
    db.execute("INSERT INTO ntfs_runs VALUES(?,?,?,?)",
               (eid,model["threshold"],model["digest"],skipped))
    db.executemany("""INSERT INTO ntfs_records(eid,line,path,source,inode,stamp,original,
        macb,size,allocation,score,flag,context) VALUES(:eid,:line,:path,:source,:inode,:stamp,
        :original,:macb,:size,:allocation,:score,:flag,:context)""",
        (dict(row,eid=eid) for row in rows))
    record_action(db,cid,"NTFS evidence analyzed",f"Evidence {eid} | SHA-256 {digest} | {len(rows)} scored | {skipped} excluded")
    return eid


def summary(db,cid):
    return db.execute("SELECT count(*) n, coalesce(sum(flag),0) flags, count(stamp) timed"+JOIN,(cid,)).fetchone()


def dashboard(db,cid,q,flagged,page):
    stats=summary(db,cid)
    conditions=JOIN+" AND instr(lower(r.path),lower(?))>0"+(" AND flag=1" if flagged else "")
    items=db.execute("SELECT r.*"+conditions+" ORDER BY flag DESC,score DESC,r.id LIMIT 51 OFFSET ?",
                     (cid,q,(page-1)*50)).fetchall()
    counts=db.execute("SELECT "+",".join(f"coalesce(sum(instr(macb,'{k}')>0),0)" for k in ACTIVITY)+JOIN,(cid,)).fetchone()
    runs=db.execute("SELECT n.*,e.name FROM ntfs_runs n JOIN evidence e ON n.eid=e.id WHERE e.cid=?",(cid,)).fetchall()
    image_runs = db.execute("""SELECT j.id,j.name,j.state,sum(b.scored) scored,sum(b.flagged) flagged
        FROM image_jobs j JOIN mft_batches b ON b.job=j.id WHERE j.cid=? GROUP BY j.id""",(cid,)).fetchall()
    return dict(ntfs=stats,image_runs=image_runs,ntfs_rows=items[:50],ntfs_more=len(items)>50,ntfs_runs=runs,
                activity=list(zip(ACTIVITY.values(),counts)))


def report_lines(db,cid):
    stats=summary(db,cid)
    if not stats["n"]: return []
    n,flags,_=stats
    lines=["NTFS | Machine-generated findings | Isolation Forest",
        f"{n:,} records | {n-flags:,} normal-looking | {flags:,} require investigation ({flags/n:.2%})",
        "Scores indicate relative rarity. Neither a flag nor a normal result establishes intent.",
        "Training cases are limited. No maliciousness labels. Missing values are imputed.",
        "Times follow the source. Placeholder dates are excluded from playback.",
        "M content modification / A access / C metadata change / B creation",
        "Source paths can denote the MFT or journal itself. Verify the original CSV record."]
    for job in db.execute("""SELECT j.name,j.state,sum(b.scored) scored FROM image_jobs j
            JOIN mft_batches b ON b.job=j.id WHERE j.cid=? GROUP BY j.id""",(cid,)):
        lines.append(f"Derived NTFS $MFT | {job['name']} | {job['state']} | {job['scored']} observations")
        if job["state"]!="finished":
            lines.append("PARTIAL examination. Verify source integrity before interpreting these results.")
        lines.append("Scores use file metadata from $STANDARD_INFORMATION. Unallocated paths may be stale.")
    for run in db.execute("SELECT n.*,e.name FROM ntfs_runs n JOIN evidence e ON e.id=n.eid WHERE e.cid=?",(cid,)):
        lines.extend([f"Source #{run['eid']} {run['name']} | excluded {run['skipped']} | threshold {run['threshold']:.6f}",
                      "Model SHA-256 "+run["model_hash"]])
    lines.append(f"Highest-scoring flagged records ({min(50,flags)} of {flags}). Full results in case explorer.")
    for r in db.execute("SELECT r.*"+JOIN+" AND flag=1 ORDER BY score DESC,r.id LIMIT 50",(cid,)):
        lines.extend([f"Evidence {r['eid']} row {r['line']} | score {r['score']:.6f} | {r['source']} | inode {r['inode']}",
                      r["path"],f"{r['stamp'] or 'Unknown time'} | bytes {r['size']} | {r['context']}"])
    return lines


@router.get("/investigations/{cid}/ntfs/{rid}")
def record(request:Request,cid:int,rid:int):
    from .investigation import database,case_record,templates
    with database() as db:
        case=case_record(db,cid)
        r=db.execute("SELECT r.*,e.name,e.digest"+JOIN+" AND r.id=?",(cid,rid)).fetchone()
        if not r: raise HTTPException(404,"Unknown file record")
        run=db.execute("SELECT * FROM ntfs_runs WHERE eid=?",(r["eid"],)).fetchone()
        image=db.execute("""SELECT j.name,j.id,j.state,b.offset FROM mft_batches b
            JOIN image_jobs j ON b.job=j.id WHERE b.eid=? AND j.cid=?""",(r["eid"],cid)).fetchone()
        raw=db.execute("SELECT original FROM evidence WHERE id=?",(r["eid"],)).fetchone()[0]
    reader=csv.DictReader(io.StringIO(raw.decode("utf-8-sig"),newline=""))
    original=next(islice(reader,r["line"]-1,None),{})
    return templates.TemplateResponse(request,"ntfs_record.html",dict(case=case,r=r,run=run,
        labels=ACTIVITY,image=image,original=original,verified=hashlib.sha256(raw).hexdigest()==r["digest"]))


def timeline(request,cid,page):
    from .investigation import database,case_record,templates
    flagged = request.query_params.get("flagged") == "1"
    where = JOIN + (" AND r.flag=1" if flagged else "")
    with database() as db:
        case=case_record(db,cid)
        rows=db.execute("SELECT r.*"+where+" AND stamp IS NOT NULL ORDER BY stamp,r.eid,line LIMIT 51 OFFSET ?",
                        (cid,(page-1)*50)).fetchall()
        stats=summary(db,cid)
    groups=[(stamp,list(items)) for stamp,items in groupby(rows[:50],lambda r:r["stamp"])]
    return templates.TemplateResponse(request,"ntfs_timeline.html",dict(case=case,groups=groups,
        flagged=flagged,stats=stats,missing=stats["n"]-stats["timed"],page=page,more=len(rows)>50,labels=ACTIVITY))


@router.post("/investigations/{cid}/ntfs-review")
def case_review(cid:int):
    from .investigation import database, case_record
    from . import local_review
    with database() as db:
        case_record(db,cid)
        stats = summary(db,cid)
        rows = db.execute("SELECT r.*"+JOIN+" AND r.flag=? ORDER BY r.score DESC,r.id LIMIT 10",
                          (cid,int(bool(stats["flags"])))).fetchall()
    if not rows:
        raise HTTPException(422,"No scored records")
    try:
        result = local_review.generate(stats,rows)
        source = "Qwen selected this record and suggested the next check."
    except (OSError,local_review.HTTPException,ValueError,KeyError,TypeError,AttributeError):
        result = local_review.describe(stats, rows[0], local_review.CHECKS[0])
        source = "Qwen unavailable. Showing an automatic summary of the highest-scoring record."
    return dict(**result, source=source, ids=[r["id"] for r in rows])

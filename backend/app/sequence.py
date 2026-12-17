"""Evidence chronology. UTC and collection-relative clocks have separate tracks."""
import json
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from urllib.parse import quote
from .investigation import database, case_record, templates
from .profile import account_sources

router = APIRouter()
NAMES = {"4624":"Successful logon", "4625":"Failed logon", "4634":"Logoff", "4647":"User initiated logoff",
         "4648":"Explicit credentials used", "4672":"Special privileges assigned", "4688":"Process created",
         "4720":"User account created", "4726":"User account deleted", "4608":"Windows started",
         "1102":"Audit log cleared", "LogOn":"Logon", "LogOff":"Logoff"}


def event_name(code):
    return NAMES.get(code, f"Event {code}" if code else "Unspecified event")


@router.get("/investigations/{cid}/evidence/{eid}/original")
def original(cid:int,eid:int):
    with database() as db:
        row=db.execute("SELECT name,original FROM evidence WHERE id=? AND cid=?",(eid,cid)).fetchone()
    if not row:
        raise HTTPException(404)
    return Response(row["original"],media_type="application/octet-stream",
                    headers={"Content-Disposition":"attachment; filename*=UTF-8''"+quote(row["name"],safe="")})


def time_label(seconds, clock):
    if seconds is None:
        return "Unknown time"
    if clock == "lanl":
        return f"Collection +{seconds} s"
    return datetime.fromtimestamp(seconds,timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def sequence(db,cid,clock,page,size=20):
    def fraction(raw):
        if clock != "utc":
            return 0
        return datetime.fromisoformat(raw.replace("Z","+00:00")).microsecond
    db.create_function("event_fraction",1,fraction,deterministic=True)
    predicate = {"utc":"e.seconds IS NOT NULL AND e.timestamp NOT LIKE 'LANL +%'",
                 "lanl":"e.seconds IS NOT NULL AND e.timestamp LIKE 'LANL +%'",
                 "unknown":"e.seconds IS NULL"}[clock]
    rows = db.execute(f"""SELECT e.rowid AS rid,e.*,v.name,record_refs.record_id,s.alert,s.score FROM events e
        JOIN evidence v ON v.id=e.eid LEFT JOIN record_refs ON record_refs.event_row=e.rowid
        LEFT JOIN scores s ON s.eid=e.eid AND s.start=CAST(e.seconds/300 AS INTEGER)*300 AND s.source=e.source
        WHERE v.cid=? AND {predicate} ORDER BY e.seconds,event_fraction(e.timestamp),e.eid,e.rowid LIMIT ? OFFSET ?""",
        (cid,size+1,(page-1)*size)).fetchall()
    groups = []
    for row in rows[:size]:
        time = time_label(row["seconds"],clock)
        if clock == "utc" and fraction(row["timestamp"]):
            time = time[:-4] + f".{fraction(row['timestamp']):06d} UTC"
        if not groups or groups[-1]["time"] != time:
            groups.append(dict(time=time,events=[]))
        groups[-1]["events"].append(dict(row, label=event_name(row["event_id"])))
    return groups,len(rows)>size


@router.get("/investigations/{cid}/sequence")
def view(request:Request,cid:int,clock:str="",page:int=Query(1,ge=1,le=1000000)):
    if not clock:
        from .ntfs import summary, timeline
        with database() as db:
            use_ntfs = summary(db,cid)["n"] > 0
        if use_ntfs:
            return timeline(request,cid,page)
    if clock not in {"","utc","lanl","unknown"}:
        raise HTTPException(422,"Unknown time axis")
    with database() as db:
        case=case_record(db,cid)
        if not clock:
            example=db.execute("""SELECT e.timestamp,e.seconds FROM events e JOIN evidence v ON v.id=e.eid
                WHERE v.cid=? ORDER BY e.seconds IS NULL,e.timestamp LIKE 'LANL +%' LIMIT 1""",(cid,)).fetchone()
            clock="utc" if example is None else "unknown" if example["seconds"] is None else "lanl" if example["timestamp"].startswith("LANL +") else "utc"
        groups,more=sequence(db,cid,clock,page)
        alerts=db.execute("""SELECT s.eid,s.source,c.account,count(*) AS windows,min(s.start) AS first,
            max(s.start) AS last,max(s.score) AS peak FROM scores s JOIN evidence v ON v.id=s.eid
            LEFT JOIN context_alerts c USING(eid,start,source) WHERE v.cid=? AND s.alert=1
            GROUP BY s.eid,s.source,c.account ORDER BY windows DESC,peak DESC""",(cid,)).fetchall()
    return templates.TemplateResponse(request,"sequence.html",dict(case=case,groups=groups,alerts=alerts,clock=clock,page=page,more=more))


@router.get("/investigations/{cid}/records/{rid}")
def record(request:Request,cid:int,rid:int):
    with database() as db:
        case=case_record(db,cid)
        row=db.execute("""SELECT e.*,v.name,v.digest,r.record_id,i.offset,i.path,j.name AS image,j.manifest
            FROM events e JOIN evidence v ON v.id=e.eid LEFT JOIN record_refs r ON r.event_row=e.rowid
            LEFT JOIN image_volumes i ON i.eid=v.id LEFT JOIN image_jobs j ON j.id=i.job
            WHERE v.cid=? AND e.rowid=?""",(cid,rid)).fetchone()
        if row is None:
            raise HTTPException(404)
        ordinal=db.execute("SELECT count(*) FROM events WHERE eid=? AND rowid<=?",(row["eid"],rid)).fetchone()[0]
        score=db.execute("""SELECT s.*,c.account FROM scores s LEFT JOIN context_alerts c USING(eid,start,source)
            WHERE s.eid=? AND s.source=? AND s.start=?""",(row["eid"],row["source"],(row["seconds"]//300)*300 if row["seconds"] is not None else None)).fetchone()
    known=sorted(account_sources().get(score["account"],())) if score and score["account"] else []
    return templates.TemplateResponse(request,"record.html",dict(case=case,r=row,ordinal=ordinal,score=score,
        features=json.loads(score["features"]) if score else [],known=known,label=event_name(row["event_id"]),
        segments=json.loads(row["manifest"] or "[]")))


@router.get("/investigations/{cid}/review")
def review(request:Request,cid:int,eid:int,source:str,account:str="",page:int=Query(1,ge=1,le=1000000)):
    with database() as db:
        case=case_record(db,cid)
        rows=db.execute("""SELECT e.rowid AS rid,e.*,s.score FROM events e JOIN evidence v ON v.id=e.eid
            JOIN scores s ON s.eid=e.eid AND s.source=e.source AND s.start=CAST(e.seconds/300 AS INTEGER)*300
            LEFT JOIN context_alerts c ON c.eid=s.eid AND c.source=s.source AND c.start=s.start
            WHERE v.cid=? AND e.eid=? AND e.source=? AND coalesce(c.account,'')=? AND s.alert=1
            ORDER BY e.seconds,e.rowid LIMIT 51 OFFSET ?""",(cid,eid,source,account,(page-1)*50)).fetchall()
    return templates.TemplateResponse(request,"review.html",dict(case=case,rows=rows[:50],more=len(rows)>50,page=page,
        eid=eid,source=source,account=account,event_name=event_name))


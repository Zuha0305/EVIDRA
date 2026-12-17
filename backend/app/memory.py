"""Local Windows memory examinations, independent of NTFS scoring."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Lock
from uuid import uuid4

from fastapi import APIRouter, BackgroundTasks, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from .investigation import database, case_record, record_action, templates

router = APIRouter()
PLUGINS = {"windows.info":"System information", "windows.pslist":"Running processes",
           "windows.netscan":"Network connections"}
OWNER = uuid4().hex
worker = Lock()


def sources():
    root = Path(os.getenv("FORENSIX_MEMORY_DIR", os.getenv("EVIDRA_MEMORY_DIR", Path.home()/"Downloads"))).resolve()
    if not root.is_dir():
        return {}
    return {p.name:p for p in root.iterdir() if p.suffix.lower() in
            {".raw",".mem",".vmem",".dmp",".bin"} and not p.is_symlink()
            and p.is_file() and p.resolve().parent == root}


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle,"sha256").hexdigest()


def analyze(path, plugin, online):
    if plugin not in PLUGINS:
        raise ValueError
    args = [sys.executable,"-I","-c","import sys;sys.argv[0]='vol';from volatility3.cli import main;main()",
            "-q","-r","json"]
    if not online:
        args.append("--offline")
    args.extend(["-f",str(path),plugin])
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryFile() as output:
        proc = subprocess.run(args, cwd=folder, stdin=subprocess.DEVNULL, stdout=output,
                              stderr=subprocess.DEVNULL, timeout=900,
                              env={**os.environ,"PYTHONIOENCODING":"utf-8"})
        if proc.returncode:
            output.seek(0)
            if b"Unsatisfied requirement" in output.read(8192):
                raise ValueError
            raise RuntimeError
        if output.tell()>16*1024*1024:
            raise OverflowError
        output.seek(0)
        rows = json.load(output)
        if not isinstance(rows,list) or not all(isinstance(r,dict) for r in rows):
            raise ValueError
        return rows


def run(job,cid,path,plugin,online):
    sha, data, state = "", None, "Failed"
    message = "Check the Windows capture format, required symbols and Volatility installation."
    try:
        sha = digest(path)
        rows = analyze(path,plugin,online)
        if digest(path) != sha:
            message = "Source changed during analysis. Results discarded."
        else:
            data = json.dumps(rows)
            state, message = "Complete", f"{len(rows)} rows"
    except RuntimeError:
        message = "Volatility could not run this plugin. Check the installation and capture."
    except subprocess.TimeoutExpired:
        message = "Stopped after 15 minutes."
    except OverflowError:
        message = "Plugin output exceeds the 16 MiB report limit."
    except (ValueError,OSError):
        pass
    finally:
        try:
            with database() as db:
                db.execute("UPDATE memory_jobs SET state=?,message=?,digest=?,data=? WHERE id=?",
                           (state,message,sha,data,job))
                record_action(db,cid,"Memory "+state,f"#{job} {plugin} {path.name} {sha}")
        finally:
            worker.release()


@router.post("/investigations/{cid}/memory")
def start(cid:int, tasks:BackgroundTasks, name:str=Form(...), plugin:str=Form(...),
          online:bool=Form(False)):
    path = sources().get(name)
    if not path or plugin not in PLUGINS:
        raise HTTPException(422,"Choose an available dump and supported plugin.")
    if not worker.acquire(False):
        raise HTTPException(409,"A memory analysis is already running.")
    try:
        with database() as db:
            case_record(db,cid)
            job = db.execute("""INSERT INTO memory_jobs(cid,name,plugin,state,owner,message)
                VALUES(?,?,?,'Running',?,'Hashing and examining memory')""",
                (cid,name,plugin,OWNER)).lastrowid
            record_action(db,cid,"Memory started",f"#{job} {name} {plugin} online symbols={online}")
        tasks.add_task(run,job,cid,path,plugin,online)
    except Exception:
        worker.release()
        raise
    return RedirectResponse(f"/investigations/{cid}/memory?job={job}",303)


@router.get("/investigations/{cid}/memory")
def memory(request:Request,cid:int,job:int=0,page:int=1,download:bool=False):
    with database() as db:
        case = case_record(db,cid)
        db.execute("UPDATE memory_jobs SET state='Interrupted',message='Run again' WHERE owner<>? AND state='Running'",(OWNER,))
        jobs = db.execute("SELECT id,name,plugin,state,message,digest FROM memory_jobs WHERE cid=? ORDER BY id DESC",(cid,)).fetchall()
        if not job and jobs:
            job = jobs[0]["id"]
        result = db.execute("SELECT * FROM memory_jobs WHERE cid=? AND id=?",(cid,job)).fetchone()
        if job and not result:
            raise HTTPException(404)
    rows = json.loads(result["data"]) if result and result["data"] else []
    if download:
        if not result or result["state"]!="Complete":
            raise HTTPException(404)
        return Response(json.dumps(dict(case=cid,source=result["name"],sha256=result["digest"],
                        plugin=result["plugin"],rows=rows)),media_type="application/json",
                        headers={"Content-Disposition":f"attachment; filename=memory-{cid}-{job}.json"})
    page = max(1,page)
    batch = rows[(page-1)*50:page*50]
    return templates.TemplateResponse(request,"memory.html",dict(case=case,jobs=jobs,result=result,
        files=sorted(sources()),plugins=PLUGINS,rows=batch,page=page,more=len(rows)>page*50,
        columns=list(dict.fromkeys(k for r in batch for k in r if k!="__children"))))

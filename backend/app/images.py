"""Read-only local disk-image examinations with per-volume checkpoints."""
import hashlib
import io
import json
import logging
import os
import shutil
import re
import tempfile
from . import mft_analysis
import uuid
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .investigation import database, case_record, persist_evidence, record_action, templates

router = APIRouter()
OWNER = uuid.uuid4().hex
ARTIFACT = "/Windows/System32/winevt/Logs/Security.evtx"
CAP = 128 * 1024 * 1024


class ParserDiagnostics(logging.Handler):
    def __init__(self):
        super().__init__(logging.WARNING)
        self.count = 0

    def emit(self, record):
        self.count += 1


def image_dir():
    return Path(os.getenv("FORENSIX_IMAGE_DIR", os.getenv("EVIDRA_IMAGE_DIR", Path.home() / "Downloads"))).resolve()


def candidates():
    root = image_dir()
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if p.suffix.lower() in {".dd", ".raw", ".img", ".e01"}
                  and p.is_file() and p.resolve().parent == root)


def segment_paths(name, root=None):
    if root is None:
        if name not in candidates():
            raise ValueError("Image is unavailable in the configured image directory")
        root = image_dir()
    first = root / name
    if first.resolve().parent != root or not first.is_file():
        raise ValueError("Invalid image location")
    if first.suffix.lower() != ".e01":
        return [first]
    files = sorted((p for p in root.iterdir()
                    if p.stem.casefold() == first.stem.casefold()
                    and re.fullmatch(r"\.(?:E\d\d|[E-Z][A-Z]{2})", p.suffix.upper())),
                   key=lambda p:p.suffix.upper())
    if not files or any(p.resolve().parent != root for p in files):
        raise ValueError("Invalid segment set")
    for index, p in enumerate(files, 1):
        with p.open("rb") as stream:
            header = stream.read(13)
            if p.stat().st_size < 89:
                raise ValueError(f"Truncated E01 segment: {p.name}")
            stream.seek(-76, 2)
            terminal = stream.read(16).rstrip(b"\0")
            if index <= 99 and p.suffix.upper() != f".E{index:02}":
                raise ValueError(f"Missing segment {first.stem}.E{index:02}. Keep all original parts together.")
            if terminal == b"next" and index == len(files):
                following = f"{first.stem}.E{index+1:02}" if index < 99 else "the next EWF part"
                raise ValueError(f"Missing {following}. {p.name} ends with 'next'. Add all remaining segments to the same folder, then resume.")
            if (header[:3] != b"EVF" or int.from_bytes(header[9:11], "little") != index or
                    terminal != (b"done" if index == len(files) else b"next")):
                raise ValueError(f"Incomplete or unsupported E01 segment set at {p.name}")
    return files


def inventory(fs, job):
    """Bound metadata work on large or cyclic volumes. Do not follow symlinks."""
    pending = [fs.path("/")]
    files, errors, count = [], 0, 0
    while pending:
        folder = pending.pop()
        try:
            for item in folder.iterdir():
                count += 1
                if count > 10000:
                    return files, f"partial inventory (10,000 entry limit, {errors} errors)"
                if count % 500 == 0:
                    signal(job, f"Indexing file metadata: {count:,} entries")
                try:
                    if item.is_symlink():
                        continue
                    if item.is_dir():
                        pending.append(item)
                    elif item.is_file():
                        info = item.stat()
                        files.append((str(item), info.st_size, info.st_mtime))
                except Exception:
                    errors += 1
        except InterruptedError:
            raise
        except Exception:
            errors += 1
    return files, f"inventory completed with {errors} errors"


def signal(job, message=None):
    with database() as db:
        row = db.execute("SELECT state,owner FROM image_jobs WHERE id=?", (job,)).fetchone()
        if not row or row["state"] != "running" or row["owner"] != OWNER:
            raise InterruptedError("Examination paused")
        if message:
            db.execute("UPDATE image_jobs SET message=? WHERE id=?", (message, job))


def signature(paths):
    return [[p.name, p.stat().st_size, p.stat().st_mtime_ns] for p in paths]


def examine(job, cid, name):
    try:
        from dissect.target import filesystem
        from dissect.volume.disk import Disk
        from dissect.evidence import EWF
        from dissect.eventlog.evtx import Evtx
        with database() as db:
            upload = db.execute("SELECT folder FROM image_uploads WHERE job=?", (job,)).fetchone()
        paths = segment_paths(name, Path(upload[0]) if upload else None)
        before = signature(paths)
        with database() as db:
            saved = db.execute("SELECT signature,manifest FROM image_jobs WHERE id=?", (job,)).fetchone()
            if saved["signature"] and json.loads(saved["signature"]) != before:
                raise ValueError("Image segments changed since intake. Start a new examination.")
            db.execute("UPDATE image_jobs SET signature=? WHERE id=?", (json.dumps(before), job))
        manifest = json.loads(saved["manifest"])
        for p in paths[len(manifest):]:
            digest = hashlib.sha256()
            with p.open("rb") as stream:
                while block := stream.read(8*1024*1024):
                    digest.update(block)
                    if stream.tell() % (128*1024*1024) == 0 or stream.tell() == p.stat().st_size:
                        signal(job, f"Hashing {p.name}: {stream.tell():,} of {p.stat().st_size:,} bytes")
            manifest.append([p.name, digest.hexdigest()])
            with database() as db:
                db.execute("UPDATE image_jobs SET manifest=? WHERE id=?", (json.dumps(manifest), job))
        with ExitStack() as stack:
            handles = [stack.enter_context(p.open("rb")) for p in paths]
            image = EWF(handles).open() if name.lower().endswith(".e01") else handles[0]
            try:
                image.seek(0)
                partitions = Disk(image).partitions
            except Exception:
                partitions = []
            image.seek(0, 2)
            media_size = image.tell()
            image.seek(0)
            volumes = [(part.offset, part.open()) for part in partitions] or [(0, image)]
            for offset, volume in volumes:
                signal(job, f"Inspecting volume at byte offset {offset}")
                with database() as db:
                    if db.execute("SELECT 1 FROM image_volumes WHERE job=? AND offset=?", (job, offset)).fetchone():
                        continue
                raw = None
                mft_status = ""
                def checkpoint(message):
                    signal(job, message)
                    if signature(paths) != before:
                        raise ValueError("Image changed during examination")

                volume.seek(0)
                boot = volume.read(512)
                if boot[3:11] == b"NTFS    ":
                    volume.seek(0)
                    sector_size = int.from_bytes(boot[11:13], "little")
                    declared = sector_size * int.from_bytes(boot[40:48], "little")
                    if sector_size not in (512,1024,2048,4096) or not declared or offset + declared > media_size:
                        raise ValueError(f"Invalid or truncated NTFS volume at offset {offset}. Check the complete disk image.")
                    ntfs_fs = filesystem.open(volume)
                    mft_status = mft_analysis.analyze(ntfs_fs, job, cid, name, offset, checkpoint)

                entries, coverage = [], ""
                try:
                    volume.seek(0)
                    boot = volume.read(512)
                    if boot[3:11] == b"-FVE-FS-":
                        status = "BitLocker-encrypted volume"
                    else:
                        volume.seek(0)
                        fs = filesystem.open(volume)
                        entries, coverage = inventory(fs, job)
                        path = fs.path(ARTIFACT)
                        if not path.is_file():
                            status = f"{fs.__type__}: Security.evtx absent"
                        elif path.stat().st_size > CAP:
                            status = "Security.evtx exceeds 128 MiB examination limit"
                        else:
                            dbpath = Path(os.getenv("FORENSIX_DB", os.getenv("EVIDRA_DB", "local-data/cases.sqlite"))).resolve()
                            if shutil.disk_usage(dbpath.parent).free < path.stat().st_size*6 + 64*1024*1024:
                                raise OSError("Insufficient database disk space")
                            with path.open("rb") as stream:
                                raw = stream.read(CAP+1)
                            if len(raw) != path.stat().st_size or len(raw) > CAP:
                                raise OSError("Incomplete artifact read")
                            status = f"{fs.__type__}: Security.evtx extracted"
                except (OSError, InterruptedError):
                    raise
                except Exception as error:
                    status = f"Unsupported or unreadable volume ({type(error).__name__})"
                rows, refs = [], []
                if raw is not None:
                    if raw[:8] != b"ElfFile\x00":
                        raise ValueError("Invalid Security.evtx signature")
                    log = logging.getLogger("dissect.eventlog.evtx")
                    diagnostics = ParserDiagnostics()
                    log.addHandler(diagnostics)
                    stack.callback(log.removeHandler, diagnostics)
                    reader = Evtx(io.BytesIO(raw))
                    for record in reader:
                        if len(rows) % 1000 == 0:
                            signal(job, f"Parsing Security.evtx: {len(rows):,} records")
                        if len(rows) >= 250000:
                            raise ValueError("Security.evtx exceeds 250,000-record limit")
                        stamp = record.get("TimeCreated_SystemTime")
                        stamp = getattr(stamp, "value", stamp)
                        if not isinstance(stamp, datetime):
                            stamp = None
                        code = str(record.get("EventID", ""))
                        account = record.get("TargetUserName") or record.get("SubjectUserName") or ""
                        source = str(record.get("IpAddress") or "")
                        if source in {"", "-"}:
                            source = str(record.get("WorkstationName") or "")
                        rows.append((stamp.isoformat() if stamp else "", int(stamp.timestamp()) if stamp and stamp.tzinfo else None,
                                     "" if source == "-" else str(source), str(account), str(record.get("Computer") or ""),
                                     code, {"4624":"Success","4625":"Fail"}.get(code, "")))
                        refs.append(str(record.get("EventRecordID") or ""))
                    log.removeHandler(diagnostics)
                    if diagnostics.count or (len(raw)-reader.header.header_block_size) % 65536:
                        status += f" | partial parse: {diagnostics.count} parser warnings/errors or incomplete chunk"
                signal(job)
                if signature(paths) != before:
                    raise ValueError("Image changed during examination")
                with database() as db:
                    eid = None
                    if mft_status:
                        status = mft_status + " | " + status
                    if coverage:
                        status += f" | {len(entries):,} files • {coverage}"
                        db.executemany("INSERT INTO image_files VALUES(?,?,?,?,?)",
                                       ((job, offset, *entry) for entry in entries))
                    if raw is not None:
                        eid = persist_evidence(db, cid, "Security.evtx", raw, rows)
                        ids = db.execute("SELECT rowid FROM events WHERE eid=? ORDER BY rowid", (eid,)).fetchall()
                        db.executemany("INSERT INTO record_refs VALUES(?,?)", ((r[0], ref) for r,ref in zip(ids, refs)))
                        status += f" | {len(rows):,} parsed records"
                    db.execute("INSERT INTO image_volumes VALUES(?,?,?,?,?)", (job, offset, status, eid, ARTIFACT))
        signal(job)
        if signature(paths) != before:
            raise ValueError("Image changed during examination")
        with database() as db:
            db.execute("UPDATE image_jobs SET state='finished',message='Volume results available' WHERE id=?", (job,))
            record_action(db, cid, "Image examination finished", name + " | " + json.dumps(manifest))
    except Exception as error:
        with database() as db:
            state = "paused" if isinstance(error, InterruptedError) else "failed"
            db.execute("UPDATE image_jobs SET state=?,message=? WHERE id=?", (state, str(error)[:400], job))


@router.get("/investigations/{cid}/images/{job}/files")
def image_inventory(request: Request, cid: int, job: int, q: str = "", page: int = 1):
    page = min(max(page, 1), 1000000)
    with database() as db:
        case = case_record(db, cid)
        image = db.execute("SELECT name FROM image_jobs WHERE cid=? AND id=?", (cid, job)).fetchone()
        if not image:
            raise HTTPException(404)
        items = db.execute("""SELECT offset,path,size,datetime(modified,'unixepoch') AS modified_utc
            FROM image_files WHERE job=? AND instr(lower(path),lower(?))>0
            ORDER BY modified DESC,offset,path,rowid LIMIT 101 OFFSET ?""",
            (job, q, (page-1)*100)).fetchall()
    return templates.TemplateResponse(request, "inventory.html", dict(case=case, image=image,
        items=items[:100], more=len(items)>100, q=q, index=page))


@router.get("/investigations/{cid}/images")
def image_page(request: Request, cid: int):
    with database() as db:
        case = case_record(db, cid)
        db.execute("UPDATE image_jobs SET state='paused',message='Interrupted. Resume from checkpoint.' WHERE state IN ('running','pausing') AND owner<>?", (OWNER,))
        jobs = [dict(r) for r in db.execute("SELECT * FROM image_jobs WHERE cid=? ORDER BY id DESC", (cid,))]
        for job in jobs:
            job["inventory"] = db.execute("""SELECT offset,path,size,datetime(modified,'unixepoch') AS modified_utc
                FROM image_files WHERE job=? ORDER BY modified DESC,path LIMIT 30""",(job["id"],)).fetchall()
            job["ai"] = db.execute("""SELECT sum(scored) scored,sum(flagged) flagged
                FROM mft_batches WHERE job=?""",(job["id"],)).fetchone()
            job["segments"] = json.loads(job["manifest"])
            job["volumes"] = db.execute("SELECT * FROM image_volumes WHERE job=? ORDER BY offset", (job["id"],)).fetchall()
    files = candidates()
    issues = []
    for name in files:
        if name.lower().endswith(".e01"):
            try:
                segment_paths(name)
            except (ValueError,OSError) as exc:
                issues.append(str(exc))
    return templates.TemplateResponse(request, "images.html", dict(case=case, jobs=jobs, files=files, issues=issues, directory=image_dir()))


@router.post("/investigations/{cid}/images")
def submit(cid: int, tasks: BackgroundTasks, name: str = Form()):
    if name not in candidates():
        raise HTTPException(422, "Choose an available image")
    return queue_image(cid,tasks,name)


def queue_image(cid,tasks,name,folder=None):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        case_record(db, cid)
        if db.execute("SELECT 1 FROM image_jobs WHERE owner=? AND state IN ('running','pausing')", (OWNER,)).fetchone():
            raise HTTPException(409, "Another examination is active")
        job = db.execute("INSERT INTO image_jobs(cid,name,state,owner,message) VALUES(?,?,'running',?,'Queued')",
                         (cid,name,OWNER)).lastrowid
        if folder:
            db.execute("INSERT INTO image_uploads VALUES(?,?)", (job,str(folder)))
        record_action(db, cid, "Image examination started", name)
    tasks.add_task(examine, job, cid, name)
    return RedirectResponse(f"/investigations/{cid}/images",303)


@router.post("/investigations/{cid}/images/{job}/{action}")
def control(cid: int, job: int, action: str, tasks: BackgroundTasks):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM image_jobs WHERE id=? AND cid=?", (job,cid)).fetchone()
        if not row:
            raise HTTPException(404)
        if action == "pause" and row["state"] == "running":
            db.execute("UPDATE image_jobs SET state='pausing' WHERE id=?", (job,))
        elif action == "resume" and row["state"] in {"paused","failed"}:
            if db.execute("SELECT 1 FROM image_jobs WHERE owner=? AND state IN ('running','pausing')", (OWNER,)).fetchone():
                raise HTTPException(409, "Another examination is active")
            db.execute("UPDATE image_jobs SET state='running',owner=?,message='Resuming' WHERE id=?", (OWNER,job))
            tasks.add_task(examine,job,cid,row["name"])
        else:
            raise HTTPException(409, "Action unavailable")
    return RedirectResponse(f"/investigations/{cid}/images",303)



def accept_images(cid, tasks, files):
    """Keep an immutable-by-convention case copy. Never overwrite local source files."""
    with database() as db:
        case_record(db,cid)
        parent = Path(db.execute("PRAGMA database_list").fetchone()[2]).parent / "image-uploads"
    parent.mkdir(exist_ok=True)
    names = [item.filename or "" for item in files]
    for name in names:
        if (len(name)>200 or re.search(r'[\x00-\x1f<>:"/\\|?*]', name)
                or Path(name).is_reserved() or not re.search(r"\.(dd|e\d\d|e[a-z]{2})$", name,re.I)):
            raise ValueError("Choose a DD image or one E01 set with its matching segments.")
    first = [n for n in names if n.lower().endswith((".dd",".e01"))]
    if len(first)!=1 or len(set(n.casefold() for n in names))!=len(names):
        raise ValueError("Select one DD or E01 image, including each E01 part exactly once.")
    name = first[0]
    if len(names)>1 and (name.lower().endswith(".dd") or any(
            Path(n).stem.casefold()!=Path(name).stem.casefold() for n in names)):
        raise ValueError("All image segments must belong to one E01 set.")
    if shutil.disk_usage(parent).free < sum(f.size or 0 for f in files)+256*1024*1024:
        raise ValueError("Insufficient space to preserve this upload. Use the local image selector.")
    folder=Path(tempfile.mkdtemp(prefix=f"case-{cid}-",dir=parent)).resolve()
    created=[]
    try:
        for item, part in zip(files,names):
            target=folder/part
            with target.open("xb") as out:
                created.append(target)
                shutil.copyfileobj(item.file,out,1024*1024)
            if target.stat().st_size<512:
                raise ValueError(f"Truncated disk image or segment: {part}")
        paths=segment_paths(name,folder)
        if len(paths)!=len(names):
            raise ValueError("Invalid E01 segment names.")
        return queue_image(cid,tasks,name,folder)
    except Exception:
        for path in created:
            path.unlink(missing_ok=True)
        folder.rmdir()
        raise

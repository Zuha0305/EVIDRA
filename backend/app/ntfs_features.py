"""Shared parser for Marková et al. FILE timelines. Each row is one observation."""
import csv
import io
import hashlib
import json
import math
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
import joblib
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "AI_Model/models/ntfs_isolation.joblib"
ACTIVITY = dict(M="Content modified", A="Accessed", C="Metadata changed", B="Created")
FEATURES = ["log bytes", "path depth", "name length", "extension length", "executable",
            "document", "unallocated", "M", "A", "C", "B", "hour sine", "hour cosine", "weekend"]
MISSING = {"", "none", "null", "nan", "nat", "?"}


def validate(fields):
    fields = list(fields or [])
    required = {"filename", "datetime", *ACTIVITY}
    if missing := required.difference(fields):
        raise ValueError("Missing FILE columns: " + ", ".join(sorted(missing)))
    if len(fields) != len(set(fields)):
        raise ValueError("Duplicate CSV headings")
    if not set(fields).intersection({"mft","NTFS_file_stat","usnjrnl","NTFS_USN_change","file_stat"}):
        raise ValueError("Include the original NTFS source indicators (mft, NTFS_file_stat, file_stat or usnjrnl).")


def parse_record(row, number):
    def value(key):
        raw = str(row.get(key) or "").strip()
        return "" if raw.lower() in MISSING else raw

    def bit(key):
        raw = value(key)
        if raw in ("1", "1.0", "True"): return 1
        if raw in ("0", "0.0", "False", ""): return 0
        raise ValueError(f"Record {number}: invalid {key} indicator")

    filename = value("filename")
    if bit("mft") or bit("NTFS_file_stat"):
        source = "MFT"
    elif bit("usnjrnl") or bit("NTFS_USN_change"):
        source = "USN"
    elif bit("file_stat") and filename.upper().startswith("NTFS:"):
        source = "File stat"
    else:
        return None
    path = filename or value("file_path") or value("name")
    if not path or len(path)>4096 or "\x00" in path:
        raise ValueError(f"Record {number}: invalid file path")
    flags = "".join(k for k in ACTIVITY if bit(k))
    stamp = value("datetime")
    try:
        dt = datetime.fromisoformat(stamp.replace("Z","+00:00")) if stamp else None
        if dt and dt.tzinfo:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        if dt and dt.date().isoformat()=="1970-01-01":
            dt = None  # documented replacement date, preserve raw value for review
        size = float(value("file_size")) if value("file_size") else None
        if size is not None and (not size.is_integer() or not 0 <= size < 2**63):
            raise ValueError()
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"Record {number}: invalid datetime or file_size") from exc
    allocation = value("is_allocated").lower()
    if not allocation:
        found = re.search(r"\bis_allocated:\s*(True|False)\b", value("extra"))
        if found: allocation = found[1].lower()
    if allocation not in {"","true","false","1","0"}:
        raise ValueError(f"Record {number}: invalid is_allocated")
    state = "Unallocated" if allocation in {"false","0"} or bit("is_allocated0") else (
        "Allocated" if allocation or bit("is_allocated1") else "Unknown")
    return dict(line=number, path=path, source=source, inode=value("inode")[:120],
                stamp=dt.isoformat(sep=" ") if dt else None, original=stamp, macb=flags,
                size=int(size) if size is not None else None, allocation=state)


def features(record):
    path = record["path"].replace("/", "\\")
    name = path.split("\\")[-1]
    ext = name.rsplit(".",1)[-1].lower() if "." in name else ""
    dt = datetime.fromisoformat(record["stamp"]) if record["stamp"] else None
    angle = (dt.hour + dt.minute/60)*math.pi/12 if dt else math.nan
    return [math.log1p(record["size"]) if record["size"] is not None else math.nan,
            path.count("\\"), len(name), len(ext),
            int(ext in {"exe","bat","cmd","com","ps1","vbs","msi","dll","scr"}),
            int(ext in {"doc","docx","pdf","xls","xlsx","ppt","pptx","txt"}),
            int(record["allocation"]=="Unallocated") if record["allocation"]!="Unknown" else math.nan,
            *(int(k in record["macb"]) for k in ACTIVITY),
            math.sin(angle), math.cos(angle), int(dt.weekday()>=5) if dt else math.nan]


def read_csv(raw):
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"),newline=""),strict=True)
    validate(reader.fieldnames)
    rows, skipped = [], 0
    for number, row in enumerate(reader,1):
        if number>100000:
            raise ValueError("Maximum 100,000 input records")
        if None in row or None in row.values():
            raise ValueError(f"Record {number}: wrong number of fields")
        record = parse_record(row,number)
        if record: rows.append(record)
        else: skipped += 1
    if not rows:
        raise ValueError("No supported NTFS file records found")
    return rows, skipped


@lru_cache(maxsize=1)
def artifact():
    raw=MODEL.read_bytes()
    digest=hashlib.sha256(raw).hexdigest()
    if json.loads(MODEL.with_suffix(".json").read_text())["model_sha256"] != digest:
        raise RuntimeError("NTFS model and metadata mismatch")
    model = joblib.load(io.BytesIO(raw))
    model["digest"]=digest
    if model["features"] != FEATURES:
        raise RuntimeError("Retrain the NTFS model for this feature schema")
    return model


def score(rows):
    model = artifact()
    x = np.asarray([features(r) for r in rows],dtype=float)
    scores = -model["pipeline"].score_samples(x)
    for r, vector, s in zip(rows,x,scores):
        notes = []
        for j,label in enumerate(FEATURES[:7]):
            lo,hi = model["limits"][j]
            if vector[j] < lo or vector[j] > hi:
                notes.append(f"{label} outside training 1–99% range")
        if not r["stamp"]: notes.append("Time unknown or placeholder")
        if r["size"] is None: notes.append("Size missing")
        notes.append(f"{r['macb'] or 'No flags'} · depth {int(vector[1])} · {r['allocation']}")
        r.update(score=float(s),flag=int(s >= model["threshold"]),context=" · ".join(notes))
    return model

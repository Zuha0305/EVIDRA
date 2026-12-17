"""Read NTFS $STANDARD_INFORMATION without opening or executing file contents."""
import csv
import io
import shutil
from pathlib import Path

from . import ntfs, ntfs_features
from .investigation import database

FIELDS = ["filename", "inode", "datetime", "M", "A", "C", "B", "mft",
          "file_size", "is_allocated", "sequence_number", "volume_offset", "attribute"]
TIMES = {"M":"last_modification_time", "A":"last_access_time",
         "C":"last_change_time", "B":"creation_time"}
BATCH = 2048


def observations(record, offset):
    base = record.header.BaseFileRecordSegment
    if base.SegmentNumberLowPart or base.SegmentNumberHighPart or base.SequenceNumber:
        return []
    if not record.is_file() or not record.filename:
        return []
    info = record.attributes.STANDARD_INFORMATION[0]
    path = record.full_path() or record.filename
    path = "NTFS:\\" + path.lstrip("\\")
    # Preserve the parsed name even when Windows permits unpaired UTF-16 surrogates.
    path = path.encode("utf8", "backslashreplace").decode()
    if len(path) > 4096 or "\x00" in path:
        raise ValueError("Invalid MFT path")
    size = record.size() if record.has_stream() else None
    grouped = {}
    for flag, attr in TIMES.items():
        stamp = getattr(info, attr)
        if stamp and stamp.year > 1601:
            grouped.setdefault(stamp.isoformat(), set()).add(flag)
    if not grouped:
        grouped[""] = set()
    return [dict(filename=path, inode=record.segment, datetime=stamp,
                 **{k:int(k in flags) for k in TIMES}, mft=1, file_size=size,
                 is_allocated=bool(record.header.Flags & 1),
                 sequence_number=record.header.SequenceNumber, volume_offset=offset,
                 attribute="$STANDARD_INFORMATION")
            for stamp, flags in grouped.items()]


def analyze(fs, job, cid, name, offset, checkpoint):
    """Commit each bounded batch together with its restart position."""
    volume = fs.ntfs
    mft = volume.mft
    length = mft.get(0).size()
    total, remainder = divmod(length, volume._record_size)
    if not total or remainder:
        raise ValueError("Invalid NTFS master file table length")
    with database() as db:
        saved = db.execute("""SELECT coalesce(max(stop),0),coalesce(sum(scored),0),
            coalesce(sum(flagged),0),coalesce(sum(errors),0) FROM mft_batches
            WHERE job=? AND offset=?""",(job,offset)).fetchone()
        dbdir = Path(db.execute("PRAGMA database_list").fetchone()[2]).parent
    start, scored, flags, errors = saved
    for first in range(start, total, BATCH):
        checkpoint(f"NTFS $MFT at {offset:,} bytes · {first:,}/{total:,} slots · {scored:,} scored")
        if shutil.disk_usage(dbdir).free < 256*1024*1024:
            raise OSError("Insufficient database space. Free space before resuming.")
        stop = min(first+BATCH, total)
        buf = io.StringIO(newline="")
        writer = csv.DictWriter(buf, fieldnames=FIELDS)
        writer.writeheader()
        unreadable = count = 0
        for number in range(first, stop):
            try:
                items = observations(mft.get(number), offset)
            except (OSError, EOFError, InterruptedError):
                raise
            except Exception:
                # Unused slots, damaged records and unresolved attributes are not evidence.
                unreadable += 1
                continue
            writer.writerows(items)
            count += len(items)
        rows, eid = [], None
        if count:
            raw = buf.getvalue().encode("utf8")
            rows, _ = ntfs_features.read_csv(raw)
        checkpoint(None)
        with database() as db:
            if count:
                label = f"Derived MFT - {name} - volume {offset} - slots {first}-{stop-1}.csv"
                eid = ntfs.persist(db,cid,label,raw,rows,0)
            hits = sum(r["flag"] for r in rows)
            db.execute("""INSERT INTO mft_batches(job,offset,stop,eid,scored,flagged,errors)
                VALUES(?,?,?,?,?,?,?)""",(job,offset,stop,eid,count,hits,unreadable))
        scored += count
        flags += hits
        errors += unreadable
    if not scored and errors:
        raise ValueError(f"No scorable NTFS records. {errors:,} unreadable MFT slots.")
    return (f"NTFS $MFT · {total:,} slots · {scored:,} observations scored · "
            f"{flags:,} require review · {errors:,} unreadable or unused slots")

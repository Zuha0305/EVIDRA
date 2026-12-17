"""Build known-answer DD and E01 fixtures from the public python-evtx test log."""
import argparse
import hashlib
import os
import struct
import tempfile
import zlib
from pathlib import Path

DIGEST = "5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d"


def checksum(data):
    return data + struct.pack("<I",zlib.adler32(data))


def wrap_e01(raw, target, segment=1, total=None, more=False):
    """Construct an EWF1 test segment with compressed 32 KiB chunks."""
    chunks = [zlib.compress(raw[i:i+32768]) for i in range(0,len(raw),32768)]
    with target.open("wb") as f:
        f.write(struct.pack("<8sBHH",b"EVF\t\r\n\xff\0",1,segment,0))
        def section(kind, payload):
            start = f.tell()
            size = 76 + len(payload)
            end = start if kind in (b"done",b"next") else start + size
            f.write(checksum(struct.pack("<16sQQ40x",kind,end,size)))
            f.write(payload)
        section(b"header",zlib.compress(b"1\nmain\nc\nForensiX test fixture\n"))
        volume = struct.pack("<IIIIQ",1,((total or len(raw))+32767)//32768,64,512,(total or len(raw))//512)
        section(b"volume",checksum(volume.ljust(1048,b"\0")))
        base = f.tell()+76
        offsets, cursor = [],0
        for chunk in chunks:
            offsets.append(cursor | 0x80000000)
            cursor += len(chunk)
        section(b"sectors",b"".join(chunks))
        entries=struct.pack(f"<{len(offsets)}I",*offsets)
        table=checksum(struct.pack("<IIQI",len(chunks),0,base,0))+checksum(entries)
        section(b"table",table)
        section(b"table2",table)
        section(b"next" if more else b"done",b"")


def build(log,out):
    from pyfatfs.PyFat import PyFat
    from pyfatfs.PyFatFS import PyFatFS
    raw = log.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == DIGEST, "Unexpected fixture"
    out.mkdir(exist_ok=True,parents=True)
    image=out/"known.dd"
    if image.exists() or (out/"known.E01").exists():
        raise FileExistsError("Choose an empty fixture directory")
    image.touch()
    fat=PyFat()
    fat.mkfs(str(image),PyFat.FAT_TYPE_FAT16,size=16*1024*1024)
    fat.close()
    with PyFatFS(str(image)) as fs:
        folder="/Windows/System32/winevt/Logs"
        fs.makedirs(folder,recreate=True)
        fs.writebytes(folder+"/Security.evtx",raw)
    wrap_e01(image.read_bytes(),out/"known.E01")


def verify(log):
    from backend.app.images import OWNER, examine, segment_paths
    from backend.app.investigation import database, report
    from backend.app.sequence import sequence
    from pypdf import PdfReader
    import io
    with tempfile.TemporaryDirectory() as folder:
        root=Path(folder)
        os.environ.update(FORENSIX_IMAGE_DIR=folder,FORENSIX_DB=str(root/"tests.sqlite"))
        build(log,root)
        disk=(root/"known.dd").read_bytes()
        mbr=bytearray(2048*512)
        mbr[446:462]=struct.pack("<B3sB3sII",0,b"\0"*3,6,b"\0"*3,2048,len(disk)//512)
        mbr[510:512]=b"\x55\xaa"
        (root/"partition.dd").write_bytes(mbr+disk)
        (root/"encrypted.dd").write_bytes(b"\x00"*3+b"-FVE-FS-"+bytes(501))
        from pyfatfs.PyFat import PyFat
        empty=root/"empty.dd"
        empty.touch()
        fat=PyFat()
        fat.mkfs(str(empty),PyFat.FAT_TYPE_FAT16,size=16*1024*1024)
        fat.close()
        (root/"incomplete.E01").write_bytes((root/"known.E01").read_bytes()[:-76])
        try:
            segment_paths("incomplete.E01")
            raise AssertionError("Truncated image accepted")
        except ValueError:
            pass
        missing = bytearray((root/"known.E01").read_bytes())
        missing[-76:-72] = b"next"
        (root/"server.E01").write_bytes(missing)
        try:
            segment_paths("server.E01")
            raise AssertionError("Missing segment accepted")
        except ValueError as exc:
            assert "server.E02" in str(exc)
        (root/"unreadable.dd").write_bytes(bytes(512))
        with database() as db:
            db.execute("INSERT INTO cases(title) VALUES('Image verification')")
        for number,name in enumerate(["known.dd","known.E01","partition.dd","unreadable.dd","encrypted.dd","empty.dd"],1):
            with database() as db:
                db.execute("INSERT INTO image_jobs(cid,name,state,owner) VALUES(1,?,'running',?)",(name,OWNER))
            examine(number,1,name)
            with database() as db:
                job=db.execute("SELECT * FROM image_jobs WHERE id=?",(number,)).fetchone()
                assert job["state"]=="finished",dict(job)
                volume=db.execute("SELECT * FROM image_volumes WHERE job=?",(number,)).fetchone()
                if number>3:
                    expected=["unreadable","encrypted","absent"][number-4]
                    assert not volume["eid"] and expected in volume["status"],dict(volume)
                    continue
                if number == 3:
                    assert volume["offset"] == 2048*512
                item = db.execute("SELECT * FROM image_files WHERE job=? AND lower(path) LIKE ?",(number,"%security.evtx")).fetchone()
                assert item and item["size"] == log.stat().st_size, dict(volume)
                eid=volume["eid"]
                assert eid and "2,261" in volume["status"],dict(volume)
                row=db.execute("SELECT digest FROM evidence WHERE id=?",(eid,)).fetchone()
                assert row[0]==DIGEST
                assert db.execute("SELECT count(*) FROM events WHERE eid=? AND event_id='4624'",(eid,)).fetchone()[0]==583
                assert db.execute("SELECT count(*) FROM events e JOIN record_refs ON event_row=e.rowid WHERE eid=? AND record_id='1' AND event_id='4608'",(eid,)).fetchone()[0]==1
                db.execute("UPDATE image_jobs SET state='running' WHERE id=?",(number,))
            examine(number,1,name)
        with database() as db:
            assert db.execute("SELECT count(*) FROM evidence").fetchone()[0]==3
            groups,_=sequence(db,1,"utc",1)
            assert groups[0]["events"] and groups[0]["events"][0]["record_id"]
        pdf=PdfReader(io.BytesIO(report(1).body))
        text=" ".join(page.extract_text() for page in pdf.pages)
        assert "Partition offset 0" in text and "Event sequence" in text and DIGEST in text
        print("Verified DD and E01, original EVTX digest, 2261 records per image, record references, checkpoint replay, incomplete and unreadable media, and PDF chronology.")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("log",type=Path)
    parser.add_argument("--build",type=Path)
    args=parser.parse_args()
    if args.build:
        build(args.log,args.build)
    else:
        verify(args.log)


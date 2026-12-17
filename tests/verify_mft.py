"""Integration fixture: Fox-IT dissect.ntfs tests/_data/ntfs.bin.gz (unmodified)."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from pypdf import PdfReader
from tests.verify_images import wrap_e01
from backend.app.ntfs_features import read_csv, score

ROOT=Path(__file__).resolve().parents[1]


def verify(path):
    assert hashlib.sha256(path.read_bytes()).hexdigest()=="cc1b5c665a80befed008b3db817325aac1555e1efe511de63203f421c2250080"
    raw=gzip.decompress(path.read_bytes())
    with tempfile.TemporaryDirectory() as folder:
        temp=Path(folder)
        db=temp/"cases.sqlite"
        e01=temp/"test.E01"
        wrap_e01(raw,e01)
        split = 32*32768
        wrap_e01(raw[:split],temp/"split.E01",total=len(raw),more=True)
        wrap_e01(raw[split:],temp/"split.E02",total=len(raw),segment=2)
        header=bytearray(1048576)
        header[446:462]=struct.pack("<B3sB3sII",0,bytes(3),7,bytes(3),2048,len(raw)//512)
        header[510:512]=b"\x55\xaa"
        dd=bytes(header)+raw
        (temp/"local.dd").write_bytes(raw)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        base=f"http://127.0.0.1:{port}"
        server=subprocess.Popen([sys.executable,"-m","uvicorn","backend.app.main:app","--port",str(port),
            "--log-level","warning"],cwd=ROOT,env=dict(os.environ,FORENSIX_DB=str(db),FORENSIX_IMAGE_DIR=folder))
        def get(route,data=None,headers=None):
            with urlopen(Request(base+route,data,headers or {}),timeout=60) as response:
                return response.read()
        def upload(name,data):
            if name=="split.E01":
                data+=b'\r\n--xyz\r\nContent-Disposition: form-data; name="file"; filename="split.E02"\r\nContent-Type: application/octet-stream\r\n\r\n'+(temp/"split.E02").read_bytes()
            return get("/investigations/1/upload",f'--xyz\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()+data+b"\r\n--xyz--\r\n",{"Content-Type":"multipart/form-data; boundary=xyz"})
        try:
            for _ in range(100):
                try:
                    get("/health")
                    break
                except OSError:
                    time.sleep(.2)
            get("/investigations",b"title=Disk+test")
            missing=bytearray(e01.read_bytes())
            missing[-76:-72]=b"next"
            try:
                upload("broken.E01",missing)
                raise AssertionError("Missing E02 accepted")
            except HTTPError as exc:
                assert exc.code==422 and b"broken.E02" in exc.read()
            reference=None
            for job,name,data,offset in [(1,"part.dd",dd,1048576),(2,"test.E01",e01.read_bytes(),0),(3,"local.dd",None,0),(4,"split.E01",(temp/"split.E01").read_bytes(),0)]:
                if data: upload(name,data)
                else: get("/investigations/1/images",b"name=local.dd")
                with closing(sqlite3.connect(db)) as conn:
                    for _ in range(300):
                        state,msg=conn.execute("SELECT state,message FROM image_jobs WHERE id=?",(job,)).fetchone()
                        if state!="running": break
                        time.sleep(.2)
                    assert state=="finished",(state,msg)
                    parts=conn.execute("SELECT eid,offset,scored,flagged FROM mft_batches WHERE job=? AND eid IS NOT NULL ORDER BY stop",(job,)).fetchall()
                    assert parts and all(p[1]==offset for p in parts),conn.execute("SELECT * FROM image_volumes").fetchall()
                    rows=conn.execute("""SELECT r.path,r.inode,r.macb,r.stamp,r.size,r.allocation,r.score,r.flag
                        FROM ntfs_records r JOIN mft_batches b ON b.eid=r.eid WHERE b.job=? ORDER BY r.id""",(job,)).fetchall()
                    assert len(rows)==sum(p[2] for p in parts)>0
                    assert any(r[1]=="40" and "desktop.ini" in r[0] and r[4]==129 for r in rows)
                    assert any(r[1]=="2303" and r[5]=="Unallocated" for r in rows)
                    if reference is None: reference=rows
                    else: assert reference==rows
                    for eid,_,count,hits in parts:
                        extracted=get(f"/investigations/1/evidence/{eid}/original")
                        parsed,skipped=read_csv(extracted)
                        score(parsed)
                        assert len(parsed)==count and not skipped and sum(r["flag"] for r in parsed)==hits
                    print(name,len(rows),"scored",sum(r[-1] for r in rows),"flags",flush=True)
                assert b"file observations" in get("/investigations/1/images")
            assert b"Derived MFT evidence" in get("/investigations/1/ntfs/1")
            filtered=get("/investigations/1/sequence?flagged=1")
            assert b"Generate short review" in filtered and b"Requires Investigation" in filtered and b"Normal</small>" not in filtered
            if os.getenv("TEST_OLLAMA"):
                import json
                review=json.loads(get("/investigations/1/ntfs-review",b""))
                assert len(review["ids"])==8 and review["review"]
                print(review)
            assert b"File activity timeline" in get("/investigations/1/sequence")
            text=" ".join(p.extract_text() for p in PdfReader(io.BytesIO(get("/investigations/1/report.pdf"))).pages)
            assert "Derived MFT" in text and "part.dd" in text and "test.E01" in text
            assert (temp/"local.dd").read_bytes()==raw
            print("Identical observations, timestamps and predictions. Report and source checks passed.")
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__=="__main__":
    verify(Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/"local-data/datasets/ntfs.bin.gz")

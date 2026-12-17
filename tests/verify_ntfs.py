"""Exercise the NTFS workflow over HTTP using real, held-out Magnet 2019 rows."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

import numpy as np
from pypdf import PdfReader
from backend.app.ntfs_features import read_csv, features, artifact, MODEL, ROOT


class NtfsTest(unittest.TestCase):
    def test_features(self):
        raw=(ROOT/"samples/ntfs_file.csv").read_bytes()
        data=csv.DictReader(io.StringIO(raw.decode()))
        row=next(data)
        def encode(row):
            stream=io.StringIO()
            out=csv.DictWriter(stream,fieldnames=list(row))
            out.writeheader()
            out.writerow(row)
            return stream.getvalue().encode()
        first=read_csv(encode(row))[0][0]
        row.update(id="different",inode="other",sha_256="ignored")
        np.testing.assert_equal(features(first),features(read_csv(encode(row))[0][0]))
        row.update(file_size="",datetime="")
        blank=read_csv(encode(row))[0][0]
        self.assertIsNone(blank["stamp"])
        self.assertTrue(np.isfinite(artifact()["pipeline"].score_samples([features(blank)])).all())
        for key,bad in (("datetime","invalid"),("file_size","-1"),("M","2")):
            with self.assertRaises(ValueError):
                read_csv(encode(dict(row,**{key:bad})))

    def test_case(self):
        with tempfile.TemporaryDirectory() as folder:
            db=Path(folder)/"cases.sqlite"
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port=sock.getsockname()[1]
            url=f"http://127.0.0.1:{port}"
            server=subprocess.Popen([sys.executable,"-m","uvicorn","backend.app.main:app",
                "--port",str(port),"--log-level","warning"],cwd=ROOT,
                env=dict(os.environ,FORENSIX_DB=str(db),FORENSIX_IMAGE_DIR=folder))
            def get(path,body=None):
                return urllib.request.urlopen(url+path,body,timeout=45).read()
            def upload(raw,accept="application/json"):
                request=urllib.request.Request(url+"/investigations/1/upload",
                    b'--part\r\nContent-Disposition: form-data; name="file"; filename="ntfs_file.csv"\r\nContent-Type: text/csv\r\n\r\n'+raw+b"\r\n--part--\r\n",
                    {"Content-Type":"multipart/form-data; boundary=part","Accept":accept})
                return urllib.request.urlopen(request,timeout=30).read()
            try:
                for _ in range(120):
                    try:
                        get("/health")
                        break
                    except OSError: time.sleep(.2)
                root="/investigations/1"
                self.assertIn(b"Upload NTFS evidence",get("/investigations",b"title=Magnet"))
                for invalid in [b"filename,datetime\na,b",b"filename,datetime,M,A,C,B,mft\nx,invalid,1,0,0,0,1"]:
                    with self.assertRaises(urllib.error.HTTPError) as error: upload(invalid)
                    self.assertEqual(error.exception.code,422)
                raw=(ROOT/"samples/ntfs_file.csv").read_bytes()
                self.assertEqual(get("/samples/ntfs_file.csv"),raw)
                with self.assertRaises(urllib.error.HTTPError) as error: upload(b"filename,datetime","text/html")
                self.assertIn("text/html",error.exception.headers["Content-Type"])
                self.assertIn(b"Missing FILE columns",error.exception.read())
                html=upload(raw)
                self.assertIn(b"Requires Investigation",html)
                self.assertNotIn(b"Authentication archive",html)
                self.assertIn(b"ntfs-results.png",get("/investigations?view=analysis"))
                self.assertIn(b"1,500",get("/investigations"))
                self.assertFalse(json.loads(get("/api/ntfs/model"))["labeled"])
                model=artifact()
                inputs=[features(r) for r in read_csv(raw)[0]]
                scores=-model["pipeline"].score_samples(inputs)
                with closing(sqlite3.connect(db)) as conn:
                    saved=conn.execute("SELECT score,flag FROM ntfs_records ORDER BY line").fetchall()
                    self.assertEqual(len(saved),1500)
                    np.testing.assert_allclose([r[0] for r in saved],scores)
                    np.testing.assert_equal([r[1] for r in saved],scores>=model["threshold"])
                    self.assertEqual(conn.execute("SELECT count(*) FROM scores").fetchone()[0],0)
                    self.assertEqual(conn.execute("SELECT count(*) FROM evidence").fetchone()[0],1)
                    self.assertEqual(conn.execute("SELECT model_hash FROM ntfs_runs").fetchone()[0],
                        json.loads(MODEL.with_suffix(".json").read_text())["model_sha256"])
                for path,content in [("/ntfs/1",b"Model SHA-256"),("/sequence",b"Timeline replay"),
                        ("/sequence?page=2",b"File activity timeline"),("?flagged=true",b"Requires Investigation"),
                        ("?q=absent-8dfh724hvc",b"No matching files")]:
                    self.assertIn(content,get(root+path))
                self.assertEqual(raw,get(root+"/evidence/1/original"))
                get("/investigations",b"title=Second")
                with self.assertRaises(urllib.error.HTTPError) as error:get("/investigations/2/ntfs/1")
                self.assertEqual(error.exception.code,404)
                get(root+"/notes",urllib.parse.urlencode({"body":"Investigator observation | Demonstration sample only. Source: Markova et al., 2024, DOI 10.17632/8dfh724hvc.1 (CC BY 4.0). The 1,500 CSV observations were sampled from Magnet CTF 2019. Check the inode, original records and source clock before drawing conclusions. No determination of malicious activity has been made."}).encode())
                pdf=PdfReader(io.BytesIO(get(root+"/report.pdf")))
                text=" ".join(page.extract_text() for page in pdf.pages)
                for term in ["Investigator observation","Machine-generated findings","ntfs_file.csv",
                             hashlib.sha256(raw).hexdigest(),"1,500 records","require investigation"]:
                    self.assertIn(term,text)
                self.assertNotIn("LANL",text)
                self.assertIn("Anomaly score",text)
                if os.environ.get("FORENSIX_EXAMPLE_PDF"):
                    (ROOT/"submission/NTFS-example.pdf").write_bytes(get(root+"/report.pdf"))
                print("HTTP validated",len(scores),"scores,",sum(r[1] for r in saved),"flags,",len(pdf.pages),"PDF pages")
            finally:
                server.terminate()
                server.wait(timeout=15)


if __name__=="__main__":
    unittest.main()

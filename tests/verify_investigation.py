"""Exercise the deployed HTTP workflow against a temporary case database."""
from contextlib import closing
import hashlib
import io
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parents[1]


class InvestigationTest(unittest.TestCase):
    def test_workflow(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "test.sqlite"
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            url = f"http://127.0.0.1:{port}"
            server = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.app.main:app",
                                       "--port", str(port)], cwd=ROOT, env=dict(os.environ, FORENSIX_DB=str(db), FORENSIX_IMAGE_DIR=folder))
            try:
                for attempt in range(100):
                    try:
                        urllib.request.urlopen(url + "/health").close()
                        break
                    except OSError:
                        time.sleep(.2)
                case = urllib.request.urlopen(url + "/investigations", b"title=Authentication+review").geturl()
                (Path(folder)/"test.E01").write_bytes(b"EVF"+bytes(86)+b"next"+bytes(72))
                self.assertIn(b"test.E02", urllib.request.urlopen(case+"/images").read())
                for chart in ("ntfs-results.png",):
                    self.assertIn(chart.encode(),urllib.request.urlopen(url+"/investigations?view=analysis").read())
                    self.assertTrue(urllib.request.urlopen(url+"/static/"+chart).read().startswith(b"\x89PNG"))
                sample = (ROOT / "samples/auth-demo.csv").read_bytes()

                def upload(data, filename):
                    payload = (f'--bound\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                               'Content-Type: text/csv\r\n\r\n').encode() + data + b'\r\n--bound--\r\n'
                    return urllib.request.urlopen(urllib.request.Request(case + "/upload", payload,
                        {"Content-Type": "multipart/form-data; boundary=bound"})).read()

                for data, filename, code in [(b"x", "x.exe", 415), (b"x", "x.csv", 422)]:
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        upload(data, filename)
                    self.assertEqual(error.exception.code, code)
                html = upload(sample, "auth-demo.csv")
                self.assertIn(hashlib.sha256(sample).hexdigest().encode(), html)
                self.assertIn(b"Review timestamp", html)
                overview = urllib.request.urlopen(url + "/").read()
                self.assertIn(b"Investigation command desk", overview)
                self.assertIn(b"ForensiX", overview)
                self.assertIn(b"Create investigation", overview)
                self.assertNotIn(b"Demo dashboard", overview)
                self.assertNotIn(b'href="/docs"', overview)
                for path in ("/overview", "/cases", "/evidence", "/ai-analysis", "/reports",
                             "/docs", "/redoc", "/openapi.json"):
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(url + path)
                    self.assertEqual(error.exception.code, 404, path)
                for view in ("cases", "evidence", "analysis", "timeline", "reports"):
                    directory = urllib.request.urlopen(url + "/investigations?view=" + view).read()
                    self.assertIn(b"LOCAL / CASE DATABASE", directory)
                    self.assertIn(b"/static/dashboard.css", directory)
                    self.assertIn(b"/static/workspace.css", directory)
                self.assertIn(b"Controlled scenarios", html)
                sequence = urllib.request.urlopen(case + "/sequence").read()
                self.assertIn(b"Timeline replay", sequence)
                self.assertIn(b"/static/replay.js", sequence)
                self.assertNotIn(b"Timeline replay", urllib.request.urlopen(case + "/sequence?clock=unknown").read())
                filters = "?source=192.0.2.2&account=user0&destination=PC0&event_id=4625&flagged=true"
                filtered = urllib.request.urlopen(case + filters + "&day=2026-11-01").read()
                self.assertIn(b"<td>user0</td>", filtered)
                self.assertNotIn(b"<td>user1</td>", filtered)
                empty = urllib.request.urlopen(case + filters + "&day=2026-11-02").read()
                self.assertIn(b"No matching events", empty)
                search = urllib.request.urlopen(case + "?q=4625").read()
                self.assertIn(b"<td>4625</td>", search)
                self.assertNotIn(b"<td>4624</td>", search)
                note = "Controlled authentication exercise"
                saved = urllib.request.urlopen(case + "/notes", urllib.parse.urlencode({"body": note}).encode()).read()
                self.assertIn(note.encode(), saved)
                pdf = PdfReader(io.BytesIO(urllib.request.urlopen(case + "/report.pdf").read()))
                report = " ".join(page.extract_text() for page in pdf.pages)
                for expected in (note, "Authentication review", "auth-demo.csv", hashlib.sha256(sample).hexdigest(), "192.0.2.2", "verified: True"):
                    self.assertIn(expected, report)
                with closing(sqlite3.connect(db)) as conn:
                    self.assertEqual(conn.execute("SELECT original FROM evidence").fetchone()[0], sample)
                    flags = dict(conn.execute("SELECT source,alert FROM scores"))
                    self.assertEqual(flags, {"192.0.2.1": 0, "192.0.2.2": 1})
                self.assertIn(b"LANL +", upload((ROOT / "samples/lanl-auth.csv").read_bytes(), "public.csv"))
                import json
                profile = json.loads((ROOT / "AI_Model/models/lanl_profile.json").read_text())
                user = next(iter(profile))
                novel = f"100000,{user},{user},NEW-SOURCE,C20,NTLM,Network,LogOn,Success\n".encode()
                self.assertIn(f"Unfamiliar source for {user}".encode(), upload(novel, "context.csv"))
                with closing(sqlite3.connect(db)) as conn:
                    conn.execute("UPDATE audit SET detail='changed' WHERE action='Case opened'")
                    conn.commit()
                checked = PdfReader(io.BytesIO(urllib.request.urlopen(case + "/report.pdf").read()))
                self.assertIn("verified: False", " ".join(p.extract_text() for p in checked.pages))
                if os.environ.get("FORENSIX_SCREENSHOT"):
                    subprocess.run([os.environ["FORENSIX_BROWSER"], "--headless", "--disable-gpu",
                                    "--no-first-run", "--user-data-dir=" + str(Path(folder)/"browser"),
                                    "--window-size=1280,1200", "--screenshot=" + os.environ["FORENSIX_SCREENSHOT"],
                                    case], timeout=45, check=True)
            finally:
                server.terminate()
                server.wait(timeout=15)


if __name__ == "__main__":
    unittest.main()


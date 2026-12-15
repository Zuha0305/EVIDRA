"""Exercise the deployed HTTP workflow against a temporary case database."""
from contextlib import closing
import hashlib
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
                                       "--port", str(port)], cwd=ROOT, env=dict(os.environ, EVIDRA_DB=str(db)))
            try:
                for attempt in range(100):
                    try:
                        urllib.request.urlopen(url + "/health").close()
                        break
                    except OSError:
                        time.sleep(.2)
                case = urllib.request.urlopen(url + "/investigations", b"title=Authentication+review").geturl()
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
                self.assertTrue(urllib.request.urlopen(case + "/report.pdf").read().startswith(b"%PDF"))
                with closing(sqlite3.connect(db)) as conn:
                    self.assertEqual(conn.execute("SELECT original FROM evidence").fetchone()[0], sample)
                    flags = dict(conn.execute("SELECT source,alert FROM scores"))
                    self.assertEqual(flags, {"192.0.2.1": 0, "192.0.2.2": 1})
                self.assertIn(b"LANL +", upload((ROOT / "samples/lanl-auth.csv").read_bytes(), "public.csv"))
                if os.environ.get("EVIDRA_SCREENSHOT"):
                    subprocess.run([os.environ["EVIDRA_BROWSER"], "--headless", "--disable-gpu",
                                    "--no-first-run", "--user-data-dir=" + str(Path(folder)/"browser"),
                                    "--window-size=1280,1200", "--screenshot=" + os.environ["EVIDRA_SCREENSHOT"],
                                    case], timeout=45, check=True)
            finally:
                server.terminate()
                server.wait(timeout=15)


if __name__ == "__main__":
    unittest.main()


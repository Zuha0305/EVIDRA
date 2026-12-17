"""Exercise a disposable, loopback-only ForensiX instance with bounded traffic."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def verify():
    with TemporaryDirectory() as directory, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        url = f"http://127.0.0.1:{port}"
        server = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.app.main:app",
                                   "--host", "127.0.0.1", "--port", str(port), "--no-access-log"],
                                  cwd=ROOT, env=dict(os.environ, FORENSIX_DB=str(Path(directory)/"case.db")))
        try:
            for _ in range(100):
                try:
                    with urlopen(url + "/health", timeout=2):
                        break
                except URLError:
                    sleep(.2)
            with urlopen(url + "/investigations", b"title=Responsive+case") as response:
                case = response.geturl()
                assert response.headers["x-frame-options"] == "DENY"
            for request, expected in [
                (Request(case + "/notes", b"body=test", {"Origin":"https://outside.invalid"}), 403),
                (Request(case + "/notes", b"a" * (256*1024+1)), 413)
            ]:
                try:
                    urlopen(request).close()
                    raise AssertionError("Expected request rejection")
                except HTTPError as error:
                    assert error.code == expected
                    error.close()
            widths = []
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel="msedge")
                page = browser.new_page()
                page.goto(case)
                page.locator('input[type=file]').set_input_files(ROOT / "samples/auth-demo.csv")
                with page.expect_response(lambda response: response.url.endswith("/upload")) as upload:
                    page.get_by_text("Upload and analyze", exact=True).click()
                if upload.value.status != 303:
                    headers = upload.value.request.all_headers()
                    raise AssertionError((upload.value.status, case, {k: headers.get(k) for k in ("origin","host","sec-fetch-site","referer")}))
                page.get_by_text("auth-demo.csv", exact=False).first.wait_for()
                for width in [360, 768, 1366]:
                    page.set_viewport_size({"width": width, "height": 850})
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    assert page.get_by_text("Upload and analyze", exact=True).is_visible()
                    widths.append(width)
                    if width == 1366 and os.environ.get("FORENSIX_SCREENSHOT"):
                        page.screenshot(path=os.environ["FORENSIX_SCREENSHOT"])
                browser.close()

            def export_pdf(_):
                with urlopen(case + "/report.pdf", timeout=15) as response:
                    return response.read().startswith(b"%PDF")

            with ThreadPoolExecutor(max_workers=2) as pool:
                assert all(pool.map(export_pdf, range(2)))

            def read_case(_):
                start = monotonic()
                try:
                    with urlopen(case, timeout=15) as response:
                        response.read()
                        return response.status, monotonic()-start
                except HTTPError as error:
                    assert error.headers.get("Retry-After")
                    error.close()
                    return error.code, monotonic()-start

            with ThreadPoolExecutor(max_workers=4) as pool:
                regular = list(pool.map(read_case, range(24)))
            assert all(code == 200 for code, _ in regular)
            with ThreadPoolExecutor(max_workers=12) as pool:
                results = list(pool.map(read_case, range(240)))
            counts = Counter(code for code, _ in results)
            assert counts[200] and counts[429] and set(counts) <= {200, 429, 503}, counts
            elapsed = sorted(t for code, t in results if code == 200)
            sleep(1)
            assert urlopen(url + "/health", timeout=5).status == 200
            return dict(normal_requests=24, normal_clients=4, normal_successes=24, concurrent_exports=2,
                        requests=240, clients=12, statuses=dict(counts),
                        successful_p95_ms=round(elapsed[math.ceil(.95*len(elapsed))-1]*1000, 1),
                        viewport_widths=widths, recovered=True)
        finally:
            server.terminate()
            server.wait(timeout=15)


if __name__ == "__main__":
    result = verify()
    print(result)
    (ROOT / "submission/capacity.json").write_text(json.dumps(result, indent=2))


import os,sys,tempfile,time,subprocess,socket
from pathlib import Path
from playwright.sync_api import sync_playwright

# Exercise the real CLI and JSON parser without needing a private RAM capture.
from backend.app import memory
from unittest.mock import patch
with patch.dict(memory.PLUGINS, {"frameworkinfo":"CLI self-test"}):
    assert memory.analyze(Path("samples/ntfs_file.csv").resolve(),"frameworkinfo",False)[0]["Data"]
with tempfile.TemporaryDirectory() as temp, sync_playwright() as pw:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    root=Path(temp)
    (root/"invalid.mem").write_bytes(bytes(65536))
    url=f"http://127.0.0.1:{port}/investigations"
    server=subprocess.Popen([sys.executable,"-m","uvicorn","backend.app.main:app","--port",str(port),"--log-level","error"],
        env=dict(os.environ,FORENSIX_DB=str(root/"test.sqlite"),FORENSIX_MEMORY_DIR=temp))
    try:
        browser=pw.chromium.launch(channel="chrome",headless=True)
        p=browser.new_page()
        for _ in range(60):
            try:
                if p.request.get(url).ok:break
            except Exception:time.sleep(.5)
        assert p.request.post(url,form={"title":"Test "+"LongTitle"*8}).ok
        case=url+"/1"
        assert p.request.post(case+"/upload",multipart={"file":{"name":"test.csv","mimeType":"text/csv","buffer":Path("samples/ntfs_file.csv").read_bytes()}}).ok
        assert p.request.post(case+"/memory",form={"name":"../invalid.mem","plugin":"windows.info"}).status==422
        assert p.request.post(case+"/memory",form={"name":"invalid.mem","plugin":"windows.info"}).ok
        failures=[]
        for suffix in ["","?view=analysis","/1","/1/sequence","/1/images","/1/memory","/1/ntfs/1"]:
            assert p.goto(url+suffix).ok
            for width in [320,375,430,768,1024,1100,1366,1920]:
                p.set_viewport_size({"width":width,"height":820})
                issue=p.evaluate("""() => [document.documentElement.scrollWidth-innerWidth,...[...document.querySelectorAll('aside,main,.content,header,.stats,.grid,.headline,form,article')].filter(e=>e.scrollWidth>e.clientWidth+3).map(e=>e.className||e.tagName)]""")
                if issue!=[0]:failures.append((suffix,width,issue))
        print('Layout issues', failures[:20])
        for _ in range(45):
            p.goto(case+"/memory")
            if p.locator('[role=status]').first.inner_text().startswith('Failed'):break
            time.sleep(1)
        assert "Check the Windows capture format" in p.locator("body").inner_text()
        assert p.request.get(case+"/memory?job=1&download=true").status==404
        print("Invalid capture rejected, failed report blocked")
        assert not failures
    finally:
        server.terminate()
        server.wait()

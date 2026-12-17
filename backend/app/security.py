"""Resource controls for the single-worker, loopback deployment."""
import asyncio
import math
import re
from time import monotonic

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse


class ResourceControls:
    def __init__(self, app):
        self.app = app
        self.buckets = {}
        self.active = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        path = scope["path"]
        write = scope["method"] not in {"GET", "HEAD", "OPTIONS"}
        expensive = path.endswith(("/upload", "/report.pdf", "/analysis", "/score")) or path.startswith("/web/")
        category, capacity = ("analysis", 12) if expensive else ("write", 30) if write else ("read", 180)

        async def secure(message):
            if message["type"] == "http.response.start":
                out = MutableHeaders(scope=message)
                out["X-Content-Type-Options"] = "nosniff"
                out["X-Frame-Options"] = "DENY"
                out["Referrer-Policy"] = "same-origin"
                out["Cache-Control"] = "no-store"
                out["Content-Security-Policy"] = "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            await send(message)

        async def reject(status, detail, retry=None):
            extra = {"Retry-After": str(retry)} if retry else {}
            await JSONResponse({"detail": detail}, status, headers=extra)(scope, receive, secure)

        origin = headers.get("origin")
        expected = scope["scheme"] + "://" + headers.get("host", "")
        if write and (headers.get("sec-fetch-site") == "cross-site" or
                      (origin and origin not in {expected, "http://localhost:5173", "http://127.0.0.1:5173"})):
            return await reject(403, "Cross-site write blocked")
        # All clients share this workstation's budget, including clients behind a proxy.
        now = monotonic()
        tokens, last = self.buckets.get(category, (capacity, now))
        tokens = min(capacity, tokens + (now-last)*capacity/60)
        if tokens < 1:
            return await reject(429, "Request rate exceeded", math.ceil((1-tokens)*60/capacity))
        self.buckets[category] = (tokens-1, now)
        if self.active >= 8:
            return await reject(503, "Server busy", 1)
        self.active += 1
        try:
            if write:
                limit = 10*1024*1024 + 65536 if path.endswith("/upload") else 256*1024
                length = headers.get("content-length")
                # Let Starlette spool large multipart files instead of buffering the image in RAM.
                if (re.fullmatch(r"/investigations/[0-9]+/upload",path) and length
                        and length.isdecimal() and len(length)<=12 and int(length)>limit
                        and headers.get("content-type","").lower().startswith("multipart/form-data")):
                    if int(length)>512*1024*1024+65536:
                        return await reject(413,"Use Disk images for local images larger than 512 MiB")
                    remaining = int(length)
                    async def bounded_receive():
                        nonlocal remaining
                        try:
                            async with asyncio.timeout(60):
                                part = await receive()
                        except TimeoutError:
                            return {"type":"http.disconnect"}
                        remaining -= len(part.get("body",b""))
                        if remaining < 0:
                            return {"type":"http.disconnect"}
                        return part
                    return await self.app(scope,bounded_receive,secure)
                if length and (not length.isdecimal() or len(length) > 12 or int(length) > limit):
                    return await reject(413, "Request exceeds size limit")
                data = bytearray()
                try:
                    async with asyncio.timeout(30):
                        while True:
                            message = await receive()
                            if message["type"] == "http.disconnect":
                                return
                            chunk = message.get("body", b"")
                            if len(data) + len(chunk) > limit:
                                return await reject(413, "Request exceeds size limit")
                            data.extend(chunk)
                            if not message.get("more_body"):
                                break
                except TimeoutError:
                    return await reject(408, "Upload timed out")
                payload = bytes(data)
                del data
                delivered = False

                async def replay():
                    nonlocal delivered
                    if delivered:
                        return await receive()
                    delivered = True
                    return {"type": "http.request", "body": payload}

                return await self.app(scope, replay, secure)
            await self.app(scope, receive, secure)
        finally:
            self.active -= 1


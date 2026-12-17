"""On-demand local review. No evidence contents or path strings leave the app."""
import json
from http.client import HTTPConnection, HTTPException

MODEL = "qwen3:4b"


def generate(stats, rows):
    data = dict(total=stats["n"], flagged=stats["flags"], top=[])
    for row in rows:
        data["top"].append(dict(id=row["id"], time=row["stamp"], bytes=row["size"],
                                activity=row["macb"], score=round(row["score"], 5),
                                flagged=bool(row["flag"])))
    checks = [
        "Compare these timestamps with the original MFT entry and journal, if available.",
        "Verify the file size and allocation state against the original MFT entry.",
        "Check the source paths and evidence hashes for duplicate observations."
    ]
    data["checks"] = checks
    payload = dict(model=MODEL, stream=False, think=False,
                   options=dict(temperature=0, num_predict=256, num_ctx=4096),
                   system=("Select one provided record ID to prioritize and one check verbatim. "
                           "Prefer duplicate checks for repeated identical metadata, size checks "
                           "for unusual byte counts, otherwise timestamp checks. IDs are arbitrary. "
                           "M=modified A=access C=metadata change B=creation."),
                   prompt=json.dumps(data))
    payload["messages"] = [dict(role="system",content=payload.pop("system")),
                           dict(role="user",content=payload.pop("prompt"))]
    payload["format"] = {"type":"object","properties":{
        "record":{"type":"integer","enum":[r["id"] for r in rows]},
        "check":{"type":"string","enum":checks}},"required":["record","check"]}
    client = HTTPConnection("127.0.0.1", 11434, timeout=60)
    try:
        client.request("POST", "/api/chat", json.dumps(payload), {"Content-Type":"application/json"})
        response = client.getresponse()
        if response.status != 200:
            raise ValueError
        result = json.loads(response.read(65536))
        choice = json.loads(result["message"]["content"])
        row = next((r for r in rows if r["id"] == choice["record"]), None)
        if not row or choice["check"] not in checks:
            raise ValueError
        return (f'{stats["flags"]} of {stats["n"]} observations flagged. '
                f'Qwen selected record #{row["id"]} from {len(rows)} candidates '
                f'({row["macb"]}, {row["stamp"] or "unknown time"}, '
                f'score {row["score"]:.4f}). Suggested check — {choice["check"]}')
    finally:
        client.close()
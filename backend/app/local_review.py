"""On-demand local review. No evidence contents or path strings leave the app."""
import json
from http.client import HTTPConnection, HTTPException

MODEL = "qwen3:4b"

CHECKS = [
    "Compare the recorded time with the file's entry in the Master File Table and the NTFS change journal.",
    "Check the original file record to confirm its size and whether it is still allocated.",
    "Compare paths and evidence hashes to see whether multiple records describe the same activity."
]


def describe(stats, row, check):
    flagged = stats["flags"]
    label = "Possibly suspicious" if flagged else "No unusual activity detected"
    overview = f'The scan flagged {flagged} of {stats["n"]} records for review.'
    if not flagged:
        overview += " Activity below the threshold can still be relevant."
    actions = {"M": "content modification", "A": "access", "C": "metadata change", "B": "creation"}
    activity = ", ".join(name for key, name in actions.items() if key in row["macb"])
    name = row["path"].replace("/", "\\").split("\\")[-1]
    when = f' at {row["stamp"]}' if row["stamp"] else " with no recorded time"
    detail = f'Record #{row["id"]} shows {activity or "file activity"} for {name}{when}.'
    if name.lower() in {"$usnjrnl", "$usnjrnl:$j"}:
        detail += " Windows updates this journal during routine file changes. This entry alone cannot identify which file changed."
        check = "Look for nearby change journal entries that identify the affected files. " + check
    elif flagged:
        detail += " The pattern is unusual compared with the training data. It does not establish malicious intent."
    return dict(label=label, overview=overview, detail=detail, check=check, selected=row["id"],
                review=f"{label}. {overview} {detail} {check}")


def generate(stats, rows):
    data = dict(total=stats["n"], flagged=stats["flags"], top=[])
    for row in rows:
        data["top"].append(dict(id=row["id"], time=row["stamp"], bytes=row["size"],
                                activity=row["macb"], score=round(row["score"], 5),
                                flagged=bool(row["flag"])))
    checks = CHECKS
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
        return describe(stats, row, choice["check"])
    finally:
        client.close()

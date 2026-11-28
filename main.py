import difflib
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .fixer import fix_dockerfile
from .parser import parse_dockerfile
from .rules import run_rules
from .scoring import grade, score

BASE = Path(__file__).resolve().parent.parent
MAX_BYTES = 1_000_000

app = FastAPI(title="ConfigGuard", description="Dockerfile security analyzer")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


class AnalyzeIn(BaseModel):
    content: str


def side_by_side(a, b):
    rows = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b).get_opcodes():
        if tag == "equal":
            rows += [{"kind": "same", "old": a[i1 + k], "new": b[j1 + k]} for k in range(i2 - i1)]
            continue
        for k in range(max(i2 - i1, j2 - j1)):
            o = a[i1 + k] if i1 + k < i2 else None
            n = b[j1 + k] if j1 + k < j2 else None
            kind = "changed" if o is not None and n is not None else "removed" if o is not None else "added"
            rows.append({"kind": kind, "old": o, "new": n})
    return rows


@app.get("/")
def index():
    return FileResponse(BASE / "static" / "index.html")


@app.get("/api/sample")
def sample():
    return {"content": (BASE / "samples" / "insecure.Dockerfile").read_text()}


@app.post("/api/analyze")
def analyze(body: AnalyzeIn):
    text = body.content
    if len(text.encode()) > MAX_BYTES:
        raise HTTPException(413, "File is larger than 1 MB.")
    ins = parse_dockerfile(text)
    if not any(x["cmd"] == "FROM" for x in ins):
        raise HTTPException(422, "This does not look like a Dockerfile: no FROM instruction found.")

    findings = run_rules(ins)
    fixed = fix_dockerfile(text)
    remaining = run_rules(parse_dockerfile(fixed))
    s_before, s_after = score(findings), score(remaining)
    return {
        "findings": findings,
        "score": s_before, "grade": grade(s_before),
        "fixed_content": fixed,
        "remaining": remaining,
        "fixed_score": s_after, "fixed_grade": grade(s_after),
        "diff": side_by_side(text.splitlines(), fixed.splitlines()),
    }

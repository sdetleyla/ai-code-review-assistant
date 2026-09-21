"""Dashboard backend. Run: uvicorn dashboard_api:app --reload --port 8000"""
from collections import defaultdict
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy import select

from db import SessionLocal
from evaluate_baseline import RULE_TO_CATEGORY, test_name_from_path
from models import Finding, GroundTruth, Triage

REPO_ROOT = Path("../data/targets/BenchmarkJava")
STATIC = Path(__file__).parent / "static"

app = FastAPI(title="AI Code Review Assistant")


def load_everything(session):
    truth = {g.test_name: g for g in session.scalars(select(GroundTruth))}
    findings = list(session.scalars(select(Finding)))
    triages = defaultdict(dict)
    for t in session.scalars(select(Triage)):
        triages[t.finding_id][t.run_label] = t
    return truth, findings, triages


def finding_row(f, truth, triages, run_label):
    name = test_name_from_path(f.file_path)
    g = truth.get(name) if name else None
    category = RULE_TO_CATEGORY.get(f.rule_short)
    t = triages.get(f.id, {}).get(run_label) if run_label else None
    if g is None:
        truth_label = "n/a"
    elif category != g.category:
        truth_label = "other"
    else:
        truth_label = "real" if g.is_real_vulnerability else "decoy"
    return {
        "id": f.id,
        "test": name or f.file_path.split("/")[-1],
        "file": f.file_path,
        "line": f.start_line,
        "rule": f.rule_short,
        "category": category or "unmapped",
        "severity": f.severity,
        "truth": truth_label,
        "verdict": t.verdict if t else None,
        "confidence": round(t.confidence, 2) if t else None,
    }


@app.get("/")
def index():
    return FileResponse(STATIC / "dashboard.html")


@app.get("/api/summary")
def summary():
    s = SessionLocal()
    try:
        truth, findings, triages = load_everything(s)
        detected = defaultdict(set)
        for f in findings:
            name = test_name_from_path(f.file_path)
            cat = RULE_TO_CATEGORY.get(f.rule_short)
            if name and cat:
                detected[name].add(cat)

        tp = fp = fn = tn = 0
        per_cat = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
        for name, g in truth.items():
            hit = g.category in detected.get(name, set())
            key = ("tp" if g.is_real_vulnerability else "fp") if hit else \
                  ("fn" if g.is_real_vulnerability else "tn")
            per_cat[g.category][key] += 1
            if key == "tp": tp += 1
            elif key == "fp": fp += 1
            elif key == "fn": fn += 1
            else: tn += 1

        def pr(t, f_, n):
            p = t / (t + f_) if t + f_ else 0.0
            r = t / (t + n) if t + n else 0.0
            f1 = 2 * p * r / (p + r) if p + r else 0.0
            return round(p, 3), round(r, 3), round(f1, 3)

        p, r, f1 = pr(tp, fp, fn)
        cats = []
        for c, v in sorted(per_cat.items(), key=lambda kv: -sum(kv[1].values())):
            cp, cr, _ = pr(v["tp"], v["fp"], v["fn"])
            cats.append({"category": c, **v, "precision": cp, "recall": cr})

        runs = sorted({lbl for d in triages.values() for lbl in d})
        return {
            "findings": len(findings),
            "labelled_cases": len(truth),
            "real_cases": sum(g.is_real_vulnerability for g in truth.values()),
            "baseline": {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                         "precision": p, "recall": r, "f1": f1},
            "categories": cats,
            "runs": runs,
            "triaged": sum(len(d) for d in triages.values()),
        }
    finally:
        s.close()


@app.get("/api/run/{run_label}")
def run_stats(run_label: str):
    s = SessionLocal()
    try:
        truth, findings, triages = load_everything(s)
        by_id = {f.id: f for f in findings}
        caught = lost = kept_real = missed = 0
        for fid, runs in triages.items():
            t = runs.get(run_label)
            if t is None:
                continue
            row = finding_row(by_id[fid], truth, triages, run_label)
            if row["truth"] not in ("real", "decoy"):
                continue
            said_real = t.verdict == "real"
            if row["truth"] == "decoy":
                caught += not said_real
                missed += said_real
            else:
                kept_real += said_real
                lost += not said_real
        return {"run": run_label, "decoys_caught": caught, "decoys_missed": missed,
                "real_kept": kept_real, "real_lost": lost,
                "total": caught + missed + kept_real + lost}
    finally:
        s.close()


@app.get("/api/findings")
def list_findings(category: str | None = None, truth: str | None = None,
                  verdict: str | None = None, run: str | None = None,
                  limit: int = Query(100, le=500), offset: int = 0):
    s = SessionLocal()
    try:
        gt, findings, triages = load_everything(s)
        rows = [finding_row(f, gt, triages, run) for f in findings]
        if category:
            rows = [r for r in rows if r["category"] == category]
        if truth:
            rows = [r for r in rows if r["truth"] == truth]
        if verdict:
            rows = [r for r in rows if (r["verdict"] or "none") == verdict]
        return {"total": len(rows), "rows": rows[offset: offset + limit]}
    finally:
        s.close()


@app.get("/api/finding/{finding_id}")
def finding_detail(finding_id: int, run: str | None = None):
    s = SessionLocal()
    try:
        f = s.get(Finding, finding_id)
        if f is None:
            raise HTTPException(404, "finding not found")
        gt, _, triages = load_everything(s)
        row = finding_row(f, gt, triages, run)
        try:
            src = (REPO_ROOT / f.file_path).read_text(errors="replace").splitlines()
        except OSError:
            src = []
        lo = max(0, f.start_line - 15)
        hi = min(len(src), f.start_line + 8)
        code = [{"n": i + 1, "text": src[i], "hit": i + 1 == f.start_line}
                for i in range(lo, hi)]
        all_runs = [{"run": lbl, "verdict": t.verdict, "confidence": round(t.confidence, 2),
                     "reason": t.explanation, "model": t.model}
                    for lbl, t in triages.get(f.id, {}).items()]
        return {**row, "message": f.message, "code": code, "triages": all_runs}
    finally:
        s.close()

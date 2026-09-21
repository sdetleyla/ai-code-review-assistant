"""Ask a local model whether each Semgrep finding is a real bug."""
import argparse
import json
import re
import time
import urllib.request
from pathlib import Path

from sqlalchemy import select

from db import SessionLocal
from models import Finding, Triage

OLLAMA_URL = "http://localhost:11434/api/generate"
REPO_ROOT = Path("../data/targets/BenchmarkJava")

INJECTION_RULES = {
    "tainted-sql-from-http-request",
    "httpservlet-path-traversal",
    "tainted-cmd-from-http-request",
    "tainted-ldapi-from-http-request",
    "tainted-xpath-from-http-request",
    "no-direct-response-writer",
}

PROMPT = """You are a security code reviewer. A static analysis tool \
reported a possible vulnerability. Decide whether it is real.

RULE: {rule}
MESSAGE: {message}
FILE: {path}
LINE: {line}

CODE (the reported line is marked >>>):
{code}

A finding is REAL if untrusted input can reach the dangerous operation.
A finding is FALSE if the value is a constant, is validated, or cannot
be controlled by a user.

Answer with JSON only, no other text:
{{"verdict": "real" or "false", "confidence": 0.0 to 1.0, "reason": "one short sentence"}}"""


def read_context(file_path, line, before=12, after=8):
    full = REPO_ROOT / file_path
    try:
        lines = full.read_text(errors="replace").splitlines()
    except OSError:
        return "(source file not available)"
    start = max(0, line - before - 1)
    end = min(len(lines), line + after)
    out = []
    for i in range(start, end):
        marker = ">>>" if i + 1 == line else "   "
        out.append(f"{marker} {i + 1:>4} | {lines[i]}")
    return "\n".join(out)


def ask_model(prompt, model, timeout=180):
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0, "num_predict": 200},
    }).encode()
    req = urllib.request.Request(
        OLLAMA_URL, data=payload, headers={"Content-Type": "application/json"}
    )
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read())
    latency = int((time.time() - t0) * 1000)
    return parse_answer(body.get("response", "")), latency


def parse_answer(text):
    text = text.strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if not m:
            return {"verdict": "unsure", "confidence": 0.0,
                    "reason": "model did not return JSON"}
        try:
            data = json.loads(m.group(0))
        except json.JSONDecodeError:
            return {"verdict": "unsure", "confidence": 0.0,
                    "reason": "model returned malformed JSON"}
    verdict = str(data.get("verdict", "unsure")).lower().strip()
    if verdict not in ("real", "false", "unsure"):
        verdict = "unsure"
    try:
        confidence = float(data.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0
    confidence = max(0.0, min(1.0, confidence))
    return {
        "verdict": verdict,
        "confidence": confidence,
        "reason": str(data.get("reason", ""))[:500],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen2.5-coder:3b")
    ap.add_argument("--run-label", default="test")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    session = SessionLocal()
    done = {
        t.finding_id
        for t in session.scalars(
            select(Triage).where(Triage.run_label == args.run_label)
        )
    }
    findings = [
        f for f in session.scalars(select(Finding))
        if f.rule_short in INJECTION_RULES and f.id not in done
    ]
    if args.limit:
        findings = findings[: args.limit]

    print(f"model      {args.model}")
    print(f"run label  {args.run_label}")
    print(f"to triage  {len(findings)} findings ({len(done)} already done)")
    print()

    counts = {"real": 0, "false": 0, "unsure": 0}
    total_ms = 0

    for i, f in enumerate(findings, 1):
        code = read_context(f.file_path, f.start_line)
        prompt = PROMPT.format(
            rule=f.rule_short,
            message=f.message[:300],
            path=f.file_path,
            line=f.start_line,
            code=code,
        )
        try:
            answer, ms = ask_model(prompt, args.model)
        except Exception as exc:
            print(f"  [{i}] finding {f.id}: request failed - {exc}")
            continue

        total_ms += ms
        counts[answer["verdict"]] += 1

        session.add(Triage(
            finding_id=f.id,
            run_label=args.run_label,
            verdict=answer["verdict"],
            confidence=answer["confidence"],
            explanation=answer["reason"],
            model=args.model,
            context_lines=20,
            latency_ms=ms,
        ))
        session.commit()

        print(f"[{i}/{len(findings)}] {f.rule_short[:28]:<28} "
              f"{answer['verdict']:<6} {answer['confidence']:.2f}  {ms:>5}ms")
        if i % 25 == 0:
            print(f"    ... {i} done, avg {total_ms / i / 1000:.1f}s each")

    print()
    print(f"real {counts['real']}   false {counts['false']}   unsure {counts['unsure']}")
    if findings:
        print(f"average {total_ms / len(findings) / 1000:.1f}s per finding")
    session.close()


if __name__ == "__main__":
    main()

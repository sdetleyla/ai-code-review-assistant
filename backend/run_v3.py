"""Balanced run: equal numbers of real bugs and decoys, prompt v3."""
import random, re, sys
from sqlalchemy import select
from db import SessionLocal
from models import Finding, GroundTruth, Triage
import prompts, triage

N = int(sys.argv[1]) if len(sys.argv) > 1 else 5
MODEL = "qwen2.5-coder:7b"
LABEL = "v3-7b"
CAT = {"tainted-sql-from-http-request": "sqli", "httpservlet-path-traversal": "pathtraver",
       "tainted-cmd-from-http-request": "cmdi", "tainted-ldapi-from-http-request": "ldapi",
       "tainted-xpath-from-http-request": "xpathi", "no-direct-response-writer": "xss"}
T = re.compile(r"(BenchmarkTest\d+)")

s = SessionLocal()
truth = {g.test_name: g for g in s.scalars(select(GroundTruth))}
real, decoy = [], []
for f in s.scalars(select(Finding)):
    m = T.search(f.file_path)
    g = truth.get(m.group(1)) if m else None
    if g and g.category == CAT.get(f.rule_short):
        (real if g.is_real_vulnerability else decoy).append(f)

random.seed(42)
picked = random.sample(real, min(N, len(real))) + random.sample(decoy, min(N, len(decoy)))
random.shuffle(picked)
print(f"{len(real)} real, {len(decoy)} decoy available; testing {len(picked)}\n")

caught = lost = 0
for i, f in enumerate(picked, 1):
    is_real = truth[T.search(f.file_path).group(1)].is_real_vulnerability
    try:
        a, ms = triage.ask_model(prompts.build(f, "v3"), MODEL)
    except Exception as e:
        print(i, "failed", e); continue
    said = a["verdict"] == "real"
    if not is_real and not said: caught += 1
    if is_real and not said: lost += 1
    tag = "ok" if said == is_real else ("LOST REAL BUG" if is_real else "missed decoy")
    print(f"{i:>3} {'real' if is_real else 'decoy':<6} {a['verdict']:<6} {a['confidence']:.2f} {ms//1000:>4}s  {tag}")
    if not s.scalars(select(Triage).where(Triage.finding_id == f.id, Triage.run_label == LABEL)).first():
        s.add(Triage(finding_id=f.id, run_label=LABEL, verdict=a["verdict"],
                     confidence=a["confidence"], explanation=a["reason"],
                     model=MODEL, context_lines=0, latency_ms=ms)); s.commit()

nd = sum(1 for f in picked if not truth[T.search(f.file_path).group(1)].is_real_vulnerability)
print(f"\ndecoys caught   {caught}/{nd}")
print(f"real bugs lost  {lost}/{len(picked)-nd}")

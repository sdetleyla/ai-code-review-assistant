"""Score one triage run against the answer key."""
import re, sys
from collections import defaultdict
from sqlalchemy import select
from db import SessionLocal
from models import Finding, GroundTruth, Triage

LABEL = sys.argv[1] if len(sys.argv) > 1 else "v3-7b"
CAT = {"tainted-sql-from-http-request": "sqli", "httpservlet-path-traversal": "pathtraver",
       "tainted-cmd-from-http-request": "cmdi", "tainted-ldapi-from-http-request": "ldapi",
       "tainted-xpath-from-http-request": "xpathi", "no-direct-response-writer": "xss"}
T = re.compile(r"(BenchmarkTest\d+)")

s = SessionLocal()
truth = {g.test_name: g for g in s.scalars(select(GroundTruth))}
finds = {f.id: f for f in s.scalars(select(Finding))}

rows = []
for t in s.scalars(select(Triage).where(Triage.run_label == LABEL)):
    f = finds.get(t.finding_id)
    m = T.search(f.file_path) if f else None
    g = truth.get(m.group(1)) if m else None
    if g and g.category == CAT.get(f.rule_short):
        rows.append((g.category, g.is_real_vulnerability, t.verdict == "real"))

if not rows:
    print(f"no matched findings for run '{LABEL}'"); raise SystemExit
n_real = sum(r for _, r, _ in rows)
n_dec = len(rows) - n_real
kept_real = sum(1 for _, r, k in rows if r and k)
kept_dec = sum(1 for _, r, k in rows if not r and k)
lost = n_real - kept_real
caught = n_dec - kept_dec

def pr(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)

bp, br, bf = pr(n_real, n_dec, 0)
ap, ar, af = pr(kept_real, kept_dec, lost)
print(f"run: {LABEL}   sample: {len(rows)} findings ({n_real} real, {n_dec} decoy)\n")
print(f"{'':<22}{'precision':>10}{'recall':>9}{'F1':>7}{'shown':>8}")
print(f"{'Semgrep alone':<22}{bp:>10.3f}{br:>9.3f}{bf:>7.3f}{len(rows):>8}")
print(f"{'Semgrep + AI triage':<22}{ap:>10.3f}{ar:>9.3f}{af:>7.3f}{kept_real+kept_dec:>8}")
print()
print(f"false alarms removed   {caught:>4} of {n_dec}")
print(f"real bugs hidden       {lost:>4} of {n_real}   <- the cost")
print()
print(f"{'category':<14}{'real':>6}{'decoy':>7}{'caught':>8}{'lost':>6}")
per = defaultdict(lambda: [0, 0, 0, 0])
for c, r, k in rows:
    per[c][0] += r
    per[c][1] += not r
    per[c][2] += (not r) and (not k)
    per[c][3] += r and (not k)
for c in sorted(per, key=lambda x: -sum(per[x][:2])):
    a, b, cc, d = per[c]
    print(f"{c:<14}{a:>6}{b:>7}{cc:>8}{d:>6}")
s.close()

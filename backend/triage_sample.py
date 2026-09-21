"""Balanced test: triage an even mix of real bugs and safe decoys."""
import argparse
import random
import re

from sqlalchemy import select

from db import SessionLocal
from models import Finding, GroundTruth, Triage
import triage

TEST = re.compile(r"(BenchmarkTest\d+)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--model", default="qwen2.5-coder:3b")
    ap.add_argument("--run-label", default="balanced-test")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    session = SessionLocal()
    truth = {g.test_name: g for g in session.scalars(select(GroundTruth))}

    real, decoy = [], []
    for f in session.scalars(select(Finding)):
        if f.rule_short not in triage.INJECTION_RULES:
            continue
        m = TEST.search(f.file_path)
        g = truth.get(m.group(1)) if m else None
        if g is None:
            continue
        (real if g.is_real_vulnerability else decoy).append(f)

    random.seed(args.seed)
    picked = random.sample(real, min(args.n, len(real))) + \
             random.sample(decoy, min(args.n, len(decoy)))
    random.shuffle(picked)

    print(f"{len(real)} findings on real bugs, {len(decoy)} on safe decoys")
    print(f"testing {len(picked)}: {args.n} of each, shuffled\n")
    print(f"{'#':>3}  {'truth':<6} {'model':<6} {'conf':>4}  result")

    right = decoys_caught = reals_lost = n_real = n_decoy = 0

    for i, f in enumerate(picked, 1):
        name = TEST.search(f.file_path).group(1)
        is_real = truth[name].is_real_vulnerability
        n_real += is_real
        n_decoy += not is_real

        prompt = triage.PROMPT.format(
            rule=f.rule_short, message=f.message[:300],
            path=f.file_path, line=f.start_line,
            code=triage.read_context(f.file_path, f.start_line),
        )
        try:
            ans, ms = triage.ask_model(prompt, args.model)
        except Exception as exc:
            print(f"{i:>3}  request failed: {exc}")
            continue

        said_real = ans["verdict"] == "real"
        correct = said_real == is_real
        right += correct
        if not is_real and not said_real:
            decoys_caught += 1
        if is_real and not said_real:
            reals_lost += 1

        tag = "ok" if correct else ("LOST REAL BUG" if is_real else "missed decoy")
        print(f"{i:>3}  {'real' if is_real else 'decoy':<6} "
              f"{ans['verdict']:<6} {ans['confidence']:>4.2f}  {tag}")

        existing = session.scalars(
            select(Triage).where(Triage.finding_id == f.id,
                                 Triage.run_label == args.run_label)
        ).first()
        if existing is None:
            session.add(Triage(
                finding_id=f.id, run_label=args.run_label,
                verdict=ans["verdict"], confidence=ans["confidence"],
                explanation=ans["reason"], model=args.model,
                context_lines=20, latency_ms=ms,
            ))
            session.commit()

    print()
    print(f"correct overall      {right}/{len(picked)}")
    print(f"decoys it caught     {decoys_caught}/{n_decoy}   <- false alarms removed")
    print(f"real bugs it lost    {reals_lost}/{n_real}   <- the dangerous number")
    session.close()


if __name__ == "__main__":
    main()

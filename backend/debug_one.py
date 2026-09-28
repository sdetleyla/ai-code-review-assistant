"""Show exactly what the model is asked, and exactly what it answers."""
import argparse
import json
import random
import re
import urllib.request

from sqlalchemy import select

from db import SessionLocal
from models import Finding, GroundTruth
import prompts
import triage

TEST = re.compile(r"(BenchmarkTest\d+)")

RULE_CAT = {
    "tainted-sql-from-http-request": "sqli",
    "httpservlet-path-traversal": "pathtraver",
    "tainted-cmd-from-http-request": "cmdi",
    "tainted-ldapi-from-http-request": "ldapi",
    "tainted-xpath-from-http-request": "xpathi",
    "no-direct-response-writer": "xss",
}


def raw_call(prompt, model):
    payload = json.dumps({
        "model": model, "prompt": prompt, "stream": False, "format": "json",
        "options": {"temperature": 0, "num_predict": 350},
    }).encode()
    req = urllib.request.Request(
        triage.OLLAMA_URL, data=payload, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.loads(resp.read()).get("response", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3)
    ap.add_argument("--model", default="qwen2.5-coder:3b")
    ap.add_argument("--show-prompt", action="store_true")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--prompt", choices=["v2","v3"], default="v3")
    args = ap.parse_args()

    session = SessionLocal()
    truth = {g.test_name: g for g in session.scalars(select(GroundTruth))}

    decoys = []
    for f in session.scalars(select(Finding)):
        if f.rule_short not in triage.INJECTION_RULES:
            continue
        m = TEST.search(f.file_path)
        g = truth.get(m.group(1)) if m else None
        if g and not g.is_real_vulnerability and g.category == RULE_CAT.get(f.rule_short):
            decoys.append(f)

    random.seed(args.seed)
    picked = random.sample(decoys, min(args.n, len(decoys)))
    print(f"{len(decoys)} decoy findings available; showing {len(picked)}\n")

    for f in picked:
        name = TEST.search(f.file_path).group(1)
        prompt = prompts.build(f, args.prompt)
        print("=" * 66)
        print(f"{name}  line {f.start_line}  rule {f.rule_short}")
        print('TRUTH: this is a DECOY - the model should answer "false"')
        print(f"prompt length: {len(prompt)} characters")
        if args.show_prompt:
            print("-" * 66)
            print(prompt)
        print("-" * 66)
        print("RAW MODEL ANSWER:")
        try:
            print(raw_call(prompt, args.model))
        except Exception as exc:
            print(f"request failed: {exc}")
        print()

    session.close()


if __name__ == "__main__":
    main()

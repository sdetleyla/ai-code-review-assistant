"""Score Semgrep alone against the OWASP Benchmark ground truth."""
import re
from collections import defaultdict

from sqlalchemy import select

from db import SessionLocal
from models import Finding, GroundTruth

RULE_TO_CATEGORY = {
    "tainted-sql-from-http-request": "sqli",
    "tainted-sql-string": "sqli",
    "httpservlet-path-traversal": "pathtraver",
    "tainted-file-from-http-request": "pathtraver",
    "tainted-cmd-from-http-request": "cmdi",
    "tainted-ldapi-from-http-request": "ldapi",
    "tainted-xpath-from-http-request": "xpathi",
    "des-is-deprecated": "crypto",
    "desede-is-deprecated": "crypto",
    "use-of-weak-crypto-algorithm": "crypto",
    "use-of-sha1": "hash",
    "use-of-md5": "hash",
    "weak-hashing-algorithm": "hash",
    "tainted-session-from-http-request": "trustbound",
    "cookie-missing-secure-flag": "securecookie",
    "cookie-missing-httponly": "securecookie",
    "no-direct-response-writer": "xss",
    "tainted-html-string": "xss",
    "unencoded-response-write": "xss",
    "use-of-weak-rng": "weakrand",
    "math-random-used": "weakrand",
}

TEST_NAME = re.compile(r"(BenchmarkTest\d+)")


def test_name_from_path(path):
    m = TEST_NAME.search(path)
    return m.group(1) if m else None


def main():
    session = SessionLocal()
    truth = {g.test_name: g for g in session.scalars(select(GroundTruth))}

    detected = defaultdict(set)
    unmapped = defaultdict(int)
    no_test_name = 0

    for f in session.scalars(select(Finding)):
        name = test_name_from_path(f.file_path)
        if not name:
            no_test_name += 1
            continue
        category = RULE_TO_CATEGORY.get(f.rule_short)
        if category is None:
            unmapped[f.rule_short] += 1
            continue
        detected[name].add(category)

    tp = fp = fn = tn = 0
    per_cat = defaultdict(lambda: [0, 0, 0, 0])

    for name, g in truth.items():
        was_detected = g.category in detected.get(name, set())
        cat = per_cat[g.category]
        if g.is_real_vulnerability and was_detected:
            tp += 1; cat[0] += 1
        elif not g.is_real_vulnerability and was_detected:
            fp += 1; cat[1] += 1
        elif g.is_real_vulnerability and not was_detected:
            fn += 1; cat[2] += 1
        else:
            tn += 1; cat[3] += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    print("=" * 58)
    print("SEMGREP ALONE - baseline, no AI")
    print("=" * 58)
    print(f"  true positives   {tp:>5}   real bug, we found it")
    print(f"  false positives  {fp:>5}   safe code, we flagged it")
    print(f"  false negatives  {fn:>5}   real bug, we missed it")
    print(f"  true negatives   {tn:>5}   safe code, left alone")
    print()
    print(f"  precision  {precision:.3f}")
    print(f"  recall     {recall:.3f}")
    print(f"  F1         {f1:.3f}")
    print()
    print(f"{'category':<16}{'TP':>6}{'FP':>6}{'FN':>6}{'TN':>6}  precision  recall")
    for cat in sorted(per_cat, key=lambda c: -sum(per_cat[c])):
        t, f_, n, tneg = per_cat[cat]
        p = t / (t + f_) if t + f_ else 0.0
        r = t / (t + n) if t + n else 0.0
        print(f"{cat:<16}{t:>6}{f_:>6}{n:>6}{tneg:>6}     {p:.3f}   {r:.3f}")

    if unmapped:
        print("\nrules with no category mapping:")
        for rule, n in sorted(unmapped.items(), key=lambda kv: -kv[1]):
            print(f"  {n:>5}  {rule}")
    if no_test_name:
        print(f"\n{no_test_name} findings were outside test files")

    session.close()


if __name__ == "__main__":
    main()

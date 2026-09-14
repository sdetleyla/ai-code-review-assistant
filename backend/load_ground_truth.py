"""Load OWASP Benchmark expected results into the database."""
import csv
import sys
from pathlib import Path

from sqlalchemy import func, Integer

from db import Base, SessionLocal, engine
from models import GroundTruth

CATEGORY_NAMES = {
    "pathtraver": "Path Traversal",
    "sqli": "SQL Injection",
    "cmdi": "Command Injection",
    "ldapi": "LDAP Injection",
    "xss": "Cross-Site Scripting",
    "xpathi": "XPath Injection",
    "crypto": "Weak Cryptography",
    "hash": "Weak Hashing",
    "securecookie": "Insecure Cookie",
    "trustbound": "Trust Boundary Violation",
    "weakrand": "Weak Randomness",
}


def load(csv_path):
    Base.metadata.create_all(engine)
    session = SessionLocal()

    existing = session.query(GroundTruth).count()
    if existing:
        print(f"ground_truth already has {existing} rows")
        session.close()
        return

    rows = 0
    real = 0
    with csv_path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = next(csv.reader([line]))
            if len(parts) < 4:
                continue
            name, category, is_real, cwe = (p.strip() for p in parts[:4])
            is_real_bool = is_real.lower() == "true"
            session.add(
                GroundTruth(
                    test_name=name,
                    category=category,
                    cwe=f"CWE-{cwe}",
                    is_real_vulnerability=is_real_bool,
                )
            )
            rows += 1
            real += is_real_bool

    session.commit()
    print(f"loaded {rows} labelled test cases")
    print(f"  real vulnerabilities : {real}")
    print(f"  safe decoys          : {rows - real}")

    print("\nby category:")
    q = (
        session.query(
            GroundTruth.category,
            func.count().label("total"),
            func.sum(func.cast(GroundTruth.is_real_vulnerability, Integer)).label("real"),
        )
        .group_by(GroundTruth.category)
        .order_by(func.count().desc())
    )
    for cat, total, r in q:
        label = CATEGORY_NAMES.get(cat, cat)
        print(f"  {label:<24} {r:>4} real / {total:>4} total")
    session.close()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    load(Path(sys.argv[1]))

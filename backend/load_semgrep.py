"""Load a Semgrep JSON report into the database.

Usage:
    python load_semgrep.py <report.json> <target_name> [ruleset]
"""
import json
import subprocess
import sys
from pathlib import Path

from db import Base, SessionLocal, engine
from models import Finding, Scan


def semgrep_version():
    try:
        out = subprocess.run(
            ["semgrep", "--version"], capture_output=True, text=True, timeout=30
        )
        return out.stdout.strip() or None
    except Exception:
        return None


def short_rule(check_id):
    return check_id.split(".")[-1][:120]


def extract_cwe(extra):
    cwe = (extra.get("metadata") or {}).get("cwe")
    if isinstance(cwe, list):
        cwe = cwe[0] if cwe else None
    return str(cwe)[:50] if cwe else None


def load(report_path, target_name, ruleset):
    data = json.loads(report_path.read_text())
    results = data.get("results", [])

    Base.metadata.create_all(engine)
    session = SessionLocal()

    scan = Scan(
        target_name=target_name,
        target_path=str(report_path.resolve()),
        tool="semgrep",
        tool_version=semgrep_version(),
        ruleset=ruleset,
        finding_count=len(results),
    )
    session.add(scan)
    session.flush()

    for r in results:
        extra = r.get("extra", {})
        session.add(
            Finding(
                scan_id=scan.id,
                tool="semgrep",
                rule_id=r.get("check_id", "")[:300],
                rule_short=short_rule(r.get("check_id", "")),
                severity=extra.get("severity", "UNKNOWN")[:20],
                cwe=extract_cwe(extra),
                file_path=r.get("path", "")[:500],
                start_line=r.get("start", {}).get("line", 0),
                end_line=r.get("end", {}).get("line", 0),
                message=extra.get("message", ""),
                code_snippet=extra.get("lines"),
            )
        )

    session.commit()
    print(f"scan id {scan.id}: loaded {len(results)} findings from {report_path.name}")
    session.close()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    load(Path(sys.argv[1]), sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)

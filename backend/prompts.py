"""Prompt versions, kept side by side so their results can be compared."""
from pathlib import Path

REPO_ROOT = Path("../data/targets/BenchmarkJava")

V2 = """You are reviewing Java code for a possible security problem.

A scanner flagged line {line} as a possible {kind}. Scanners are often
wrong, so do not trust it. Work it out yourself.

Trace the variable used on line {line}:
1. Where does its value come from?
2. Is it replaced, changed, or cleaned before line {line}?
3. Can a user still control the value when it reaches line {line}?

It is only REAL if user-controlled data actually reaches line {line}
unchanged. If the value is overwritten with a constant, taken from a
fixed list, or cleaned first, it is FALSE.

FULL FILE (line {line} is marked >>>):
{code}

Answer with JSON only:
{{"source": "where the value comes from",
  "changed_before_use": true or false,
  "user_controls_it": true or false,
  "verdict": "real" or "false",
  "confidence": 0.0 to 1.0,
  "reason": "one short sentence"}}"""

KIND = {
    "tainted-sql-from-http-request": "SQL injection",
    "httpservlet-path-traversal": "path traversal",
    "tainted-cmd-from-http-request": "command injection",
    "tainted-ldapi-from-http-request": "LDAP injection",
    "tainted-xpath-from-http-request": "XPath injection",
    "no-direct-response-writer": "cross-site scripting",
}


def read_whole_file(file_path, line):
    try:
        lines = (REPO_ROOT / file_path).read_text(errors="replace").splitlines()
    except OSError:
        return "(source file not available)"
    return "\n".join(
        f"{'>>>' if i + 1 == line else '   '} {i + 1:>4} | {text}"
        for i, text in enumerate(lines)
    )


def build_v2(finding):
    return V2.format(
        line=finding.start_line,
        kind=KIND.get(finding.rule_short, "security issue"),
        code=read_whole_file(finding.file_path, finding.start_line),
    )


V3 = """You are reviewing Java code for a possible security problem.

A scanner flagged line {line} as a possible {kind}. Scanners are often
wrong. Check it yourself.

IMPORTANT: the value on line {line} often comes from a helper method
defined lower down in the same file. You must read that method's body
and work out what it actually returns. Do not assume it returns the
user's input just because the input was passed into it.

Work through these in order:
1. Which variable is used on line {line}?
2. Where was that variable last assigned?
3. If it came from a method in this file, read that method. What value
   does it actually return? Follow list operations, index changes and
   reassignments carefully.
4. After all of that, can a user still control the value on line {line}?

REAL means user input genuinely arrives at line {line}.
FALSE means it does not - it was replaced by a constant, a fixed list
entry, or something else the user cannot control.

FULL FILE (line {line} is marked >>>):
{code}

Answer with JSON only:
{{"variable": "name of the variable on line {line}",
  "assigned_from": "where it was last assigned",
  "helper_returns": "what the helper method actually returns, or 'no helper'",
  "user_controls_it": true or false,
  "verdict": "real" or "false",
  "confidence": 0.0 to 1.0,
  "reason": "one short sentence"}}"""


def build_v3(finding):
    return V3.format(
        line=finding.start_line,
        kind=KIND.get(finding.rule_short, "security issue"),
        code=read_whole_file(finding.file_path, finding.start_line),
    )


BUILDERS = {"v2": build_v2, "v3": build_v3}


def build(finding, version="v3"):
    return BUILDERS[version](finding)

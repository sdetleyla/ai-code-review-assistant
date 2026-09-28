"""Balanced test: triage an even mix of real bugs and safe decoys."""
import argparse
import random
import re

from sqlalchemy import select

from db import SessionLocal
from models import Finding, GroundTruth, Triage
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


def build_prompt(f, version):
    if version == "v1":
        return triage.PROMPT.format(
            rule=f.rule_short, message=f.message[:300],
            path=f.file_path, line=f.start_line,
            code=triage.read_context(f.file_path, f.start_line),
        )
    return prompts.build(f, version)

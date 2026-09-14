"""Database tables."""
from datetime import datetime

from sqlalchemy import (
    Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db import Base


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    target_name: Mapped[str] = mapped_column(String(200))
    target_path: Mapped[str] = mapped_column(String(500))
    tool: Mapped[str] = mapped_column(String(50))
    tool_version: Mapped[str | None] = mapped_column(String(50))
    ruleset: Mapped[str | None] = mapped_column(String(200))
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)

    findings: Mapped[list["Finding"]] = relationship(back_populates="scan")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))

    tool: Mapped[str] = mapped_column(String(50))
    rule_id: Mapped[str] = mapped_column(String(300))
    rule_short: Mapped[str] = mapped_column(String(120))
    severity: Mapped[str] = mapped_column(String(20))
    cwe: Mapped[str | None] = mapped_column(String(50))

    file_path: Mapped[str] = mapped_column(String(500))
    start_line: Mapped[int] = mapped_column(Integer)
    end_line: Mapped[int] = mapped_column(Integer)

    message: Mapped[str] = mapped_column(Text)
    code_snippet: Mapped[str | None] = mapped_column(Text)

    scan: Mapped["Scan"] = relationship(back_populates="findings")
    triages: Mapped[list["Triage"]] = relationship(back_populates="finding")

    __table_args__ = (
        Index("ix_findings_file_line", "file_path", "start_line"),
        Index("ix_findings_rule", "rule_short"),
    )


class GroundTruth(Base):
    __tablename__ = "ground_truth"

    id: Mapped[int] = mapped_column(primary_key=True)
    test_name: Mapped[str] = mapped_column(String(200), unique=True)
    category: Mapped[str] = mapped_column(String(100))
    cwe: Mapped[str] = mapped_column(String(50))
    is_real_vulnerability: Mapped[bool] = mapped_column(Boolean)

    __table_args__ = (Index("ix_gt_test_name", "test_name"),)


class Triage(Base):
    __tablename__ = "triages"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    run_label: Mapped[str] = mapped_column(String(100))

    verdict: Mapped[str] = mapped_column(String(20))
    confidence: Mapped[float] = mapped_column(Float)
    explanation: Mapped[str] = mapped_column(Text)

    model: Mapped[str] = mapped_column(String(100))
    context_lines: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    finding: Mapped["Finding"] = relationship(back_populates="triages")

    __table_args__ = (
        UniqueConstraint("finding_id", "run_label", name="uq_triage_finding_run"),
    )

"""Read saved analysis and persist operator decisions separately."""

from enum import StrEnum

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.guardrails.masking import REDACTED
from app.guardrails.reviewer_text import sanitize_reviewer_text
from app.schemas.validation import Category

from .web_store import ReviewerFindingEventRow, ReviewerFindingRow, utc_now


class Verdict(StrEnum):
    UNREVIEWED = "unreviewed"
    VULNERABLE = "vulnerable"
    HEALTHY = "healthy"
    FALSE_POSITIVE = "false_positive"
    DEFERRED = "deferred"


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class FindingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    revision: int = Field(ge=0, le=2**31 - 1)
    verdict: Verdict
    severity: Severity | None = None
    policy: str = Field(default="", max_length=800)
    evidence: str = Field(default="", max_length=1000)
    notes: str = Field(default="", max_length=800)
    reason: str = Field(min_length=2, max_length=240)
    observations: tuple[int, ...] = Field(default=(), max_length=100)

    @field_validator("policy", "evidence", "notes", "reason")
    @classmethod
    def sanitize_text(cls, value: str) -> str:
        return sanitize_reviewer_text(value)

    @model_validator(mode="after")
    def validate_evidence(self):
        if not self.reason.replace(REDACTED, "").strip():
            raise ValueError("change reason required")
        if self.verdict in {Verdict.VULNERABLE, Verdict.HEALTHY}:
            if not (self.policy.replace(REDACTED, "").strip()
                    and self.evidence.replace(REDACTED, "").strip() and self.observations):
                raise ValueError("policy, evidence and observation required")
        if (self.verdict is Verdict.VULNERABLE) != (self.severity is not None):
            raise ValueError("severity is assigned only to confirmed findings")
        if len(set(self.observations)) != len(self.observations):
            raise ValueError("duplicate observations")
        return self


UNREVIEWED = {
    "verdict": Verdict.UNREVIEWED, "severity": None, "policy": "", "evidence": "", "notes": "", "observations": [],
}


def candidate_rows(scan: dict) -> list[dict]:
    result = scan.get("result") or {}
    inventory = {row["endpoint_ref"]: row for row in result.get("inventory", [])}
    rows = []
    for comparison in ((result.get("analysis") or {}).get("comparison") or {}).get("endpoints", []):
        endpoint = inventory.get(comparison["endpoint_ref"])
        if endpoint is None:
            continue
        for category in Category:
            baseline = [entry for entry in comparison.get("baseline", []) if entry["category"] == category]
            proposals = [entry for entry in comparison.get("model_reviews", []) if entry["proposal"]["category"] == category]
            if baseline or proposals:
                rows.append({
                    "endpoint_ref": endpoint["endpoint_ref"], "category": category.value,
                    "method": endpoint["method"], "path": endpoint["normalized_path"],
                    "observations": [{key: item.get(key) for key in ("number", "traffic_id", "status")}
                                     for item in endpoint["observations"]],
                    "baseline": baseline, "proposals": proposals,
                })
    return rows


def finding_key(scan_id, endpoint_ref, category):
    return str(scan_id), endpoint_ref, category


def sanitized_snapshot(data: dict) -> dict:
    # Historic rows may predate the writer's sanitization. Never change those rows on read.
    return data | {key: sanitize_reviewer_text(value) if isinstance(value, str) else ""
                   for key in ("policy", "evidence", "notes") if (value := data.get(key)) is not None}


def snapshot(row: ReviewerFindingRow | None) -> dict:
    return (sanitized_snapshot(row.decision) | {
        "revision": row.revision, "created_at": row.created_at, "updated_at": row.updated_at,
    }
            if row else UNREVIEWED | {"revision": 0, "created_at": None, "updated_at": None})


def review_rows(engine, scan: dict) -> list[dict]:
    with Session(engine) as session:
        decisions = {(row.endpoint_ref, row.category): snapshot(row) for row in session.scalars(
            select(ReviewerFindingRow).where(ReviewerFindingRow.scan_id == scan["id"]))}
    return [row | {"review": decisions.get((row["endpoint_ref"], row["category"]), snapshot(None))}
            for row in candidate_rows(scan)]


def checked_candidate(scan: dict, endpoint_ref: str, category: Category) -> dict:
    candidate = next((row for row in candidate_rows(scan)
                      if row["endpoint_ref"] == endpoint_ref and row["category"] == category), None)
    if candidate is None:
        raise HTTPException(404, "finding_not_found")
    return candidate


def save_review(engine, scan: dict, endpoint_ref: str, category: Category, update: FindingUpdate):
    candidate = checked_candidate(scan, endpoint_ref, category)
    if set(update.observations) - {row["number"] for row in candidate["observations"]}:
        raise HTTPException(422, "invalid_observation_reference")
    key = finding_key(scan["id"], endpoint_ref, category.value)
    decision = sanitized_snapshot(update.model_dump(mode="json", exclude={"revision", "reason"}))
    with Session(engine) as session:
        session.execute(text("BEGIN IMMEDIATE"))
        row = session.get(ReviewerFindingRow, key)
        before = snapshot(row)
        if update.revision != before["revision"]:
            raise HTTPException(409, "stale_finding_revision")
        now = utc_now()
        revision = before["revision"] + 1
        if row is None:
            row = ReviewerFindingRow(scan_id=key[0], endpoint_ref=key[1], category=key[2], created_at=now)
            session.add(row)
        row.revision, row.updated_at, row.decision = revision, now, decision
        after = snapshot(row)
        session.add(ReviewerFindingEventRow(scan_id=key[0], endpoint_ref=key[1], category=key[2],
                                           revision=revision, changed_at=now, reason=update.reason,
                                           before=before, after=after))
        session.commit()
    return after


def review_history(engine, scan: dict, endpoint_ref: str, category: Category):
    checked_candidate(scan, endpoint_ref, category)
    with Session(engine) as session:
        rows = session.scalars(select(ReviewerFindingEventRow).filter_by(
            scan_id=scan["id"], endpoint_ref=endpoint_ref, category=category.value,
        ).order_by(ReviewerFindingEventRow.revision.desc()))
        return [{"revision": row.revision, "changed_at": row.changed_at, "reason": sanitize_reviewer_text(row.reason),
                 "before": sanitized_snapshot(row.before), "after": sanitized_snapshot(row.after)} for row in rows]

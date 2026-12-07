"""Emit audit records with a fixed schema and no request metadata."""

import logging
from datetime import UTC, datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.schemas.security import Decision, PolicyResult, PolicyType, Reason

LOGGER = logging.getLogger("app.guardrails.audit")


class AuditEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    timestamp: datetime
    scan_id: UUID
    policy_type: PolicyType
    decision: Decision
    reason: Reason


def record_decision(scan_id: UUID, result: PolicyResult) -> AuditEvent:
    if not isinstance(scan_id, UUID):
        raise TypeError("scan_id must be a UUID")
    event = AuditEvent(
        timestamp=datetime.now(UTC),
        scan_id=scan_id,
        policy_type=result.policy_type,
        decision=result.decision,
        reason=result.reason,
    )
    LOGGER.info("%s", event.model_dump_json())
    return event

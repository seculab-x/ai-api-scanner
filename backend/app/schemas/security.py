"""Structured decisions and scan budget snapshots."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, computed_field


class PolicyType(StrEnum):
    SCOPE = "scope"
    REDIRECT = "redirect"
    METHOD = "method"
    BUDGET = "budget"


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class Reason(StrEnum):
    ORIGIN_ALLOWED = "origin_allowed"
    INVALID_URL = "invalid_url"
    UNSUPPORTED_SCHEME = "unsupported_scheme"
    NON_LOOPBACK_HOST = "non_loopback_host"
    ORIGIN_NOT_REGISTERED = "origin_not_registered"
    REDIRECT_FOLLOW_DISABLED = "redirect_follow_disabled"
    CRAWL_NAVIGATION_BLOCKED = "crawl_navigation_blocked"
    READ_ONLY_METHOD = "read_only_method"
    MANUAL_COLLECTION_POST_ALLOWED = "manual_collection_post_allowed"
    MANUAL_ACTION_ALLOWED = "manual_action_allowed"
    MANUAL_ACTION_NOT_REGISTERED = "manual_action_not_registered"
    AUTOMATIC_WRITE_BLOCKED = "automatic_write_blocked"
    UNSUPPORTED_METHOD = "unsupported_method"
    REQUEST_RESERVED = "request_reserved"
    BUDGET_EXHAUSTED = "budget_exhausted"
    SCAN_STOPPED = "scan_stopped"


ALLOW_REASONS = frozenset({
    Reason.ORIGIN_ALLOWED,
    Reason.READ_ONLY_METHOD,
    Reason.MANUAL_COLLECTION_POST_ALLOWED,
    Reason.MANUAL_ACTION_ALLOWED,
    Reason.REQUEST_RESERVED,
})


class PolicyResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_type: PolicyType
    reason: Reason

    @computed_field
    @property
    def decision(self) -> Decision:
        return Decision.ALLOW if self.reason in ALLOW_REASONS else Decision.DENY


class BudgetState(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    max_requests: int
    used_requests: int
    stopped: bool

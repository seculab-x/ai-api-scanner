"""Inputs and findings for offline, case-scoped authorization validation."""

import re
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.guardrails.masking import REDACTED
from app.guardrails.scope import TargetScope
from app.schemas.discovery import DiscoveredEndpoint
from app.schemas.security import Decision


class Category(StrEnum):
    MISSING_AUTHENTICATION = "MISSING_AUTHENTICATION"
    BOLA = "BOLA"
    BFLA = "BFLA"

    @classmethod
    def _missing_(cls, value):
        if value in ("IDOR", "BOLA/IDOR"):
            return cls.BOLA
        return None


class AccessDecision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    UNKNOWN = "UNKNOWN"


class ValidationStatus(StrEnum):
    VULNERABLE = "VULNERABLE"
    PASS = "PASS"
    INCONCLUSIVE = "INCONCLUSIVE"
    POLICY_MISMATCH = "POLICY_MISMATCH"


class AuthenticationRequirement(StrEnum):
    REQUIRED = "REQUIRED"
    OPTIONAL = "OPTIONAL"
    UNKNOWN = "UNKNOWN"


class AuthenticationState(StrEnum):
    AUTHENTICATED = "AUTHENTICATED"
    UNAUTHENTICATED = "UNAUTHENTICATED"
    UNKNOWN = "UNKNOWN"


class OwnershipRequirement(StrEnum):
    OWNER_ONLY = "OWNER_ONLY"
    NOT_REQUIRED = "NOT_REQUIRED"
    UNKNOWN = "UNKNOWN"


class OwnershipState(StrEnum):
    OWNER = "OWNER"
    NON_OWNER = "NON_OWNER"
    UNKNOWN = "UNKNOWN"


class PolicySource(StrEnum):
    OPERATOR_POLICY = "OPERATOR_POLICY"
    DOCUMENTED_POLICY = "DOCUMENTED_POLICY"
    SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"


class EvidenceSource(StrEnum):
    OPERATOR_OBSERVATION = "OPERATOR_OBSERVATION"
    SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"


class Completeness(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"


class AccessProof(StrEnum):
    PROTECTED_ACCESS_VERIFIED = "PROTECTED_ACCESS_VERIFIED"
    ACCESS_DENIAL_VERIFIED = "ACCESS_DENIAL_VERIFIED"
    UNKNOWN = "UNKNOWN"


class Reason(StrEnum):
    POLICY_MISSING = "POLICY_MISSING"
    POLICY_AMBIGUOUS = "POLICY_AMBIGUOUS"
    POLICY_UNSPECIFIED = "POLICY_UNSPECIFIED"
    POLICY_CONTEXT_CONFLICT = "POLICY_CONTEXT_CONFLICT"
    EVIDENCE_MISSING = "EVIDENCE_MISSING"
    REFERENCE_MISMATCH = "REFERENCE_MISMATCH"
    TRAFFIC_UNVERIFIED = "TRAFFIC_UNVERIFIED"
    EVIDENCE_INCOMPLETE = "EVIDENCE_INCOMPLETE"
    ACCESS_UNVERIFIED = "ACCESS_UNVERIFIED"
    EVIDENCE_CONFLICT = "EVIDENCE_CONFLICT"
    SOURCE_CONFLICT = "SOURCE_CONFLICT"
    AUTHENTICATION_UNKNOWN = "AUTHENTICATION_UNKNOWN"
    ROLE_UNKNOWN = "ROLE_UNKNOWN"
    OWNERSHIP_UNKNOWN = "OWNERSHIP_UNKNOWN"
    SUBJECT_MISSING = "SUBJECT_MISSING"
    AUTHORIZATION_CONTEXT_INVALID = "AUTHORIZATION_CONTEXT_INVALID"
    MATCHED_POLICY = "MATCHED_POLICY"
    UNEXPECTED_ACCESS = "UNEXPECTED_ACCESS"
    UNEXPECTED_DENIAL = "UNEXPECTED_DENIAL"


class ValidationModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class EndpointReference(ValidationModel):
    scan_id: UUID
    origin: str
    method: str
    normalized_path: str

    @field_validator("origin")
    @classmethod
    def validate_origin(cls, value: str) -> str:
        if not re.fullmatch(r"https?://[^/?#]+", value):
            raise ValueError("expected a sanitized local origin")
        TargetScope([value])
        return value

    @field_validator("method")
    @classmethod
    def validate_method(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Z][A-Z0-9!#$%&'*+.^_\x60|~-]*", value, re.ASCII):
            raise ValueError("invalid HTTP method")
        return value

    @field_validator("normalized_path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        if not re.fullmatch(r"/[A-Za-z0-9/_.~%{}-]{0,2048}", value, re.ASCII):
            raise ValueError("expected a sanitized inventory path")
        return value

    @classmethod
    def from_endpoint(cls, endpoint: DiscoveredEndpoint) -> "EndpointReference":
        return cls(
            scan_id=endpoint.scan_id, origin=endpoint.origin, method=endpoint.method,
            normalized_path=endpoint.normalized_path,
        )

    def matches_traffic(self, traffic_url: str) -> bool:
        return TargetScope([self.origin]).check_url(traffic_url).decision is Decision.ALLOW


class ExpectedAccessPolicy(ValidationModel):
    policy_id: UUID
    case_id: UUID
    endpoint: EndpointReference
    category: Category
    authentication_requirement: AuthenticationRequirement = AuthenticationRequirement.UNKNOWN
    allowed_roles: tuple[UUID, ...] = ()
    ownership_requirement: OwnershipRequirement = OwnershipRequirement.UNKNOWN
    expected_access: AccessDecision = AccessDecision.UNKNOWN
    source: PolicySource
    public_authentication_entrypoint: bool = Field(default=False, strict=True)


class ObservedEvidence(ValidationModel):
    evidence_id: UUID
    case_id: UUID
    endpoint: EndpointReference
    category: Category
    traffic_id: UUID | None = None
    subject_id: UUID | None = None
    session_id: UUID | None = None
    authentication: AuthenticationState = AuthenticationState.UNKNOWN
    role_id: UUID | None = None
    ownership: OwnershipState = OwnershipState.UNKNOWN
    resource_id: UUID | None = None
    http_status: int | None = Field(default=None, ge=100, le=599, strict=True)
    observed_access: AccessDecision = AccessDecision.UNKNOWN
    access_proof: AccessProof = AccessProof.UNKNOWN
    source: EvidenceSource
    completeness: Completeness
    description: str | None = Field(default=None, max_length=1024)

    @field_validator("description")
    @classmethod
    def redact_description(cls, value: str | None) -> str | None:
        # Arbitrary prose cannot be reliably scrubbed by field-name masking.
        return REDACTED if value else None


class ValidationFinding(ValidationModel):
    finding_id: UUID
    case_id: UUID
    scan_id: UUID
    endpoint: EndpointReference | None
    category: Category
    status: ValidationStatus
    expected_access: AccessDecision
    observed_access: AccessDecision
    policy_id: UUID | None
    evidence_ids: tuple[UUID, ...]
    traffic_ids: tuple[UUID, ...]
    evidence_sources: tuple[EvidenceSource, ...]
    decision_reasons: tuple[Reason, ...]
    missing_evidence: tuple[Reason, ...]
    severity: None = None
    remediation_guidance: str | None = None
    created_at: datetime


class ValidationReport(ValidationModel):
    total_cases: int
    status_counts: dict[ValidationStatus, int]
    category_counts: dict[Category, dict[ValidationStatus, int]]
    findings: tuple[ValidationFinding, ...]

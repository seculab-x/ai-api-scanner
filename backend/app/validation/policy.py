"""Check that the declared access policy applies to the observed case."""

from app.schemas.validation import (
    AccessDecision as Access,
    AuthenticationRequirement as AuthRule,
    AuthenticationState as Auth,
    Category,
    ExpectedAccessPolicy,
    ObservedEvidence,
    OwnershipRequirement as OwnershipRule,
    OwnershipState as Ownership,
    Reason,
)


def check_policy(policy: ExpectedAccessPolicy, evidence: ObservedEvidence) -> Reason | None:
    if (policy.expected_access is Access.UNKNOWN or policy.authentication_requirement is AuthRule.UNKNOWN
            or policy.ownership_requirement is OwnershipRule.UNKNOWN):
        return Reason.POLICY_UNSPECIFIED
    if evidence.authentication is Auth.UNKNOWN:
        return Reason.AUTHENTICATION_UNKNOWN

    if policy.category is Category.MISSING_AUTHENTICATION:
        if policy.authentication_requirement is not AuthRule.REQUIRED:
            return Reason.POLICY_UNSPECIFIED
        if evidence.authentication is Auth.UNAUTHENTICATED:
            return (None if policy.expected_access is Access.DENY else Reason.POLICY_CONTEXT_CONFLICT)
    elif evidence.authentication is not Auth.AUTHENTICATED:
        return Reason.AUTHORIZATION_CONTEXT_INVALID

    if policy.allowed_roles or policy.category is Category.BFLA:
        if not policy.allowed_roles:
            return Reason.POLICY_UNSPECIFIED
        if evidence.role_id is None:
            return Reason.ROLE_UNKNOWN
        role_allowed = evidence.role_id in policy.allowed_roles
    else:
        role_allowed = True

    if policy.category is Category.BOLA and policy.ownership_requirement is not OwnershipRule.OWNER_ONLY:
        return Reason.POLICY_UNSPECIFIED
    if policy.ownership_requirement is OwnershipRule.OWNER_ONLY:
        if evidence.ownership is Ownership.UNKNOWN or evidence.resource_id is None:
            return Reason.OWNERSHIP_UNKNOWN
        owner_allowed = evidence.ownership is Ownership.OWNER
    else:
        owner_allowed = True

    # A denial due to a different restriction does not establish this category.
    if (policy.category is Category.BOLA and not role_allowed
            or policy.category is Category.BFLA and not owner_allowed
            or policy.category is Category.MISSING_AUTHENTICATION and not (role_allowed and owner_allowed)):
        return Reason.AUTHORIZATION_CONTEXT_INVALID
    expected = Access.ALLOW if role_allowed and owner_allowed else Access.DENY
    return None if policy.expected_access is expected else Reason.POLICY_CONTEXT_CONFLICT

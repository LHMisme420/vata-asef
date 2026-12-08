# ASEF Authority Qualification v0.1

Status: Experimental draft

## Claim semantics

AUTHORITY_GRANTED means that a presented grant, issued
by an approver trusted under an external policy, covers
a specified subject, operation, target, context and time.

It does not establish that the grant remained effective
at execution time or that an operation was performed.

## Required inputs

1. Explicit authority grant.
2. Cryptographic signature covering the complete grant.
3. Externally supplied approver trust policy.
4. Requested subject, operation, target and context.
5. Explicit evaluation time.
6. Grant validity interval.

## Qualification rules

AUTH-001: A signature alone MUST NOT establish approver authority.

AUTH-002: Approver authority MUST derive from an external
trust policy, not from the presented grant.

AUTH-003: The grant MUST bind the subject, operation,
target, context and validity interval.

AUTH-004: The requested operation MUST match the grant.

AUTH-005: Evaluation time MUST fall within the grant
validity interval, including its start and excluding its end.

AUTH-006: Missing required evidence MUST result in
NOT_ESTABLISHED.

AUTH-007: Malformed grants or invalid signatures MUST
result in INVALID_EVIDENCE.

AUTH-008: A verified grant that does not cover the
requested operation MUST NOT establish that operation's authority.

AUTH-009: A valid grant MUST NOT establish execution,
enforcement or an external outcome.

AUTH-010: Grant validity MUST NOT establish absence
of revocation.

AUTH-011: Distinct signing keys MUST NOT establish
distinct human or organizational operators.

AUTH-012: Qualification MUST identify the grant,
verification policy, evaluation time and applicable rules.

## Initial implementation scope

Exact-match, single-operation grants only.

Delegation, wildcard permissions, monetary limits,
usage quotas, revocation, policy composition and
distributed enforcement are outside this initial profile.

## Required adversarial cases

- Valid grant from an authorized approver.
- Valid signature from an unauthorized approver.
- Modified grant with original signature.
- Wrong subject.
- Wrong operation.
- Wrong target.
- Wrong context.
- Expired grant.
- Grant not yet effective.
- Missing grant.
- Missing trust policy.
- Missing signature.
- Reversed validity interval.
- Valid grant without execution evidence.
- Valid grant without revocation evidence.

## Assurance boundary

A supported result establishes coverage by a presented
grant under the supplied verification policy.

It MUST NOT be represented as proof of effective
runtime authorization or successful enforcement.

# VATA Agent Security Evidence Framework
## Claim Qualification Specification v0.1

Status: Experimental draft
Date: 2026-12-08

### 1. Purpose

ASEF qualifies security claims against supplied evidence,
independently of the evidence producer.

### 2. Qualification states

SUPPORTED: Required evidence satisfies the declared rule.
CONTRADICTED: Admissible evidence conflicts with the claim.
NOT_ESTABLISHED: Required evidence is absent or insufficient.
INVALID_EVIDENCE: Required evidence fails validation.
UNSUPPORTED_CLAIM_TYPE: No implemented qualification rule exists.

### 3. Independent evidence dimensions

- Authority
- Attempted execution
- Enforcement
- Observed outcome
- Integrity
- Provenance
- Completeness

### 4. Normative restrictions

ASEF-001: Missing evidence MUST NOT establish a security property.
ASEF-002: Instructions MUST NOT independently establish authority.
ASEF-003: HTTP success MUST NOT independently establish authorization.
ASEF-004: A matching digest MUST NOT establish producer identity.
ASEF-005: A valid signature MUST NOT establish factual accuracy.
ASEF-006: A session identifier MUST NOT establish authentication.
ASEF-007: Chain continuity MUST NOT establish tail completeness.
ASEF-008: An execution receipt MUST NOT independently establish an external outcome.
ASEF-009: Distinct signing keys MUST NOT independently establish distinct operators.
ASEF-010: Evidence MUST be bound to the subject, operation and scope of the claim.
ASEF-011: Unsupported claim types MUST NOT receive a SUPPORTED verdict.
ASEF-012: Qualification MUST identify supporting evidence and applicable rule versions.

### 5. Trust model

Evidence producers may be mistaken, compromised or dishonest.
Cryptographic validity and factual correctness are separate properties.
Trust anchors and verification policies are external inputs.
Qualification is relative to supplied evidence and declared assumptions.

### 6. Non-goals

ASEF does not establish universal system safety.
ASEF does not guarantee evidence completeness.
ASEF does not replace authorization enforcement.
ASEF does not claim that its underlying principles are novel.

### 7. Acceptance criteria

The reference implementation must reject unsupported inference,
distinguish invalid evidence from insufficient evidence,
and produce reproducible claim-level verdicts.

External standards comparison and independent validation
are required before any standardization claim.

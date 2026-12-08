# VATA — Agent Security Evidence Framework (ASEF)

An independent research framework for evaluating
what autonomous agent security evidence can establish.

## Status

Experimental research preview.

## Core capabilities

- Content integrity qualification
- Cryptographic signer verification
- Authority qualification
- Execution attempt qualification
- Enforcement observation qualification
- Outcome observation qualification
- Checkpoint-bounded chain completeness
- Native MCP AuthScan and MCP SIU verification adapters

## Design principle

Evidence must support the specific claim being evaluated.

A signature does not establish factual accuracy.
An execution receipt does not establish an external outcome.
A timestamp commitment does not establish historical time.
Chain continuity does not establish complete event capture.

## Installation and testing

Requires Python 3.13, Git and access to the pinned
MCP SIU source repository.

Run:

    bash reproduce.sh

The script creates an isolated environment, installs
pinned dependencies, retrieves the required SIU source
and provisions existing synthetic compatibility fixtures.

## Related projects

- https://github.com/LHMisme420/mcp-authscan
- https://github.com/LHMisme420/mcp-siu

## Specification

See spec/ for qualification rules and schemas/ for
structured claim and evidence contracts.

## Limitations

ASEF is an experimental research implementation,
not a certification standard or production security guarantee.

Independent validation and operational evidence testing
remain outstanding.

The native gateway does not automatically translate
imported artifacts into all seven core claim types.

Synthetic test results must not be interpreted as
evidence of real-world security enforcement.

## License

MIT. External dependencies retain their respective licenses.

## Control execution assurance (v0.1.2)

ASEF now includes control coverage and signed result
qualification in src/control_coverage.py.

Missing required checks cannot silently qualify as passing.
Explicitly reported failures and skips are distinguished
from missing evidence.

See spec/control-coverage-v0.1.md for the evidence contract
and limitations.

## Unified Control Assurance (v0.1.3)

ASEF combines authenticated control requirements, active
Git hook inspection, control integrity, signed execution
results and policy-bound enforcement attestations.

Validated with 210 distinct regression tests, including
real disposable Git repositories.

See [Control Assurance](spec/control-assurance-v0.1.md)
for qualification rules and limitations.

## Signer Provenance Diagnostics (v0.1.4)

ASEF distinguishes missing receipts from receipts carrying
unknown signing keys, invalid signatures and unauthorized
signer scopes.

Unknown keys cannot establish trusted provenance and are
not automatically enrolled or classified as fraudulent.

Signer identifiers are retained where available for
investigation. Unknown signers are counted separately
from missing execution receipts.

An UNKNOWN_KEY diagnostic does not establish signature
validity. Trust must be supplied independently.

Validated with 219 distinct regression tests.

## Authenticated Signer Lifecycle (v0.1.5)

ASEF distinguishes missing evidence, unknown signers,
invalid signatures and unauthorized observer scopes.

The registry-backed control assurance API adds authenticated
enrollment, proof of possession, key revocation, expiration,
rotation and checkpoint-bound registry verification.

Use qualify_registered_control_assurance for registry-backed
qualification. Legacy raw-policy APIs do not enforce lifecycle
requirements.

See spec/signer-lifecycle-v0.1.md for the trust contract.

249 distinct regression tests.

## v0.1.5 — Integrated Signer Lifecycle

Registry-backed control assurance integrates authenticated
enrollment, revocation, expiration, rotation and explicit
signer diagnostics.

249 distinct regression tests passed.

## Release manifests

Each RELEASE-vX.Y.Z.sha256 verifies against its own tagged commit, not HEAD:

    git archive vX.Y.Z | tar -x -C "$(mktemp -d)" && sha256sum -c RELEASE-vX.Y.Z.sha256

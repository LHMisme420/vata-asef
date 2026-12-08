# Unified Control Assurance

ASEF qualifies control assurance using:

1. Authenticated control policy.
2. Active Git hook installation inspection.
3. Installed control digest verification.
4. Signed execution receipts.
5. Signed control results.
6. Policy-bound enforcement attestations.

Every required property must be supported before the
unified evaluator returns SUPPORTED.

Missing evidence cannot qualify as successful enforcement.

Controlled Git experiments demonstrate:

- Installed rejecting hooks prevent ordinary commits.
- Missing hooks permit commits.
- Local hooks can be bypassed using --no-verify.

Limitations:

- Inspection establishes point-in-time observations.
- Signed observations depend on trusted observers.
- Continuous enforcement is not established.
- Mandatory server-side enforcement is not established.
- Complete signed evidence tests use synthetic fixtures.
- Automatic production evidence collection is not implemented.
- Context identifiers depend on externally supplied bindings.

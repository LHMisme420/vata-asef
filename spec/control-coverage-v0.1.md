# Control Execution and Result Coverage

Introduced in ASEF v0.1.2 following community feedback
about security checks silently missing from repository clones.

Required controls must be supplied independently of the
execution and result receipts.

A missing receipt is NOT_ESTABLISHED, never a passing check.

Signed results are bound to the expected operation, subject,
target, context, event identifier and execution receipt digest.

Qualification:

- Required execution and passing result: SUPPORTED
- Missing required evidence: NOT_ESTABLISHED
- Trusted failure or skip result: CONTRADICTED
- Invalid evidence: INVALID_EVIDENCE

The evaluator does not independently establish control
installation, implementation effectiveness, observer
truthfulness or completeness of the required-control inventory.

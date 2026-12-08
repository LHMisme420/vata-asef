# Authenticated Signer Lifecycle

The registry-backed assurance entry point is
qualify_registered_control_assurance.

It derives observer trust exclusively from an authenticated
registry and requires an externally trusted registry digest.

Supported lifecycle properties:

- Authority-approved enrollment and proof of possession.
- Active, revoked, retired, expired and future key states.
- Authenticated replacement-key relationships.
- Registry signature and checkpoint verification.
- Exact observer permission tuples.
- Explicit unknown-key and invalid-signature diagnostics.
- Registry-backed execution, result and enforcement qualification.

Unknown keys never establish trusted provenance.

The legacy raw-policy entry point remains available and
does not enforce registry lifecycle requirements.

Registry authority and control-policy authority are separately
supplied trust inputs. Their real-world independence is not
established by the framework.

Checkpoint freshness, trusted evaluation time, independent
identity verification, historical signing time and continuous
enforcement require external evidence or infrastructure.

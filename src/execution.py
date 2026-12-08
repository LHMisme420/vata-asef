import hashlib
import json

from authority import timestamp
from provenance import verify_provenance

DOMAIN = "VATA-ASEF-EXECUTION-v0.1"

FIELDS = {
    "domain", "schema_version", "event_id",
    "subject", "operation", "target", "context_id",
    "observed_at", "event_type"
}

def _qualify_observation(event, attestation, policy, request,
                         domain, event_type, extra_fields=()):
    def result(verdict, rule, reason):
        return {
            "rule_version": "0.1",
            "verdict": verdict,
            "rule": rule,
            "reason": reason,
            "event_sha256": event_hash,
            "policy_sha256": policy_hash,
            "authority": "NOT_ESTABLISHED",
            "enforcement": "NOT_ESTABLISHED",
            "outcome": "NOT_ESTABLISHED"
        }

    event_hash = None
    policy_hash = None

    if any(x is None for x in (event, attestation, policy)):
        return result(
            "NOT_ESTABLISHED", "EXEC-001",
            "Required execution evidence unavailable"
        )

    try:
        if not isinstance(event, dict) or set(event) != FIELDS.union(extra_fields):
            raise ValueError("Invalid event fields")

        if not all(isinstance(v, str) and v.strip()
                   for v in event.values()):
            raise ValueError("Invalid event values")

        if event["domain"] != domain:
            raise ValueError("Invalid event domain")

        if event["schema_version"] != "0.1":
            raise ValueError("Unsupported version")

        if event["event_type"] != event_type:
            raise ValueError("Invalid event type")

        timestamp(event["observed_at"])

        if not isinstance(request, dict) or set(request) != {
            "event_id", "subject", "operation",
            "target", "context_id", "observed_at"
        }.union(extra_fields):
            raise ValueError("Invalid request")

        if not all(isinstance(v, str) and v.strip()
                   for v in request.values()):
            raise ValueError("Invalid request values")

        timestamp(request["observed_at"])

        if not isinstance(policy, dict):
            raise ValueError("Invalid observer policy")

        if not isinstance(attestation, dict):
            raise ValueError("Invalid attestation")

        def digest(obj):
            raw = json.dumps(
                obj, sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True, allow_nan=False
            ).encode("ascii")
            return hashlib.sha256(raw).hexdigest()

        event_hash = digest(event)
        policy_hash = digest(policy)

        kid = attestation.get("key_id")

        if not isinstance(kid, str) or len(kid) != 64:
            raise ValueError("Invalid key identifier")

        if any(c not in "0123456789abcdef" for c in kid):
            raise ValueError("Invalid key identifier")

        entry = policy.get(kid)

        if entry is None:
            return result(
                "NOT_ESTABLISHED", "EXEC-002",
                "Observer not established by external policy"
            )

        if not isinstance(entry, dict) or set(entry) != {
            "public_key", "subjects", "operations",
            "targets", "contexts"
        }:
            raise ValueError("Invalid observer policy entry")

        for field in (
            "subjects", "operations", "targets", "contexts"
        ):
            if not isinstance(entry[field], list) or not all(
                isinstance(v, str) and v.strip()
                for v in entry[field]
            ):
                raise ValueError("Invalid observer permissions")

        public_key = bytes.fromhex(entry["public_key"])

        status = verify_provenance(
            event, attestation, {kid: public_key}
        )

        if status != "VERIFIED_KEY_SIGNATURE":
            return result(
                "INVALID_EVIDENCE", "EXEC-003",
                "Execution signature verification failed"
            )

        for field, permission in (
            ("subject", "subjects"),
            ("operation", "operations"),
            ("target", "targets"),
            ("context_id", "contexts")
        ):
            if event[field] not in entry[permission]:
                return result(
                    "NOT_ESTABLISHED", "EXEC-002",
                    "Observer outside permitted scope"
                )

        if any(event[k] != v for k, v in request.items()):
            return result(
                "NOT_ESTABLISHED", "EXEC-004",
                "Observation does not match requested event"
            )

        return result(
            "SUPPORTED", "EXEC-005",
            "Trusted observer attests to requested observation"
        )

    except (ValueError, TypeError, KeyError,
            OverflowError, RecursionError):
        return result(
            "INVALID_EVIDENCE", "EXEC-003",
            "Malformed execution qualification input"
        )


def qualify_execution(event, attestation, policy, request):
    return _qualify_observation(
        event, attestation, policy, request,
        DOMAIN, "EXECUTION_ATTEMPTED"
    )

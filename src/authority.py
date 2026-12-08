import hashlib
import re
import json
from datetime import datetime
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"VATA-ASEF-AUTHORITY-v0.1\x00"

FIELDS = {
    "schema_version", "grant_id", "subject",
    "operation", "target", "context_id",
    "valid_from", "valid_until", "approver_key_id"
}

def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False
    ).encode("ascii")

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def grant_bytes(grant):
    return DOMAIN + canonical(grant)

def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
        value
    ):
        raise ValueError("UTC timestamp required")
    return datetime.fromisoformat(value[:-1] + "+00:00")

def qualify_authority(grant, signature, policy, request, at):
    def result(verdict, rule, reason):
        return {
            "rule_version": "0.1",
            "verdict": verdict,
            "rule": rule,
            "reason": reason,
            "evaluation_time": at,
            "grant_sha256": grant_hash,
            "policy_sha256": policy_hash,
            "revocation": "NOT_CHECKED",
            "runtime_authorization": "NOT_ESTABLISHED"
        }

    grant_hash = None
    policy_hash = None

    if any(x is None for x in (grant, signature, policy)):
        return result(
            "NOT_ESTABLISHED", "AUTH-006",
            "Required evidence unavailable"
        )

    try:
        if not isinstance(grant, dict) or set(grant) != FIELDS:
            raise ValueError("Invalid grant fields")

        if not all(isinstance(v, str) and v.strip()
                   for v in grant.values()):
            raise ValueError("Invalid grant values")

        if grant["schema_version"] != "0.1":
            raise ValueError("Unsupported grant version")

        if not isinstance(request, dict) or set(request) != {
            "subject", "operation", "target", "context_id"
        }:
            raise ValueError("Invalid request")

        if not all(isinstance(v, str) and v.strip()
                   for v in request.values()):
            raise ValueError("Invalid request values")

        if not isinstance(policy, dict):
            raise ValueError("Invalid policy")

        grant_hash = sha256(grant_bytes(grant))
        policy_hash = sha256(canonical(policy))

        start = timestamp(grant["valid_from"])
        end = timestamp(grant["valid_until"])
        now = timestamp(at)

        if end <= start:
            raise ValueError("Invalid validity interval")

        kid = grant["approver_key_id"]

        if len(kid) != 64 or any(
            c not in "0123456789abcdef" for c in kid
        ):
            raise ValueError("Invalid approver key ID")

        if not isinstance(signature, str) or len(signature) != 128:
            raise ValueError("Invalid signature format")

        if any(c not in "0123456789abcdef" for c in signature):
            raise ValueError("Invalid signature encoding")

        entry = policy.get(kid)

        if entry is None:
            return result(
                "NOT_ESTABLISHED", "AUTH-002",
                "Approver not established by external policy"
            )

        if not isinstance(entry, dict) or set(entry) != {
            "public_key", "operations", "targets", "subjects", "contexts"
        }:
            raise ValueError("Invalid policy entry")

        for field in ("operations", "targets", "subjects", "contexts"):
            if not isinstance(entry[field], list) or not all(
                isinstance(v, str) and v.strip()
                for v in entry[field]
            ):
                raise ValueError("Invalid policy permissions")

        pub = bytes.fromhex(entry["public_key"])

        if len(pub) != 32 or sha256(pub) != kid:
            raise ValueError("Invalid policy key binding")

        Ed25519PublicKey.from_public_bytes(pub).verify(
            bytes.fromhex(signature), grant_bytes(grant)
        )

        if (
            grant["operation"] not in entry["operations"]
            or grant["target"] not in entry["targets"]
            or grant["subject"] not in entry["subjects"]
            or grant["context_id"] not in entry["contexts"]
        ):
            return result(
                "NOT_ESTABLISHED", "AUTH-002",
                "Approver policy does not cover grant"
            )

        if any(grant[k] != v for k, v in request.items()):
            return result(
                "NOT_ESTABLISHED", "AUTH-008",
                "Presented grant does not cover request"
            )

        if not start <= now < end:
            return result(
                "NOT_ESTABLISHED", "AUTH-005",
                "Grant outside validity interval"
            )

        return result(
            "SUPPORTED", "AUTH-003/AUTH-005",
            "Presented grant covers request under supplied policy"
        )

    except InvalidSignature:
        return result(
            "INVALID_EVIDENCE", "AUTH-007",
            "Grant signature invalid"
        )
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return result(
            "INVALID_EVIDENCE", "AUTH-007",
            "Malformed qualification input"
        )

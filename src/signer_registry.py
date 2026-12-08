"""Authenticated, checkpoint-bound signer lifecycle qualification."""

import hashlib
import re

from authority import timestamp
from provenance import signed_bytes, verify_provenance
from scope_policy import validate_policy_entry

DOMAIN = "VATA-ASEF-SIGNER-REGISTRY-v0.1"
ENROLLMENT = "VATA-ASEF-SIGNER-ENROLLMENT-v0.1"

STATES = {"ACTIVE", "REVOKED", "RETIRED"}


def registry_digest(registry):
    return hashlib.sha256(signed_bytes(registry)).hexdigest()


def qualify_registry(registry, signature, authority_keys,
                     expected_digest, evaluation_time):

    result = {
        "rule_version": "0.1",
        "verdict": "NOT_ESTABLISHED",
        "registry_status": "NOT_CHECKED",
        "signers": {},
        "observer_policy": {},
        "identity_assurance": "AUTHORITY_ATTESTED",
        "independent_identity_verified": False
    }

    def finish(verdict, status):
        result["verdict"] = verdict
        result["registry_status"] = status

        if verdict != "SUPPORTED":
            result["observer_policy"] = {}
            result["identity_assurance"] = "NOT_ESTABLISHED"

        return result

    try:
        now = timestamp(evaluation_time)

        if not isinstance(registry, dict) or set(registry) != {
            "domain", "schema_version", "registry_id",
            "sequence", "issued_at", "expires_at", "keys"
        }:
            raise ValueError("Invalid registry")

        if (
            registry["domain"] != DOMAIN
            or registry["schema_version"] != "0.1"
            or not isinstance(registry["registry_id"], str)
            or not registry["registry_id"].strip()
            or type(registry["sequence"]) is not int
            or registry["sequence"] < 1
            or not isinstance(registry["keys"], dict)
        ):
            raise ValueError("Invalid registry fields")

        status = verify_provenance(
            registry, signature, authority_keys
        )

        if status in ("UNKNOWN_KEY", "NOT_ESTABLISHED"):
            return finish("NOT_ESTABLISHED", status)

        if status != "VERIFIED_KEY_SIGNATURE":
            return finish("INVALID_EVIDENCE", status)

        if expected_digest is None:
            return finish(
                "NOT_ESTABLISHED", "CHECKPOINT_MISSING"
            )

        if not isinstance(expected_digest, str) or not re.fullmatch(
            r"[0-9a-f]{64}", expected_digest
        ):
            raise ValueError("Invalid checkpoint digest")

        if registry_digest(registry) != expected_digest:
            return finish(
                "CONTRADICTED", "CHECKPOINT_MISMATCH"
            )

        issued = timestamp(registry["issued_at"])
        expires = timestamp(registry["expires_at"])

        if issued >= expires:
            raise ValueError("Invalid registry lifetime")

        if not issued <= now < expires:
            return finish(
                "NOT_ESTABLISHED", "REGISTRY_OUTSIDE_VALIDITY"
            )

        for kid, entry in registry["keys"].items():

            if not isinstance(entry, dict) or set(entry) != {
                "identity", "public_key", "permissions",
                "status", "valid_from", "valid_until",
                "replaces", "enrollment_proof"
            }:
                raise ValueError("Invalid signer entry")

            if (
                not isinstance(entry["identity"], str)
                or not entry["identity"].strip()
                or entry["status"] not in STATES
            ):
                raise ValueError("Invalid signer identity or state")

            public = bytes.fromhex(entry["public_key"])

            if len(public) != 32:
                raise ValueError("Invalid public key")

            if hashlib.sha256(public).hexdigest() != kid:
                raise ValueError("Key identifier mismatch")

            policy = {
                "public_key": public.hex(),
                "permissions": entry["permissions"]
            }

            validate_policy_entry(policy)

            start = timestamp(entry["valid_from"])
            end = timestamp(entry["valid_until"])

            if start >= end:
                raise ValueError("Invalid key lifetime")

            enrollment = {
                "domain": ENROLLMENT,
                "registry_id": registry["registry_id"],
                "key_id": kid,
                "identity": entry["identity"],
                "public_key": public.hex(),
                "permissions": entry["permissions"],
                "valid_from": entry["valid_from"],
                "valid_until": entry["valid_until"],
                "replaces": entry["replaces"]
            }

            proof = verify_provenance(
                enrollment,
                entry["enrollment_proof"],
                {kid: public}
            )

            if proof != "VERIFIED_KEY_SIGNATURE":
                return finish(
                    "INVALID_EVIDENCE",
                    "ENROLLMENT_PROOF_INVALID"
                )

            previous = entry["replaces"]

            if previous is not None:
                if (
                    not isinstance(previous, str)
                    or previous == kid
                    or previous not in registry["keys"]
                ):
                    raise ValueError("Invalid rotation reference")

                old = registry["keys"][previous]

                if (
                    old["identity"] != entry["identity"]
                    or old["status"] not in {"RETIRED", "REVOKED"}
                    or timestamp(old["valid_from"]) >= start
                ):
                    raise ValueError("Invalid rotation relationship")

            state = entry["status"]

            if state == "ACTIVE":
                if now < start:
                    state = "NOT_YET_VALID"
                elif now >= end:
                    state = "EXPIRED"

            result["signers"][kid] = {
                "identity": entry["identity"],
                "status": state,
                "proof_of_possession": "VERIFIED",
                "identity_assurance": "AUTHORITY_ATTESTED"
            }

            if state == "ACTIVE":
                result["observer_policy"][kid] = policy

        return finish("SUPPORTED", "REGISTRY_AUTHENTICATED")

    except (
        ValueError, TypeError, KeyError, AttributeError,
        OverflowError, RecursionError
    ):
        return finish("INVALID_EVIDENCE", "MALFORMED_REGISTRY")


def qualify_registered_signature(event, attestation, registry_result):
    if registry_result.get("verdict") != "SUPPORTED":
        return {
            "verdict": "NOT_ESTABLISHED",
            "status": "REGISTRY_NOT_ESTABLISHED"
        }

    status = verify_provenance(event, attestation, {})

    if status != "UNKNOWN_KEY":
        return {
            "verdict": (
                "NOT_ESTABLISHED" if status == "NOT_ESTABLISHED"
                else "INVALID_EVIDENCE"
            ),
            "status": status
        }

    kid = attestation["key_id"]
    signer = registry_result["signers"].get(kid)

    if signer is None:
        return {
            "verdict": "NOT_ESTABLISHED",
            "status": "UNKNOWN_KEY"
        }

    if signer["status"] != "ACTIVE":
        return {
            "verdict": "NOT_ESTABLISHED",
            "status": signer["status"]
        }

    from scope_policy import scope_permitted

    entry = registry_result["observer_policy"][kid]

    status = verify_provenance(
        event, attestation,
        {kid: bytes.fromhex(entry["public_key"])}
    )

    if status != "VERIFIED_KEY_SIGNATURE":
        return {
            "verdict": "INVALID_EVIDENCE",
            "status": status
        }

    try:
        permitted = scope_permitted(entry, event)
    except (ValueError, TypeError, KeyError):
        return {
            "verdict": "INVALID_EVIDENCE",
            "status": "INVALID_SCOPE"
        }

    if not permitted:
        return {
            "verdict": "NOT_ESTABLISHED",
            "status": "UNAUTHORIZED_SIGNER_SCOPE"
        }

    return {
        "verdict": "SUPPORTED",
        "status": "VERIFIED_KEY_SIGNATURE"
    }

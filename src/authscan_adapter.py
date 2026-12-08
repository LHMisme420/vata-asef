import hashlib
import json
from importlib.metadata import version

from mcp_authscan import verification


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("Nonfinite JSON value")


def qualify_authscan(raw, trusted_keys):
    result = {
        "adapter_version": "0.2",
        "artifact_format": "MCP_AUTHSCAN",
        "verifier_version": version("mcp-authscan"),
        "artifact_sha256": None,
        "native_integrity": "NOT_ESTABLISHED",
        "native_signature": "NOT_ESTABLISHED",
        "signer_identity": "NOT_ESTABLISHED",
        "factual_accuracy": "NOT_ESTABLISHED",
        "operational_authorization": "NOT_ESTABLISHED",
        "strict_acceptance": False
    }

    def finish(verdict, reason):
        return dict(result, verdict=verdict, reason=reason)

    try:
        if not isinstance(raw, bytes):
            raise ValueError("Expected artifact bytes")

        result["artifact_sha256"] = hashlib.sha256(raw).hexdigest()

        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant
        )

        if not isinstance(doc, dict):
            raise ValueError("Invalid report")

        anchor = (
            verification.anchor_from_keys(trusted_keys)
            if trusted_keys is not None else None
        )

        native = verification.verify(
            raw.decode("utf-8"), anchor=anchor
        )

        result["native_verification"] = native
        result["native_integrity"] = native["integrity"]["verdict"]
        result["native_signature"] = native["authenticity"]["verdict"]

        accepted = verification.passed(
            native, require_signature=True
        )

        result["strict_acceptance"] = accepted

        if accepted:
            return finish(
                "SUPPORTED",
                "Native strict verification passed"
            )

        if result["native_integrity"] in {
            "ALTERED", "UNREADABLE", "MISMATCH"
        }:
            return finish(
                "INVALID_EVIDENCE",
                "Native integrity verification failed"
            )

        if result["native_signature"] in {
            "INVALID", "INVALID SIGNATURE", "BAD SIGNATURE", "SIGNATURE INVALID"
        }:
            return finish(
                "INVALID_EVIDENCE",
                "Native signature verification failed"
            )

        return finish(
            "NOT_ESTABLISHED",
            "Native strict verification did not pass"
        )

    except (ValueError, TypeError, KeyError,
            AttributeError, OverflowError, RecursionError):
        return finish(
            "INVALID_EVIDENCE",
            "Malformed verification input"
        )

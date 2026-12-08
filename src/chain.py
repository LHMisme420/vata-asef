import hashlib
import json
import re

from provenance import verify_provenance

GENESIS = "0" * 64
DOMAIN = "VATA-ASEF-CHECKPOINT-v0.1"

def canonical(obj):
    return json.dumps(
        obj, sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False
    ).encode("ascii")

def row_digest(row):
    return hashlib.sha256(canonical(row)).hexdigest()

def valid_digest(value):
    return (
        isinstance(value, str)
        and re.fullmatch(r"[a-f0-9]{64}", value) is not None
    )

def qualify_chain(rows, checkpoint, attestation,
                  trust_store, chain_id, expected_scope):

    def result(verdict, rule, reason):
        return {
            "rule_version": "0.1",
            "verdict": verdict,
            "rule": rule,
            "reason": reason,
            "chain_id": chain_id,
            "verified_rows": verified,
            "chain_head": head,
            "checkpoint_sequence": checkpoint_sequence,
            "completeness_beyond_checkpoint": "NOT_ESTABLISHED",
            "event_capture_completeness": "NOT_ESTABLISHED"
        }

    verified = 0
    head = GENESIS
    checkpoint_sequence = None

    if rows is None:
        return result(
            "NOT_ESTABLISHED", "CHAIN-001",
            "Chain evidence unavailable"
        )

    try:
        if not isinstance(chain_id, str) or not chain_id.strip():
            raise ValueError("Invalid chain identifier")

        if not isinstance(rows, list):
            raise ValueError("Invalid chain records")

        for expected, row in enumerate(rows, start=1):
            if not isinstance(row, dict) or set(row) != {
                "chain_id", "sequence",
                "previous_sha256", "record_sha256"
            }:
                raise ValueError("Invalid chain row")

            if row["chain_id"] != chain_id:
                raise ValueError("Chain identity mismatch")

            if type(row["sequence"]) is not int:
                raise ValueError("Invalid sequence type")

            if row["sequence"] != expected:
                return result(
                    "INVALID_EVIDENCE", "CHAIN-002",
                    "Missing, duplicated or reordered sequence"
                )

            if not valid_digest(row["record_sha256"]):
                raise ValueError("Invalid record digest")

            if row["previous_sha256"] != head:
                return result(
                    "INVALID_EVIDENCE", "CHAIN-002",
                    "Broken predecessor linkage"
                )

            head = row_digest(row)
            verified += 1

        if any(x is None for x in (
            checkpoint, attestation, trust_store
        )):
            return result(
                "NOT_ESTABLISHED", "CHAIN-003",
                "Continuity checked; trusted checkpoint unavailable"
            )

        if not isinstance(checkpoint, dict) or set(checkpoint) != {
            "domain", "schema_version",
            "chain_id", "sequence", "head_sha256", "scope"
        }:
            raise ValueError("Invalid checkpoint")

        if checkpoint["domain"] != DOMAIN:
            raise ValueError("Invalid checkpoint domain")

        if checkpoint["schema_version"] != "0.1":
            raise ValueError("Unsupported checkpoint version")

        if checkpoint["chain_id"] != chain_id:
            raise ValueError("Checkpoint identity mismatch")

        if (
            type(checkpoint["sequence"]) is not int
            or checkpoint["sequence"] < 0
        ):
            raise ValueError("Invalid checkpoint sequence")

        if not valid_digest(checkpoint["head_sha256"]):
            raise ValueError("Invalid checkpoint digest")

        scope_fields = {
            "subject", "operation", "target", "context_id"
        }

        for scope in (checkpoint["scope"], expected_scope):
            if (
                not isinstance(scope, dict)
                or set(scope) != scope_fields
                or any(
                    not isinstance(value, str)
                    or not value.strip()
                    for value in scope.values()
                )
            ):
                raise ValueError("Invalid checkpoint scope")

        status = verify_provenance(
            checkpoint, attestation, trust_store
        )

        if status in {"UNKNOWN_KEY", "NOT_ESTABLISHED"}:
            return result(
                "NOT_ESTABLISHED", "CHAIN-003",
                "Checkpoint signer not established"
            )

        if status != "VERIFIED_KEY_SIGNATURE":
            return result(
                "INVALID_EVIDENCE", "CHAIN-004",
                "Checkpoint signature verification failed"
            )

        if checkpoint["scope"] != expected_scope:
            return result(
                "NOT_ESTABLISHED", "CHAIN-010",
                "Signed checkpoint scope does not match claim"
            )

        checkpoint_sequence = checkpoint["sequence"]

        if verified < checkpoint_sequence:
            return result(
                "CONTRADICTED", "CHAIN-005",
                "Presented chain ends before trusted checkpoint"
            )

        if verified > checkpoint_sequence:
            return result(
                "NOT_ESTABLISHED", "CHAIN-006",
                "Presented chain extends beyond checkpoint"
            )

        if head != checkpoint["head_sha256"]:
            return result(
                "CONTRADICTED", "CHAIN-005",
                "Presented chain disagrees with trusted checkpoint"
            )

        return result(
            "SUPPORTED", "CHAIN-007",
            "Presented chain matches trusted checkpoint"
        )

    except (ValueError, TypeError, KeyError,
            OverflowError, RecursionError):
        return result(
            "INVALID_EVIDENCE", "CHAIN-004",
            "Malformed chain qualification input"
        )

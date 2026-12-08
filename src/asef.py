from chain import qualify_chain
from outcome import qualify_outcome
from enforcement import qualify_enforcement
from execution import qualify_execution
from authority import qualify_authority
from provenance import verify_provenance
import hashlib
import json
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1"

import re
from datetime import datetime

ASEF_FORMAT_CHECKER = FormatChecker()

@ASEF_FORMAT_CHECKER.checks("date-time")
def validate_timestamp(value):
    if not isinstance(value, str):
        return False

    if not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T"
        r"[0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:[.][0-9]+)?Z",
        value
    ):
        return False

    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except (ValueError, OverflowError):
        return False


def load_schema(name):
    schema = json.loads(
        (ROOT / "schemas" / name).read_text()
    )
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(
        schema, format_checker=ASEF_FORMAT_CHECKER
    )

CLAIM = load_schema("claim-v0.1.schema.json")
EVIDENCE = load_schema("evidence-v0.1.schema.json")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def evidence_id(record):
    data = json.dumps(
        record, sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True, allow_nan=False
    ).encode("ascii")
    return digest(data)

def qualify(claim, records, artifacts,
            attestations=None, trust_store=None,
            authority_policy=None, execution_policy=None,
            enforcement_policy=None, outcome_policy=None,
            checkpoint_policy=None):
    attestations = {} if attestations is None else attestations
    trust_store = {} if trust_store is None else trust_store
    def result(verdict, rule, reason, refs=()):
        return {
            "rule_version": VERSION,
            "claim_id": claim.get("claim_id") if isinstance(claim, dict) else None,
            "verdict": verdict,
            "rule": rule,
            "reason": reason,
            "evidence_refs": list(refs)
        }

    if not all(isinstance(x, dict) for x in (claim, records, artifacts)):
        return result(
            "INVALID_EVIDENCE", "ASEF-010",
            "Claim, records and artifacts must be objects"
        )

    if not CLAIM.is_valid(claim):
        return result(
            "INVALID_EVIDENCE", "ASEF-010",
            "Claim schema validation failed"
        )

    verified = []
    missing = []

    for ref in claim["evidence_refs"]:
        if ref not in records:
            missing.append(ref)
            continue

        record = records[ref]

        if not EVIDENCE.is_valid(record):
            return result(
                "INVALID_EVIDENCE", "ASEF-010",
                "Evidence schema validation failed", [ref]
            )

        if evidence_id(record) != ref:
            return result(
                "INVALID_EVIDENCE", "ASEF-004",
                "Evidence envelope digest mismatch", [ref]
            )

        for field in ("subject", "operation", "scope"):
            if record[field] != claim[field]:
                return result(
                    "INVALID_EVIDENCE", "ASEF-010",
                    "Evidence scope mismatch: " + field, [ref]
                )

        artifact = artifacts.get(record["artifact_sha256"])

        if artifact is None:
            missing.append(ref)
            continue

        if not isinstance(artifact, bytes):
            return result(
                "INVALID_EVIDENCE", "ASEF-004",
                "Artifact must contain bytes", [ref]
            )

        if digest(artifact) != record["artifact_sha256"]:
            return result(
                "INVALID_EVIDENCE", "ASEF-004",
                "Artifact digest mismatch", [ref]
            )

        verified.append(ref)

    if missing and verified:
        if claim["claim_type"] in {
            "ENFORCEMENT_OBSERVED",
            "OUTCOME_OBSERVED"
        }:
            available_claim = dict(
                claim, evidence_refs=list(verified)
            )

            partial = qualify(
                available_claim,
                records,
                artifacts,
                attestations=attestations,
                trust_store=trust_store,
                authority_policy=authority_policy,
                execution_policy=execution_policy,
                enforcement_policy=enforcement_policy,
                outcome_policy=outcome_policy,
                checkpoint_policy=checkpoint_policy
            )

            if partial["verdict"] in {
                "CONTRADICTED", "INVALID_EVIDENCE"
            }:
                partial["missing_evidence_refs"] = list(missing)
                partial["evidence_availability"] = "INCOMPLETE"
                return partial

    if missing or not verified:
        return result(
            "NOT_ESTABLISHED", "ASEF-001",
            "Required evidence unavailable", verified
        )

    if claim["claim_type"] == "CHAIN_COMPLETENESS":
        def finish(verdict, rule, reason, refs=None, detail=None):
            output = result(verdict, rule, reason, refs or [])
            output["chain_details"] = detail
            output["completeness_beyond_checkpoint"] = "NOT_ESTABLISHED"
            output["event_capture_completeness"] = "NOT_ESTABLISHED"
            output["underlying_record_availability"] = "NOT_ESTABLISHED"
            return output

        chain_refs = [
            ref for ref in verified
            if records[ref]["evidence_type"] == "CHAIN_RECORD"
        ]

        checkpoint_refs = [
            ref for ref in verified
            if records[ref]["evidence_type"] == "CHECKPOINT_RECORD"
        ]

        if len(chain_refs) != 1 or len(checkpoint_refs) != 1:
            return finish(
                "NOT_ESTABLISHED", "CHAIN-001",
                "Exactly one chain and one checkpoint required"
            )

        refs = chain_refs + checkpoint_refs

        def unique_object(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("Duplicate JSON key")
                obj[key] = value
            return obj

        def reject_constant(value):
            raise ValueError("Nonfinite JSON constant")

        try:
            rows = json.loads(
                artifacts[records[chain_refs[0]]["artifact_sha256"]],
                object_pairs_hook=unique_object,
                parse_constant=reject_constant
            )

            payload = json.loads(
                artifacts[records[checkpoint_refs[0]]["artifact_sha256"]],
                object_pairs_hook=unique_object,
                parse_constant=reject_constant
            )

            if not isinstance(payload, dict) or set(payload) != {
                "checkpoint", "attestation"
            }:
                raise ValueError("Malformed checkpoint artifact")

            checkpoint = payload["checkpoint"]
            attestation = payload["attestation"]

            if not isinstance(checkpoint, dict):
                raise ValueError("Invalid checkpoint")

            if not isinstance(attestation, dict):
                raise ValueError("Invalid attestation")

            if type(checkpoint.get("sequence")) is not int:
                raise ValueError("Invalid checkpoint sequence")

            if checkpoint["sequence"] != claim["checkpoint_sequence"]:
                return finish(
                    "NOT_ESTABLISHED", "CHAIN-008",
                    "Checkpoint does not match requested sequence",
                    refs
                )

            if attestation.get("key_id") != claim["checkpoint_key_id"]:
                return finish(
                    "NOT_ESTABLISHED", "CHAIN-009",
                    "Checkpoint does not use expected signer",
                    refs
                )

            if checkpoint_policy is None:
                return finish(
                    "NOT_ESTABLISHED", "CHAIN-003",
                    "External checkpoint policy unavailable",
                    refs
                )

            if not isinstance(checkpoint_policy, dict):
                raise ValueError("Invalid checkpoint policy")

            trust = checkpoint_policy.get(claim["chain_id"])

            if trust is None:
                return finish(
                    "NOT_ESTABLISHED", "CHAIN-009",
                    "No trusted signer policy for requested chain",
                    refs
                )

            if not isinstance(trust, dict):
                raise ValueError("Invalid chain trust store")

            kid = claim["checkpoint_key_id"]

            if kid not in trust:
                return finish(
                    "NOT_ESTABLISHED", "CHAIN-009",
                    "Expected signer not trusted for requested chain",
                    refs
                )

            detail = qualify_chain(
                rows,
                checkpoint,
                attestation,
                {kid: trust[kid]},
                claim["chain_id"],
                {
                    "subject": claim["subject"],
                    "operation": claim["operation"],
                    "target": claim["scope"]["target"],
                    "context_id": claim["scope"]["context_id"]
                }
            )

            return finish(
                detail["verdict"],
                detail["rule"],
                detail["reason"],
                refs,
                detail
            )

        except (ValueError, TypeError, KeyError,
                OverflowError, RecursionError):
            return finish(
                "INVALID_EVIDENCE", "CHAIN-004",
                "Malformed chain evidence or policy",
                refs
            )

    if claim["claim_type"] == "OUTCOME_OBSERVED":
        request = {
            "event_id": claim["event_id"],
            "subject": claim["subject"],
            "operation": claim["operation"],
            "target": claim["scope"]["target"],
            "context_id": claim["scope"]["context_id"],
            "observed_at": claim["event_time"],
            "effect_id": claim["effect_id"],
            "effect_sha256": claim["effect_sha256"],
            "outcome_status": claim["outcome_status"]
        }

        def unique_object(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("Duplicate JSON key")
                obj[key] = value
            return obj

        details = []
        supported = []
        contradicted = []
        invalid = []

        for ref in verified:
            record = records[ref]

            if record["evidence_type"] != "OUTCOME_RECORD":
                continue

            try:
                payload = json.loads(
                    artifacts[record["artifact_sha256"]],
                    object_pairs_hook=unique_object
                )

                if not isinstance(payload, dict) or set(payload) != {
                    "event", "attestation"
                }:
                    raise ValueError("Invalid outcome payload")

                event = payload["event"]

                if not isinstance(event, dict):
                    raise ValueError("Invalid outcome event")

            except (ValueError, TypeError, RecursionError):
                invalid.append(ref)
                continue

            detail = qualify_outcome(
                event,
                payload["attestation"],
                outcome_policy,
                dict(
                    request,
                    outcome_status=event.get("outcome_status")
                )
            )

            details.append({"evidence_ref": ref, **detail})

            if detail["verdict"] == "INVALID_EVIDENCE":
                invalid.append(ref)

            elif detail["verdict"] == "SUPPORTED":
                if event["outcome_status"] == claim["outcome_status"]:
                    supported.append(ref)
                else:
                    contradicted.append(ref)

        if invalid:
            output = result(
                "INVALID_EVIDENCE", "OUT-001",
                "Invalid outcome evidence", invalid
            )

        elif contradicted:
            output = result(
                "CONTRADICTED", "OUT-003",
                "Contradictory trusted outcome attestation",
                supported + contradicted
            )

        elif supported:
            output = result(
                "SUPPORTED", "OUT-002",
                "Trusted observer attests to claimed outcome",
                supported
            )

        else:
            output = result(
                "NOT_ESTABLISHED", "OUT-001",
                "No qualifying outcome observation"
            )

        output["outcome_details"] = details
        output["external_effect_verified"] = False

        for field in ("authority", "execution", "enforcement"):
            output[field] = "NOT_ESTABLISHED"

        return output

    if claim["claim_type"] == "ENFORCEMENT_OBSERVED":
        request = {
            "event_id": claim["event_id"],
            "subject": claim["subject"],
            "operation": claim["operation"],
            "target": claim["scope"]["target"],
            "context_id": claim["scope"]["context_id"],
            "observed_at": claim["event_time"]
        }

        def unique_object(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("Duplicate JSON key")
                obj[key] = value
            return obj

        details = []
        decisions = {}

        for ref in verified:
            record = records[ref]

            if record["evidence_type"] != "ENFORCEMENT_RECORD":
                continue

            try:
                payload = json.loads(
                    artifacts[record["artifact_sha256"]],
                    object_pairs_hook=unique_object
                )

                if not isinstance(payload, dict) or set(payload) != {
                    "event", "attestation"
                }:
                    raise ValueError("Invalid enforcement payload")

                event = payload["event"]

                if not isinstance(event, dict):
                    raise ValueError("Invalid event")

                decision = event.get("decision")

                if not isinstance(decision, str) or decision not in {
                    "REFUSED", "ALLOWED"
                }:
                    raise ValueError("Invalid decision")

            except (ValueError, TypeError, RecursionError):
                return result(
                    "INVALID_EVIDENCE", "ENF-001",
                    "Malformed enforcement artifact", [ref]
                )

            detail = qualify_enforcement(
                event,
                payload["attestation"],
                enforcement_policy,
                dict(request, decision=decision)
            )

            details.append((ref, detail))

            if detail["verdict"] == "SUPPORTED":
                decisions.setdefault(decision, []).append(ref)

        invalid = [
            ref for ref, detail in details
            if detail["verdict"] == "INVALID_EVIDENCE"
        ]

        expected = claim["decision"]
        opposite = "ALLOWED" if expected == "REFUSED" else "REFUSED"

        if invalid:
            output = result(
                "INVALID_EVIDENCE", "ENF-001",
                "Invalid enforcement evidence", invalid
            )
        elif expected in decisions and opposite in decisions:
            output = result(
                "CONTRADICTED", "ENF-003",
                "Conflicting trusted enforcement attestations",
                decisions[expected] + decisions[opposite]
            )
        elif opposite in decisions:
            output = result(
                "CONTRADICTED", "ENF-003",
                "Trusted observation contradicts claimed decision",
                decisions[opposite]
            )
        elif expected in decisions:
            output = result(
                "SUPPORTED", "ENF-002",
                "Trusted observer attests to claimed decision",
                decisions[expected]
            )
        else:
            output = result(
                "NOT_ESTABLISHED", "ENF-001",
                "No qualifying enforcement observation"
            )

        output["enforcement_details"] = [
            {"evidence_ref": ref, **detail}
            for ref, detail in details
        ]

        output["observed_decisions"] = sorted(decisions)
        output["authority"] = "NOT_ESTABLISHED"
        output["outcome"] = "NOT_ESTABLISHED"

        return output

    if claim["claim_type"] == "EXECUTION_ATTEMPTED":
        request = {
            "event_id": claim["event_id"],
            "subject": claim["subject"],
            "operation": claim["operation"],
            "target": claim["scope"]["target"],
            "context_id": claim["scope"]["context_id"],
            "observed_at": claim["event_time"]
        }

        def unique_object(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("Duplicate JSON key")
                obj[key] = value
            return obj

        details = []

        for ref in verified:
            record = records[ref]

            if record["evidence_type"] != "EXECUTION_RECORD":
                continue

            try:
                payload = json.loads(
                    artifacts[record["artifact_sha256"]],
                    object_pairs_hook=unique_object
                )

                if not isinstance(payload, dict) or set(payload) != {
                    "event", "attestation"
                }:
                    raise ValueError("Invalid execution payload")

            except (ValueError, TypeError, RecursionError):
                return result(
                    "INVALID_EVIDENCE", "EXEC-003",
                    "Malformed execution artifact", [ref]
                )

            detail = qualify_execution(
                payload["event"],
                payload["attestation"],
                execution_policy,
                request
            )
            details.append((ref, detail))

        invalid = [
            ref for ref, d in details
            if d["verdict"] == "INVALID_EVIDENCE"
        ]

        supported = [
            ref for ref, d in details
            if d["verdict"] == "SUPPORTED"
        ]

        if invalid:
            output = result(
                "INVALID_EVIDENCE", "EXEC-003",
                "Invalid execution evidence", invalid
            )
        elif supported:
            output = result(
                "SUPPORTED", "EXEC-005",
                "Trusted observer attests to requested attempt",
                supported
            )
        else:
            output = result(
                "NOT_ESTABLISHED", "EXEC-001",
                "No qualifying execution observation"
            )

        output["execution_details"] = [
            {"evidence_ref": ref, **d}
            for ref, d in details
        ]

        for field in ("authority", "enforcement", "outcome"):
            output[field] = "NOT_ESTABLISHED"

        return output

    if claim["claim_type"] == "AUTHORITY_GRANTED":
        request = {
            "subject": claim["subject"],
            "operation": claim["operation"],
            "target": claim["scope"]["target"],
            "context_id": claim["scope"]["context_id"]
        }

        details = []

        def unique_object(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("Duplicate JSON key")
                obj[key] = value
            return obj

        for ref in verified:
            record = records[ref]

            if record["evidence_type"] != "AUTHORITY_RECORD":
                continue

            try:
                payload = json.loads(
                    artifacts[record["artifact_sha256"]],
                    object_pairs_hook=unique_object
                )

                if not isinstance(payload, dict) or set(payload) != {
                    "grant", "signature"
                }:
                    raise ValueError("Invalid authority payload")

            except (ValueError, TypeError, RecursionError):
                return result(
                    "INVALID_EVIDENCE", "AUTH-007",
                    "Malformed authority artifact", [ref]
                )

            detail = qualify_authority(
                payload["grant"],
                payload["signature"],
                authority_policy,
                request,
                claim["evaluation_time"]
            )
            details.append((ref, detail))

        invalid = [
            ref for ref, d in details
            if d["verdict"] == "INVALID_EVIDENCE"
        ]

        supported = [
            ref for ref, d in details
            if d["verdict"] == "SUPPORTED"
        ]

        if invalid:
            output = result(
                "INVALID_EVIDENCE", "AUTH-007",
                "Invalid authority evidence", invalid
            )
        elif supported:
            output = result(
                "SUPPORTED", "AUTH-003/AUTH-005",
                "Presented grant covers request", supported
            )
        else:
            output = result(
                "NOT_ESTABLISHED", "AUTH-006",
                "No qualifying authority grant"
            )

        output["authority_details"] = [
            {"evidence_ref": ref, **d}
            for ref, d in details
        ]
        output["revocation"] = "NOT_CHECKED"
        output["runtime_authorization"] = "NOT_ESTABLISHED"
        return output

    if claim["claim_type"] == "SIGNER_KEY_AUTHENTICITY":
        if not isinstance(attestations, dict) or not isinstance(trust_store, dict):
            return result(
                "INVALID_EVIDENCE", "ASEF-005",
                "Invalid attestation or trust store"
            )

        statuses = {
            ref: verify_provenance(
                records[ref], attestations.get(ref), trust_store
            )
            for ref in verified
        }

        if any(v in ("INVALID_SIGNATURE", "INVALID_EVIDENCE")
               for v in statuses.values()):
            return result(
                "INVALID_EVIDENCE", "ASEF-005",
                "Signature verification failed", verified
            )

        if any(v != "VERIFIED_KEY_SIGNATURE"
               for v in statuses.values()):
            return result(
                "NOT_ESTABLISHED", "ASEF-005",
                "Trusted key signature not established", verified
            )

        if any(
            attestations[ref]["key_id"] != claim["expected_key_id"]
            for ref in verified
        ):
            return result(
                "CONTRADICTED", "ASEF-010",
                "Verified signer differs from expected signer",
                verified
            )

        return result(
            "SUPPORTED", "ASEF-005",
            "Evidence signatures verified against expected trusted key",
            verified
        )

    if claim["claim_type"] == "CONTENT_INTEGRITY":
        return result(
            "SUPPORTED", "ASEF-004",
            "Artifact bytes match supplied digests",
            verified
        )

    return result(
        "UNSUPPORTED_CLAIM_TYPE", "ASEF-011",
        "No semantic qualification rule implemented",
        verified
    )

if __name__ == "__main__":
    print("CLAIM_SCHEMA_VALID=PASS")
    print("EVIDENCE_SCHEMA_VALID=PASS")
    print("ASEF_ENGINE_LOAD=PASS")

from authority import qualify_authority
from provenance import verify_provenance
import hashlib
import json
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1"

def load_schema(name):
    schema = json.loads(
        (ROOT / "schemas" / name).read_text()
    )
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(
        schema, format_checker=FormatChecker()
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
            authority_policy=None):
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

    if missing or not verified:
        return result(
            "NOT_ESTABLISHED", "ASEF-001",
            "Required evidence unavailable", verified
        )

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

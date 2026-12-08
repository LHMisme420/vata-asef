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

def qualify(claim, records, artifacts):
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

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from asef import qualify, digest, evidence_id

class QualificationTests(unittest.TestCase):

    def setUp(self):
        self.raw = b"synthetic evidence"
        self.record = {
            "schema_version": "0.1",
            "evidence_type": "INTEGRITY_RECORD",
            "producer": "synthetic-test",
            "subject": "agent-001",
            "operation": "read",
            "scope": {
                "target": "synthetic-resource",
                "context_id": "test-001"
            },
            "observed_at": "2026-12-08T12:00:00Z",
            "artifact_sha256": digest(self.raw),
            "media_type": "text/plain"
        }
        self.ref = evidence_id(self.record)
        self.records = {self.ref: self.record}
        self.artifacts = {digest(self.raw): self.raw}
        self.claim = {
            "schema_version": "0.1",
            "claim_id": "claim-001",
            "claim_type": "CONTENT_INTEGRITY",
            "subject": self.record["subject"],
            "operation": self.record["operation"],
            "scope": dict(self.record["scope"]),
            "evidence_refs": [self.ref]
        }

    def verdict(self):
        return qualify(
            self.claim, self.records, self.artifacts
        )["verdict"]

    def test_malformed_claim(self):
        for value in (None, [], 42, "claim"):
            with self.subTest(value=value):
                self.assertEqual(
                    qualify(value, {}, {})["verdict"],
                    "INVALID_EVIDENCE"
                )

    def test_malformed_records(self):
        self.assertEqual(
            qualify(self.claim, None, self.artifacts)["verdict"],
            "INVALID_EVIDENCE"
        )

    def test_malformed_artifacts(self):
        self.assertEqual(
            qualify(self.claim, self.records, [])["verdict"],
            "INVALID_EVIDENCE"
        )

    def test_provenance_qualification(self):
        from provenance import signed_bytes, key_id
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes_raw()
        kid = key_id(public)
        att = {
            "algorithm": "Ed25519",
            "key_id": kid,
            "signature": private.sign(signed_bytes(self.record)).hex()
        }

        self.claim["claim_type"] = "SIGNER_KEY_AUTHENTICITY"
        self.claim["expected_key_id"] = kid

        cases = [
            ("valid", {self.ref: att}, {kid: public}, "SUPPORTED"),
            ("missing", {}, {kid: public}, "NOT_ESTABLISHED"),
            ("unknown", {self.ref: att}, {}, "NOT_ESTABLISHED"),
            ("wrong_key", {self.ref: att}, {kid: bytes(32)}, "INVALID_EVIDENCE"),
            ("malformed", {self.ref: dict(att, signature="00")}, {kid: public}, "INVALID_EVIDENCE"),
            ("invalid", {self.ref: dict(att, signature="00"*64)}, {kid: public}, "INVALID_EVIDENCE"),
        ]

        for name, attestations, trust, expected in cases:
            with self.subTest(name=name):
                actual = qualify(
                    self.claim, self.records, self.artifacts,
                    attestations, trust
                )
                self.assertEqual(actual["verdict"], expected)

        altered = dict(self.record, producer="replacement")
        ref = evidence_id(altered)
        self.claim["evidence_refs"] = [ref]

        actual = qualify(
            self.claim, {ref: altered}, self.artifacts,
            {ref: att}, {kid: public}
        )
        self.assertEqual(actual["verdict"], "INVALID_EVIDENCE")

        self.claim.pop("expected_key_id")
        self.claim["claim_type"] = "AUTHORITY_GRANTED"
        self.claim["evaluation_time"] = "2026-12-08T12:00:00Z"
        self.claim["evidence_refs"] = [self.ref]
        actual = qualify(
            self.claim, self.records, self.artifacts,
            {self.ref: att}, {kid: public}
        )
        self.assertEqual(actual["verdict"], "NOT_ESTABLISHED")

    def test_expected_signer_binding(self):
        from provenance import signed_bytes, key_id
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        expected = Ed25519PrivateKey.generate()
        actual = Ed25519PrivateKey.generate()
        expected_pub = expected.public_key().public_bytes_raw()
        actual_pub = actual.public_key().public_bytes_raw()
        expected_id = key_id(expected_pub)
        actual_id = key_id(actual_pub)

        self.claim["claim_type"] = "SIGNER_KEY_AUTHENTICITY"
        self.claim["expected_key_id"] = expected_id

        att = {
            "algorithm": "Ed25519",
            "key_id": actual_id,
            "signature": actual.sign(signed_bytes(self.record)).hex()
        }

        trust = {
            expected_id: expected_pub,
            actual_id: actual_pub
        }

        result = qualify(
            self.claim, self.records, self.artifacts,
            {self.ref: att}, trust
        )
        self.assertEqual(result["verdict"], "CONTRADICTED")

        self.claim["expected_key_id"] = actual_id
        result = qualify(
            self.claim, self.records, self.artifacts,
            {self.ref: att}, trust
        )
        self.assertEqual(result["verdict"], "SUPPORTED")

        self.claim.pop("expected_key_id")
        self.assertEqual(self.verdict(), "INVALID_EVIDENCE")

    def test_valid_integrity(self):
        self.assertEqual(self.verdict(), "SUPPORTED")

    def test_missing_evidence(self):
        self.records.clear()
        self.assertEqual(self.verdict(), "NOT_ESTABLISHED")

    def test_empty_references(self):
        self.claim["evidence_refs"] = []
        self.assertEqual(self.verdict(), "NOT_ESTABLISHED")

    def test_missing_artifact(self):
        self.artifacts.clear()
        self.assertEqual(self.verdict(), "NOT_ESTABLISHED")

    def test_altered_artifact(self):
        self.artifacts[digest(self.raw)] = b"altered"
        self.assertEqual(self.verdict(), "INVALID_EVIDENCE")

    def test_altered_envelope(self):
        self.record["producer"] = "different-producer"
        self.assertEqual(self.verdict(), "INVALID_EVIDENCE")

    def test_subject_mismatch(self):
        self.claim["subject"] = "another-agent"
        self.assertEqual(self.verdict(), "INVALID_EVIDENCE")

    def test_operation_mismatch(self):
        self.claim["operation"] = "delete"
        self.assertEqual(self.verdict(), "INVALID_EVIDENCE")

    def test_context_mismatch(self):
        self.claim["scope"]["context_id"] = "another-context"
        self.assertEqual(self.verdict(), "INVALID_EVIDENCE")

    def test_duplicate_references(self):
        self.claim["evidence_refs"].append(self.ref)
        self.assertEqual(self.verdict(), "INVALID_EVIDENCE")

    def test_invalid_timestamp(self):
        self.record["observed_at"] = "not-a-date"
        self.assertEqual(self.verdict(), "INVALID_EVIDENCE")

    def test_no_unsupported_security_inference(self):
        for claim_type in (
            "EXECUTION_ATTEMPTED",
            "ENFORCEMENT_OBSERVED",
            "OUTCOME_OBSERVED",
            "CHAIN_COMPLETENESS"
        ):
            with self.subTest(claim_type=claim_type):
                self.claim["claim_type"] = claim_type
                self.assertEqual(
                    self.verdict(), "UNSUPPORTED_CLAIM_TYPE"
                )

    def test_rehashed_artifact_is_not_authenticity(self):
        altered = b"replacement evidence"
        self.record["artifact_sha256"] = digest(altered)
        ref = evidence_id(self.record)
        self.records = {ref: self.record}
        self.artifacts = {digest(altered): altered}
        self.claim["evidence_refs"] = [ref]

        self.assertEqual(self.verdict(), "SUPPORTED")

        self.claim["claim_type"] = "SIGNER_KEY_AUTHENTICITY"
        self.claim["expected_key_id"] = "a" * 64
        self.assertEqual(
            self.verdict(), "NOT_ESTABLISHED"
        )

if __name__ == "__main__":
    unittest.main()

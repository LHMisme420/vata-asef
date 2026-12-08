import json
import unittest
import test_chain

from asef import qualify, digest, evidence_id

class CheckpointScopeTests(unittest.TestCase):

    def setUp(self):
        self.f = test_chain.ChainTests()
        self.f.setUp()

    def evaluate(self, scope, checkpoint=None):
        f = self.f

        if checkpoint is None:
            checkpoint = f.checkpoint

        records = {}
        artifacts = {}

        for kind, payload in (
            ("CHAIN_RECORD", f.rows),
            ("CHECKPOINT_RECORD", {
                "checkpoint": checkpoint,
                "attestation": f.attestation
            })
        ):
            raw = json.dumps(payload).encode()

            record = {
                "schema_version": "0.1",
                "evidence_type": kind,
                "producer": "validation-lab",
                "subject": scope["subject"],
                "operation": scope["operation"],
                "scope": {
                    "target": scope["target"],
                    "context_id": scope["context_id"]
                },
                "observed_at": "2026-12-08T12:00:00Z",
                "artifact_sha256": digest(raw),
                "media_type": "application/json"
            }

            ref = evidence_id(record)
            records[ref] = record
            artifacts[digest(raw)] = raw

        claim = {
            "schema_version": "0.1",
            "claim_id": "scope-challenge",
            "claim_type": "CHAIN_COMPLETENESS",
            "subject": scope["subject"],
            "operation": scope["operation"],
            "scope": {
                "target": scope["target"],
                "context_id": scope["context_id"]
            },
            "chain_id": "chain-001",
            "checkpoint_sequence": 3,
            "checkpoint_key_id": f.kid,
            "evidence_refs": list(records)
        }

        return qualify(
            claim,
            records,
            artifacts,
            checkpoint_policy={"chain-001": f.trust}
        )["verdict"]

    def test_original_scope(self):
        self.assertEqual(
            self.evaluate(self.f.scope), "SUPPORTED"
        )

    def test_individual_scope_substitution(self):
        for field in self.f.scope:
            with self.subTest(field=field):
                scope = dict(self.f.scope)
                scope[field] = "substituted-value"

                self.assertEqual(
                    self.evaluate(scope),
                    "NOT_ESTABLISHED"
                )

    def test_full_scope_substitution(self):
        scope = {
            field: "substituted-value"
            for field in self.f.scope
        }

        self.assertEqual(
            self.evaluate(scope),
            "NOT_ESTABLISHED"
        )

    def test_altered_signed_scope(self):
        scope = dict(
            self.f.scope, context_id="other-context"
        )

        checkpoint = dict(
            self.f.checkpoint, scope=scope
        )

        self.assertEqual(
            self.evaluate(scope, checkpoint),
            "INVALID_EVIDENCE"
        )

    def test_missing_signed_scope(self):
        checkpoint = dict(self.f.checkpoint)
        del checkpoint["scope"]

        self.assertEqual(
            self.evaluate(self.f.scope, checkpoint),
            "INVALID_EVIDENCE"
        )

if __name__ == "__main__":
    unittest.main()

import json
import unittest
import test_chain

from asef import qualify, digest, evidence_id

class ChainIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.f = test_chain.ChainTests()
        self.f.setUp()

    def evaluate(self, expected, rows=None,
                 checkpoint=None, attestation=None,
                 policy=True, sequence=3,
                 wrong_signer=False,
                 wrong_policy_chain=False):

        f = self.f

        rows = f.rows if rows is None else rows
        checkpoint = (
            f.checkpoint if checkpoint is None
            else checkpoint
        )
        attestation = (
            f.attestation if attestation is None
            else attestation
        )

        records = {}
        artifacts = {}

        for kind, payload in (
            ("CHAIN_RECORD", rows),
            ("CHECKPOINT_RECORD", {
                "checkpoint": checkpoint,
                "attestation": attestation
            })
        ):
            raw = json.dumps(payload).encode()

            record = {
                "schema_version": "0.1",
                "evidence_type": kind,
                "producer": "synthetic-chain-observer",
                "subject": "agent-001",
                "operation": "audit",
                "scope": {
                    "target": "ledger-001",
                    "context_id": "context-001"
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
            "claim_id": "chain-claim-001",
            "claim_type": "CHAIN_COMPLETENESS",
            "subject": "agent-001",
            "operation": "audit",
            "scope": {
                "target": "ledger-001",
                "context_id": "context-001"
            },
            "chain_id": "chain-001",
            "checkpoint_sequence": sequence,
            "checkpoint_key_id": (
                "00" * 32 if wrong_signer else f.kid
            ),
            "evidence_refs": list(records)
        }

        trust = {
            "chain-002" if wrong_policy_chain
            else "chain-001": f.trust
        } if policy else None

        output = qualify(
            claim,
            records,
            artifacts,
            checkpoint_policy=trust
        )

        self.assertEqual(output["verdict"], expected)

        for field in (
            "completeness_beyond_checkpoint",
            "event_capture_completeness",
            "underlying_record_availability"
        ):
            self.assertEqual(
                output[field], "NOT_ESTABLISHED"
            )

        return output

    def test_supported_chain(self):
        self.evaluate("SUPPORTED")

    def test_truncated_chain(self):
        self.evaluate(
            "CONTRADICTED", rows=self.f.rows[:-1]
        )

    def test_missing_middle(self):
        self.evaluate(
            "INVALID_EVIDENCE",
            rows=[self.f.rows[0], self.f.rows[2]]
        )

    def test_missing_policy(self):
        self.evaluate(
            "NOT_ESTABLISHED", policy=False
        )

    def test_wrong_policy_chain(self):
        self.evaluate(
            "NOT_ESTABLISHED", wrong_policy_chain=True
        )

    def test_wrong_expected_signer(self):
        self.evaluate(
            "NOT_ESTABLISHED", wrong_signer=True
        )

    def test_stale_checkpoint(self):
        self.evaluate(
            "NOT_ESTABLISHED", sequence=4
        )

    def test_invalid_signature(self):
        self.evaluate(
            "INVALID_EVIDENCE",
            attestation=dict(
                self.f.attestation,
                signature="00" * 64
            )
        )

    def test_empty_presented_chain(self):
        self.evaluate("CONTRADICTED", rows=[])

if __name__ == "__main__":
    unittest.main()

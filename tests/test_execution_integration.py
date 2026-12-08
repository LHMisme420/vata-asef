import json
import unittest
import test_execution

from asef import qualify, digest, evidence_id

class ExecutionIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.fixture = test_execution.ExecutionTests()
        self.fixture.setUp()

    def evaluate(self, event=None, attestation=None,
                 policy=None, event_id=None,
                 evidence_type="EXECUTION_RECORD"):

        f = self.fixture

        raw = json.dumps({
            "event": f.event if event is None else event,
            "attestation": (
                f.attestation if attestation is None
                else attestation
            )
        }).encode()

        record = {
            "schema_version": "0.1",
            "evidence_type": evidence_type,
            "producer": "synthetic-observer",
            "subject": f.request["subject"],
            "operation": f.request["operation"],
            "scope": {
                "target": f.request["target"],
                "context_id": f.request["context_id"]
            },
            "observed_at": f.request["observed_at"],
            "artifact_sha256": digest(raw),
            "media_type": "application/json"
        }

        ref = evidence_id(record)

        claim = {
            "schema_version": "0.1",
            "claim_id": "execution-001",
            "claim_type": "EXECUTION_ATTEMPTED",
            "subject": record["subject"],
            "operation": record["operation"],
            "scope": record["scope"],
            "event_id": event_id or f.request["event_id"],
            "event_time": f.request["observed_at"],
            "evidence_refs": [ref]
        }

        result = qualify(
            claim,
            {ref: record},
            {digest(raw): raw},
            execution_policy=policy
        )

        for field in ("authority", "enforcement", "outcome"):
            self.assertEqual(result[field], "NOT_ESTABLISHED")

        return result["verdict"]

    def test_valid_execution(self):
        self.assertEqual(
            self.evaluate(policy=self.fixture.policy),
            "SUPPORTED"
        )

    def test_missing_policy(self):
        self.assertEqual(
            self.evaluate(),
            "NOT_ESTABLISHED"
        )

    def test_unknown_observer(self):
        self.assertEqual(
            self.evaluate(policy={}),
            "NOT_ESTABLISHED"
        )

    def test_invalid_signature(self):
        attestation = dict(
            self.fixture.attestation,
            signature="00" * 64
        )
        self.assertEqual(
            self.evaluate(
                attestation=attestation,
                policy=self.fixture.policy
            ),
            "INVALID_EVIDENCE"
        )

    def test_wrong_event(self):
        self.assertEqual(
            self.evaluate(
                event_id="different-event",
                policy=self.fixture.policy
            ),
            "NOT_ESTABLISHED"
        )

    def test_authority_record_not_execution(self):
        self.assertEqual(
            self.evaluate(
                evidence_type="AUTHORITY_RECORD",
                policy=self.fixture.policy
            ),
            "NOT_ESTABLISHED"
        )

    def test_rehashed_modified_event(self):
        event = dict(
            self.fixture.event,
            event_id="replacement-event"
        )
        self.assertEqual(
            self.evaluate(
                event=event,
                policy=self.fixture.policy
            ),
            "INVALID_EVIDENCE"
        )

if __name__ == "__main__":
    unittest.main()

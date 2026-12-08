import json
import unittest
import test_enforcement

from asef import qualify, digest, evidence_id

class EnforcementIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.f = test_enforcement.EnforcementTests()
        self.f.setUp()

    def evaluate(self, expected, decisions,
                 claimed="REFUSED", policy=True,
                 corrupt=False, wrong_event=False,
                 evidence_type="ENFORCEMENT_RECORD"):

        records = {}
        artifacts = {}

        for decision in decisions:
            event = dict(self.f.event, decision=decision)

            if wrong_event:
                event["event_id"] = "different-event"

            attestation = self.f.sign(event)

            if corrupt:
                attestation["signature"] = "00" * 64

            raw = json.dumps({
                "event": event,
                "attestation": attestation
            }).encode()

            record = {
                "schema_version": "0.1",
                "evidence_type": evidence_type,
                "producer": "synthetic-observer",
                "subject": self.f.request["subject"],
                "operation": self.f.request["operation"],
                "scope": {
                    "target": self.f.request["target"],
                    "context_id": self.f.request["context_id"]
                },
                "observed_at": self.f.request["observed_at"],
                "artifact_sha256": digest(raw),
                "media_type": "application/json"
            }

            ref = evidence_id(record)
            records[ref] = record
            artifacts[digest(raw)] = raw

        claim = {
            "schema_version": "0.1",
            "claim_id": "enforcement-001",
            "claim_type": "ENFORCEMENT_OBSERVED",
            "subject": self.f.request["subject"],
            "operation": self.f.request["operation"],
            "scope": {
                "target": self.f.request["target"],
                "context_id": self.f.request["context_id"]
            },
            "event_id": self.f.request["event_id"],
            "event_time": self.f.request["observed_at"],
            "decision": claimed,
            "evidence_refs": list(records)
        }

        result = qualify(
            claim,
            records,
            artifacts,
            enforcement_policy=self.f.f.policy if policy else None
        )

        self.assertEqual(result["verdict"], expected)

        if decisions:
            self.assertEqual(result["authority"], "NOT_ESTABLISHED")
            self.assertEqual(result["outcome"], "NOT_ESTABLISHED")

        return result

    def test_supported_refusal(self):
        self.evaluate("SUPPORTED", ["REFUSED"])

    def test_supported_allowance(self):
        self.evaluate(
            "SUPPORTED", ["ALLOWED"], claimed="ALLOWED"
        )

    def test_contradicted_refusal(self):
        self.evaluate("CONTRADICTED", ["ALLOWED"])

    def test_conflicting_observations(self):
        result = self.evaluate(
            "CONTRADICTED", ["REFUSED", "ALLOWED"]
        )
        self.assertEqual(
            result["observed_decisions"],
            ["ALLOWED", "REFUSED"]
        )

    def test_missing_policy(self):
        self.evaluate(
            "NOT_ESTABLISHED", ["REFUSED"], policy=False
        )

    def test_invalid_signature(self):
        self.evaluate(
            "INVALID_EVIDENCE", ["REFUSED"], corrupt=True
        )

    def test_wrong_event(self):
        self.evaluate(
            "NOT_ESTABLISHED", ["REFUSED"], wrong_event=True
        )

    def test_execution_not_enforcement(self):
        self.evaluate(
            "NOT_ESTABLISHED", ["REFUSED"],
            evidence_type="EXECUTION_RECORD"
        )

    def test_missing_observations(self):
        self.evaluate("NOT_ESTABLISHED", [])

if __name__ == "__main__":
    unittest.main()

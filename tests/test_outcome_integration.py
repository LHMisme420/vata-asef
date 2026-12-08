import json
import unittest
import test_outcome

from asef import qualify, digest, evidence_id

class OutcomeIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.f = test_outcome.OutcomeTests()
        self.f.setUp()

    def evaluate(self, expected, statuses,
                 policy=True, corrupt=False,
                 wrong_effect=False,
                 wrong_digest=False,
                 evidence_type="OUTCOME_RECORD"):

        records = {}
        artifacts = {}

        for status in statuses:
            event = dict(
                self.f.event,
                outcome_status=status
            )

            if wrong_effect:
                event["effect_id"] = "different-effect"

            if wrong_digest:
                event["effect_sha256"] = "00" * 32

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
            "claim_id": "outcome-001",
            "claim_type": "OUTCOME_OBSERVED",
            "subject": self.f.request["subject"],
            "operation": self.f.request["operation"],
            "scope": {
                "target": self.f.request["target"],
                "context_id": self.f.request["context_id"]
            },
            "event_id": self.f.request["event_id"],
            "event_time": self.f.request["observed_at"],
            "effect_id": self.f.request["effect_id"],
            "effect_sha256": self.f.request["effect_sha256"],
            "outcome_status": "EFFECT_OBSERVED",
            "evidence_refs": list(records)
        }

        result = qualify(
            claim,
            records,
            artifacts,
            outcome_policy=self.f.f.policy if policy else None
        )

        self.assertEqual(result["verdict"], expected)

        if statuses:
            self.assertFalse(result["external_effect_verified"])

            for field in (
                "authority", "execution", "enforcement"
            ):
                self.assertEqual(
                    result[field], "NOT_ESTABLISHED"
                )

        return result

    def test_supported_outcome(self):
        self.evaluate("SUPPORTED", ["EFFECT_OBSERVED"])

    def test_contradicted_outcome(self):
        self.evaluate(
            "CONTRADICTED", ["NO_EFFECT_OBSERVED"]
        )

    def test_conflicting_outcomes(self):
        self.evaluate(
            "CONTRADICTED",
            ["EFFECT_OBSERVED", "NO_EFFECT_OBSERVED"]
        )

    def test_missing_policy(self):
        self.evaluate(
            "NOT_ESTABLISHED",
            ["EFFECT_OBSERVED"],
            policy=False
        )

    def test_invalid_signature(self):
        self.evaluate(
            "INVALID_EVIDENCE",
            ["EFFECT_OBSERVED"],
            corrupt=True
        )

    def test_wrong_effect(self):
        self.evaluate(
            "NOT_ESTABLISHED",
            ["EFFECT_OBSERVED"],
            wrong_effect=True
        )

    def test_wrong_digest(self):
        self.evaluate(
            "NOT_ESTABLISHED",
            ["EFFECT_OBSERVED"],
            wrong_digest=True
        )

    def test_enforcement_not_outcome(self):
        self.evaluate(
            "NOT_ESTABLISHED",
            ["EFFECT_OBSERVED"],
            evidence_type="ENFORCEMENT_RECORD"
        )

    def test_missing_observations(self):
        self.evaluate("NOT_ESTABLISHED", [])

if __name__ == "__main__":
    unittest.main()

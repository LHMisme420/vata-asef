import hashlib
import unittest
import test_execution

from outcome import qualify_outcome, DOMAIN
from provenance import signed_bytes

class OutcomeTests(unittest.TestCase):

    def setUp(self):
        self.f = test_execution.ExecutionTests()
        self.f.setUp()

        self.request = dict(
            self.f.request,
            outcome_status="EFFECT_OBSERVED",
            effect_id="effect-001",
            effect_sha256=hashlib.sha256(
                b"synthetic external state"
            ).hexdigest()
        )

        self.event = dict(
            self.request,
            domain=DOMAIN,
            schema_version="0.1",
            event_type="OUTCOME_OBSERVED"
        )

        self.attestation = self.sign(self.event)

    def sign(self, event):
        return dict(
            self.f.attestation,
            signature=self.f.key.sign(
                signed_bytes(event)
            ).hex()
        )

    def check(self, expected, **changes):
        args = {
            "event": self.event,
            "attestation": self.attestation,
            "policy": self.f.policy,
            "request": self.request
        }

        args.update(changes)
        result = qualify_outcome(**args)

        self.assertEqual(result["verdict"], expected)
        self.assertFalse(result["external_effect_verified"])

        for field in (
            "authority", "execution", "enforcement"
        ):
            self.assertEqual(
                result[field], "NOT_ESTABLISHED"
            )

        return result

    def test_observed_effect(self):
        result = self.check("SUPPORTED")
        self.assertEqual(
            result["outcome_status"], "EFFECT_OBSERVED"
        )

    def test_no_effect_observed(self):
        event = dict(
            self.event,
            outcome_status="NO_EFFECT_OBSERVED"
        )
        request = dict(
            self.request,
            outcome_status="NO_EFFECT_OBSERVED"
        )

        self.check(
            "SUPPORTED",
            event=event,
            request=request,
            attestation=self.sign(event)
        )

    def test_altered_effect_digest(self):
        self.check(
            "INVALID_EVIDENCE",
            event=dict(
                self.event,
                effect_sha256="00" * 32
            )
        )

    def test_effect_identity_mismatch(self):
        self.check(
            "NOT_ESTABLISHED",
            request=dict(
                self.request,
                effect_id="other-effect"
            )
        )

    def test_effect_digest_mismatch(self):
        self.check(
            "NOT_ESTABLISHED",
            request=dict(
                self.request,
                effect_sha256="00" * 32
            )
        )

    def test_outcome_status_mismatch(self):
        self.check(
            "NOT_ESTABLISHED",
            request=dict(
                self.request,
                outcome_status="NO_EFFECT_OBSERVED"
            )
        )

    def test_invalid_outcome_status(self):
        event = dict(
            self.event,
            outcome_status="UNKNOWN"
        )
        self.check(
            "INVALID_EVIDENCE",
            event=event,
            attestation=self.sign(event)
        )

    def test_invalid_effect_digest(self):
        event = dict(
            self.event,
            effect_sha256="not-a-digest"
        )
        self.check(
            "INVALID_EVIDENCE",
            event=event,
            attestation=self.sign(event)
        )

    def test_unknown_observer(self):
        self.check("NOT_ESTABLISHED", policy={})

    def test_missing_observation(self):
        self.check("NOT_ESTABLISHED", event=None)

    def test_invalid_signature(self):
        self.check(
            "INVALID_EVIDENCE",
            attestation=dict(
                self.attestation,
                signature="00" * 64
            )
        )

    def test_execution_not_outcome(self):
        self.check(
            "INVALID_EVIDENCE",
            event=self.f.event,
            attestation=self.f.attestation
        )

    def test_enforcement_not_outcome(self):
        event = dict(
            self.event,
            domain="VATA-ASEF-ENFORCEMENT-v0.1",
            event_type="ENFORCEMENT_OBSERVED"
        )
        self.check(
            "INVALID_EVIDENCE",
            event=event,
            attestation=self.sign(event)
        )

if __name__ == "__main__":
    unittest.main()

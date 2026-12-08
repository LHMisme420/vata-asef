import unittest
import test_execution

from enforcement import qualify_enforcement, DOMAIN
from provenance import signed_bytes

class EnforcementTests(unittest.TestCase):

    def setUp(self):
        self.f = test_execution.ExecutionTests()
        self.f.setUp()

        self.request = dict(
            self.f.request,
            decision="REFUSED"
        )

        self.event = dict(
            self.request,
            domain=DOMAIN,
            schema_version="0.1",
            event_type="ENFORCEMENT_OBSERVED"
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
        result = qualify_enforcement(**args)

        self.assertEqual(result["verdict"], expected)
        self.assertEqual(result["authority"], "NOT_ESTABLISHED")
        self.assertEqual(result["outcome"], "NOT_ESTABLISHED")

        return result

    def test_refusal(self):
        result = self.check("SUPPORTED")
        self.assertEqual(result["decision"], "REFUSED")

    def test_allowance(self):
        event = dict(self.event, decision="ALLOWED")
        request = dict(self.request, decision="ALLOWED")

        result = self.check(
            "SUPPORTED",
            event=event,
            request=request,
            attestation=self.sign(event)
        )

        self.assertEqual(result["decision"], "ALLOWED")

    def test_altered_decision(self):
        self.check(
            "INVALID_EVIDENCE",
            event=dict(self.event, decision="ALLOWED")
        )

    def test_decision_mismatch(self):
        self.check(
            "NOT_ESTABLISHED",
            request=dict(self.request, decision="ALLOWED")
        )

    def test_unknown_observer(self):
        self.check("NOT_ESTABLISHED", policy={})

    def test_missing_evidence(self):
        self.check("NOT_ESTABLISHED", event=None)

    def test_invalid_decision(self):
        event = dict(self.event, decision="UNKNOWN")
        self.check(
            "INVALID_EVIDENCE",
            event=event,
            attestation=self.sign(event)
        )

    def test_execution_not_enforcement(self):
        event = dict(
            self.event,
            domain=self.f.event["domain"],
            event_type="EXECUTION_ATTEMPTED"
        )

        self.check(
            "INVALID_EVIDENCE",
            event=event,
            attestation=self.sign(event)
        )

    def test_wrong_context(self):
        self.check(
            "NOT_ESTABLISHED",
            request=dict(
                self.request,
                context_id="other-context"
            )
        )

    def test_invalid_signature(self):
        self.check(
            "INVALID_EVIDENCE",
            attestation=dict(
                self.attestation,
                signature="00" * 64
            )
        )

if __name__ == "__main__":
    unittest.main()

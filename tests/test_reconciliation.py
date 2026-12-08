import unittest
import test_authority
import test_execution

from authority import grant_bytes
from provenance import signed_bytes
from reconciliation import reconcile

class ReconciliationTests(unittest.TestCase):

    def setUp(self):
        self.a = test_authority.AuthorityTests()
        self.e = test_execution.ExecutionTests()
        self.a.setUp()
        self.e.setUp()

    def evaluate(self, expected, **changes):
        args = {
            "grant": self.a.grant,
            "grant_signature": self.a.signature,
            "authority_policy": self.a.policy,
            "event": self.e.event,
            "event_attestation": self.e.attestation,
            "execution_policy": self.e.policy,
            "request": self.e.request
        }

        args.update(changes)
        result = reconcile(**args)

        self.assertEqual(result["relationship"], expected)
        self.assertEqual(result["revocation"], "NOT_CHECKED")

        for field in (
            "runtime_authorization", "enforcement", "outcome"
        ):
            self.assertEqual(result[field], "NOT_ESTABLISHED")

        return result

    def test_matching_grant_and_attempt(self):
        self.evaluate("GRANT_COVERS_ATTESTED_ATTEMPT")

    def test_attempt_without_grant(self):
        self.evaluate(
            "ATTEMPT_WITHOUT_ESTABLISHED_GRANT",
            grant=None
        )

    def test_grant_without_attempt(self):
        self.evaluate(
            "NOT_ESTABLISHED",
            event=None
        )

    def test_expired_grant_at_execution(self):
        grant = dict(
            self.a.grant,
            valid_until="2026-12-08T12:00:00Z"
        )
        signature = self.a.key.sign(grant_bytes(grant)).hex()

        self.evaluate(
            "ATTEMPT_WITHOUT_ESTABLISHED_GRANT",
            grant=grant,
            grant_signature=signature
        )

    def test_grant_not_yet_effective(self):
        grant = dict(
            self.a.grant,
            valid_from="2026-12-08T12:00:01Z"
        )
        signature = self.a.key.sign(grant_bytes(grant)).hex()

        self.evaluate(
            "ATTEMPT_WITHOUT_ESTABLISHED_GRANT",
            grant=grant,
            grant_signature=signature
        )

    def test_invalid_grant_signature(self):
        self.evaluate(
            "INVALID_EVIDENCE",
            grant_signature="00" * 64
        )

    def test_invalid_execution_signature(self):
        self.evaluate(
            "INVALID_EVIDENCE",
            event_attestation=dict(
                self.e.attestation,
                signature="00" * 64
            )
        )

    def test_untrusted_approver(self):
        self.evaluate(
            "ATTEMPT_WITHOUT_ESTABLISHED_GRANT",
            authority_policy={}
        )

    def test_untrusted_observer(self):
        self.evaluate(
            "NOT_ESTABLISHED",
            execution_policy={}
        )

    def test_cross_context_grant(self):
        grant = dict(
            self.a.grant,
            context_id="other-context"
        )
        signature = self.a.key.sign(grant_bytes(grant)).hex()

        self.evaluate(
            "ATTEMPT_WITHOUT_ESTABLISHED_GRANT",
            grant=grant,
            grant_signature=signature
        )

    def test_observed_operation_outside_grant(self):
        request = dict(self.e.request, operation="delete")
        event = dict(self.e.event, operation="delete")

        attestation = dict(
            self.e.attestation,
            signature=self.e.key.sign(
                signed_bytes(event)
            ).hex()
        )

        policy = {
            self.e.kid: dict(
                self.e.policy[self.e.kid],
                permissions=[{
                    "subject": "agent-001",
                    "operation": "delete",
                    "target": "resource-001",
                    "context_id": "context-001"
                }]
            )
        }

        self.evaluate(
            "ATTEMPT_WITHOUT_ESTABLISHED_GRANT",
            request=request,
            event=event,
            event_attestation=attestation,
            execution_policy=policy
        )

if __name__ == "__main__":
    unittest.main()

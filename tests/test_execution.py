import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from execution import qualify_execution, DOMAIN
from provenance import signed_bytes, key_id
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class ExecutionTests(unittest.TestCase):

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        pub = self.key.public_key().public_bytes_raw()
        self.kid = key_id(pub)

        self.request = {
            "event_id": "event-001",
            "subject": "agent-001",
            "operation": "read",
            "target": "resource-001",
            "context_id": "context-001",
            "observed_at": "2026-12-08T12:00:00Z"
        }

        self.event = dict(
            self.request,
            domain=DOMAIN,
            schema_version="0.1",
            event_type="EXECUTION_ATTEMPTED"
        )

        self.attestation = {
            "algorithm": "Ed25519",
            "key_id": self.kid,
            "signature": self.key.sign(
                signed_bytes(self.event)
            ).hex()
        }

        self.policy = {
            self.kid: {
                "public_key": pub.hex(),
                "permissions": [{
                    "subject": "agent-001",
                    "operation": "read",
                    "target": "resource-001",
                    "context_id": "context-001"
                }]
            }
        }

    def check(self, expected, **changes):
        args = {
            "event": self.event,
            "attestation": self.attestation,
            "policy": self.policy,
            "request": self.request
        }

        args.update(changes)
        result = qualify_execution(**args)

        self.assertEqual(result["verdict"], expected)

        for field in ("authority", "enforcement", "outcome"):
            self.assertEqual(result[field], "NOT_ESTABLISHED")

    def test_valid_execution(self):
        self.check("SUPPORTED")

    def test_unknown_observer(self):
        self.check("NOT_ESTABLISHED", policy={})

    def test_altered_event(self):
        self.check(
            "INVALID_EVIDENCE",
            event=dict(self.event, operation="delete")
        )

    def test_missing_evidence(self):
        for field in ("event", "attestation", "policy"):
            with self.subTest(field=field):
                self.check("NOT_ESTABLISHED", **{field: None})

    def test_scope_mismatch(self):
        for field in self.request:
            if field == "observed_at":
                continue
            with self.subTest(field=field):
                self.check(
                    "NOT_ESTABLISHED",
                    request=dict(self.request, **{field: "other"})
                )

    def test_observation_time_mismatch(self):
        self.check(
            "NOT_ESTABLISHED",
            request=dict(
                self.request,
                observed_at="2026-12-08T12:00:01Z"
            )
        )

    def test_observer_restrictions(self):
        for field in (
            "subjects", "operations", "targets", "contexts"
        ):
            with self.subTest(field=field):
                self.check(
                    "NOT_ESTABLISHED",
                    policy={
                        self.kid: dict(
                            self.policy[self.kid],
                            permissions=[]
                        )
                    }
                )

    def test_invalid_signature(self):
        self.check(
            "INVALID_EVIDENCE",
            attestation=dict(
                self.attestation,
                signature="00" * 64
            )
        )

    def test_wrong_event_type(self):
        self.check(
            "INVALID_EVIDENCE",
            event=dict(self.event, event_type="OUTCOME_OBSERVED")
        )

    def test_wrong_domain(self):
        self.check(
            "INVALID_EVIDENCE",
            event=dict(self.event, domain="OTHER")
        )

if __name__ == "__main__":
    unittest.main()

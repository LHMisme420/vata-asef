import unittest
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat
)

from provenance import signed_bytes
from control_coverage import qualify_control_coverage


class ControlCoverageTests(unittest.TestCase):

    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        public = self.private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

        self.kid = hashlib.sha256(public).hexdigest()
        self.required = {}
        self.receipts = {}
        permissions = []

        for control in ("security-check", "policy-check"):
            request = {
                "event_id": "commit-001:" + control,
                "subject": "ci-runner",
                "operation": control,
                "target": "repository",
                "context_id": "clone-B:commit-001",
                "observed_at": "2026-12-08T12:00:00Z"
            }

            event = dict(
                request,
                domain="VATA-ASEF-EXECUTION-v0.1",
                schema_version="0.1",
                event_type="EXECUTION_ATTEMPTED"
            )

            attestation = {
                "algorithm": "Ed25519",
                "key_id": self.kid,
                "signature": self.private.sign(
                    signed_bytes(event)
                ).hex()
            }

            self.required[control] = request

            self.receipts[control] = {
                "event": event,
                "attestation": attestation
            }

            permissions.append({
                k: request[k] for k in (
                    "subject", "operation",
                    "target", "context_id"
                )
            })

        self.policy = {
            self.kid: {
                "public_key": public.hex(),
                "permissions": permissions
            }
        }

    def evaluate(self):
        return qualify_control_coverage(
            self.required, self.receipts, self.policy
        )

    def test_all_required_controls_observed(self):
        self.assertEqual(
            self.evaluate()["verdict"], "SUPPORTED"
        )

    def test_missing_check_cannot_pass(self):
        del self.receipts["security-check"]
        result = self.evaluate()
        self.assertEqual(
            result["verdict"], "NOT_ESTABLISHED"
        )
        self.assertEqual(result["supported_count"], 1)
        self.assertEqual(result["missing_count"], 1)

    def test_no_receipts_cannot_pass(self):
        self.receipts.clear()
        self.assertEqual(
            self.evaluate()["verdict"], "NOT_ESTABLISHED"
        )

    def test_altered_receipt_rejected(self):
        self.receipts["security-check"]["attestation"][
            "signature"
        ] = "00" * 64

        self.assertEqual(
            self.evaluate()["verdict"], "INVALID_EVIDENCE"
        )

    def test_missing_trust_cannot_pass(self):
        self.policy.clear()
        self.assertEqual(
            self.evaluate()["verdict"], "NOT_ESTABLISHED"
        )

    def test_other_clone_receipt_cannot_pass(self):
        event = self.receipts["security-check"]["event"]
        event["context_id"] = "clone-A:commit-001"

        self.receipts["security-check"]["attestation"][
            "signature"
        ] = self.private.sign(signed_bytes(event)).hex()

        self.policy[self.kid]["permissions"].append({
            k: event[k] for k in (
                "subject", "operation",
                "target", "context_id"
            )
        })

        self.assertEqual(
            self.evaluate()["verdict"], "NOT_ESTABLISHED"
        )

    def test_empty_requirements_cannot_pass(self):
        self.required.clear()
        self.assertEqual(
            self.evaluate()["verdict"], "INVALID_EVIDENCE"
        )

    def test_no_effectiveness_inference(self):
        result = self.evaluate()

        self.assertEqual(
            result["control_effectiveness"],
            "NOT_ESTABLISHED"
        )

        self.assertEqual(
            result["control_installation"],
            "NOT_ESTABLISHED"
        )

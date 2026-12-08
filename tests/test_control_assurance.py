import hashlib
import subprocess
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat
)

import test_control_inspection as inspection_fixture
from control_assurance import qualify_control_assurance
from provenance import signed_bytes


class AssuranceTests(unittest.TestCase):

    def setUp(self):
        self.f = inspection_fixture.ControlInspectionTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

        self.private = Ed25519PrivateKey.generate()
        pub = self.private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self.kid = hashlib.sha256(pub).hexdigest()
        self.keys = {self.kid: pub}

        self.head = self.f.git(
            "-C", str(self.f.a), "rev-parse", "HEAD"
        ).decode().strip()

        self.context = "controlled-clone-a"
        self.name = "pre-commit"

        request = {
            "event_id": "control-test-001",
            "subject": "control-observer",
            "operation": self.name,
            "target": self.head,
            "context_id": self.context,
            "observed_at": "2026-12-08T12:00:00Z"
        }

        self.manifest = {
            "domain": "VATA-ASEF-CONTROL-POLICY-v0.1",
            "schema_version": "0.1",
            "context_id": self.context,
            "head": self.head,
            "controls": self.f.required,
            "requests": {self.name: request}
        }

        self.signature = self.sign(self.manifest)

        self.policy = {
            self.kid: {
                "public_key": pub.hex(),
                "permissions": [
                    {
                        "subject": "control-observer",
                        "operation": operation,
                        "target": self.head,
                        "context_id": self.context
                    }
                    for operation in (
                        self.name, "negative-control-test"
                    )
                ]
            }
        }

    def sign(self, event):
        return {
            "algorithm": "Ed25519",
            "key_id": self.kid,
            "signature": self.private.sign(
                signed_bytes(event)
            ).hex()
        }

    def evaluate(self, repo=None, **overrides):
        args = {
            "repository": repo or self.f.a,
            "manifest": self.manifest,
            "signature": self.signature,
            "trusted_policy_keys": self.keys,
            "expected_context": self.context,
            "receipts": {},
            "observer_policy": self.policy,
            "outcomes": {}
        }
        args.update(overrides)
        return qualify_control_assurance(**args)

    def commit_attempt(self, repo, bypass=False):
        cmd = [
            "git", "-C", str(repo),
            "-c", "user.name=ASEF",
            "-c", "user.email=asef@example.invalid",
            "-c", "commit.gpgsign=false",
            "commit", "--allow-empty",
            "-m", "Controlled enforcement test"
        ]
        if bypass:
            cmd.append("--no-verify")

        return subprocess.run(
            cmd, capture_output=True, timeout=10
        )

    def test_signed_policy_accepted(self):
        self.assertEqual(
            self.evaluate()["policy"], "SUPPORTED"
        )

    def test_tampered_policy_rejected(self):
        self.manifest["context_id"] = "modified"
        self.assertEqual(
            self.evaluate()["verdict"], "INVALID_EVIDENCE"
        )

    def test_unknown_policy_signer(self):
        self.assertEqual(
            self.evaluate(
                trusted_policy_keys={}
            )["verdict"], "NOT_ESTABLISHED"
        )

    def test_wrong_context(self):
        self.assertEqual(
            self.evaluate(
                expected_context="other-clone"
            )["verdict"], "NOT_ESTABLISHED"
        )

    def test_missing_receipts_cannot_pass(self):
        self.assertEqual(
            self.evaluate()["verdict"], "NOT_ESTABLISHED"
        )

    def test_missing_installation_contradicts(self):
        self.assertEqual(
            self.evaluate(self.f.b)["verdict"],
            "CONTRADICTED"
        )

    def test_actual_hook_refuses_commit(self):
        attempt = self.commit_attempt(self.f.a)
        self.assertNotEqual(attempt.returncode, 0)
        self.assertEqual(
            self.f.git(
                "-C", str(self.f.a), "rev-parse", "HEAD"
            ).decode().strip(),
            self.head
        )

    def test_missing_hook_allows_commit(self):
        self.assertEqual(
            self.commit_attempt(self.f.b).returncode, 0
        )

    def test_local_hook_can_be_bypassed(self):
        self.assertEqual(
            self.commit_attempt(
                self.f.a, bypass=True
            ).returncode, 0
        )

    def test_no_continuous_enforcement_inference(self):
        self.assertEqual(
            self.evaluate()["continuous_enforcement"],
            "NOT_ESTABLISHED"
        )

    def test_missing_enforcement_cannot_pass(self):
        self.assertEqual(
            self.evaluate()["enforcement"],
            "NOT_ESTABLISHED"
        )

    def complete_evidence(self, decision="REFUSED"):
        import json

        request = self.manifest["requests"][self.name]

        event = dict(
            request,
            domain="VATA-ASEF-EXECUTION-v0.1",
            schema_version="0.1",
            event_type="EXECUTION_ATTEMPTED"
        )

        receipt = {
            "event": event,
            "attestation": self.sign(event)
        }

        digest = hashlib.sha256(json.dumps(
            receipt, sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False
        ).encode("ascii")).hexdigest()

        outcome = dict(
            request,
            domain="VATA-ASEF-CONTROL-RESULT-v0.1",
            schema_version="0.1",
            status="PASSED",
            execution_sha256=digest
        )

        enforcement = {
            "domain": "VATA-ASEF-CONTROL-ENFORCEMENT-v0.1",
            "schema_version": "0.1",
            "context_id": self.context,
            "subject": "control-observer",
            "operation": "negative-control-test",
            "target": self.head,
            "policy_sha256": hashlib.sha256(
                signed_bytes(self.manifest)
            ).hexdigest(),
            "decisions": {self.name: decision}
        }

        return {
            "receipts": {self.name: receipt},
            "outcomes": {
                self.name: {
                    "event": outcome,
                    "attestation": self.sign(outcome)
                }
            },
            "enforcement_event": enforcement,
            "enforcement_signature": self.sign(enforcement)
        }

    def test_complete_assurance(self):
        result = self.evaluate(**self.complete_evidence())
        self.assertEqual(
            result["verdict"], "SUPPORTED", result
        )

    def test_signed_enforcement_failure(self):
        result = self.evaluate(
            **self.complete_evidence("ALLOWED")
        )
        self.assertEqual(
            result["verdict"], "CONTRADICTED", result
        )

    def test_tampered_enforcement(self):
        evidence = self.complete_evidence()
        evidence["enforcement_event"]["decisions"][
            self.name
        ] = "ALLOWED"
        self.assertEqual(
            self.evaluate(**evidence)["verdict"],
            "INVALID_EVIDENCE"
        )

    def test_complete_receipts_missing_installation(self):
        self.assertEqual(
            self.evaluate(
                self.f.b, **self.complete_evidence()
            )["verdict"],
            "CONTRADICTED"
        )

    def test_wrong_enforcement_policy_binding(self):
        evidence = self.complete_evidence()
        event = evidence["enforcement_event"]
        event["policy_sha256"] = "0" * 64
        evidence["enforcement_signature"] = self.sign(event)
        self.assertEqual(
            self.evaluate(**evidence)["verdict"],
            "NOT_ESTABLISHED"
        )

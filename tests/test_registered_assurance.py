import copy
import hashlib
import inspect
import unittest

import test_control_assurance as assurance_fixture
import test_signer_registry as registry_fixture

from signer_registry import DOMAIN, ENROLLMENT, registry_digest
from control_assurance import qualify_registered_control_assurance


class RegisteredAssuranceTests(unittest.TestCase):

    def setUp(self):
        self.f = assurance_fixture.AssuranceTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey
        )

        self.authority = Ed25519PrivateKey.generate()
        self.now = "2026-12-08T12:00:00Z"

        self.registry = {
            "domain": DOMAIN,
            "schema_version": "0.1",
            "registry_id": "asef-integration",
            "sequence": 1,
            "issued_at": "2026-12-08T00:00:00Z",
            "expires_at": "2026-12-09T00:00:00Z",
            "keys": {}
        }

        self.enroll(
            self.f.private,
            self.f.policy[self.f.kid]["permissions"]
        )

    def enroll(self, private, permissions, replaces=None,
               start="2026-12-01T00:00:00Z",
               end="2027-01-01T00:00:00Z"):

        kid = registry_fixture.key_id(private)

        entry = {
            "identity": "control-observer",
            "public_key": registry_fixture.public(private).hex(),
            "permissions": permissions,
            "status": "ACTIVE",
            "valid_from": start,
            "valid_until": end,
            "replaces": replaces
        }

        enrollment = {
            "domain": ENROLLMENT,
            "registry_id": self.registry["registry_id"],
            "key_id": kid,
            **{k: v for k, v in entry.items() if k != "status"}
        }

        entry["enrollment_proof"] = registry_fixture.sign(
            private, enrollment
        )

        self.registry["keys"][kid] = entry
        return kid

    def evaluate(self, **overrides):
        args = {
            "repository": self.f.f.a,
            "manifest": self.f.manifest,
            "signature": self.f.signature,
            "trusted_policy_keys": self.f.keys,
            "expected_context": self.f.context,
            "registry": self.registry,
            "registry_signature": registry_fixture.sign(
                self.authority, self.registry
            ),
            "registry_authority_keys": {
                registry_fixture.key_id(self.authority):
                registry_fixture.public(self.authority)
            },
            "expected_registry_digest": registry_digest(
                self.registry
            ),
            "evaluation_time": self.now,
            **self.f.complete_evidence()
        }

        args.update(overrides)
        return qualify_registered_control_assurance(**args)

    def test_active_registered_signer_passes(self):
        result = self.evaluate()
        self.assertEqual(result["verdict"], "SUPPORTED", result)

    def test_revoked_signer_blocks_assurance(self):
        self.registry["keys"][self.f.kid]["status"] = "REVOKED"
        result = self.evaluate()
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertEqual(
            result["signer_diagnostics"]["execution:pre-commit"]["status"],
            "REVOKED"
        )

    def test_retired_signer_blocks_assurance(self):
        self.registry["keys"][self.f.kid]["status"] = "RETIRED"
        result = self.evaluate()
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")

    def test_expired_signer_blocks_assurance(self):
        self.enroll(
            self.f.private,
            self.f.policy[self.f.kid]["permissions"],
            end="2026-12-07T00:00:00Z"
        )

        result = self.evaluate()
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertEqual(
            result["signer_diagnostics"]["execution:pre-commit"]["status"],
            "EXPIRED"
        )

    def test_missing_checkpoint_blocks_assurance(self):
        result = self.evaluate(expected_registry_digest=None)
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertIsNone(result["assurance"])

    def test_wrong_checkpoint_blocks_assurance(self):
        result = self.evaluate(expected_registry_digest="0" * 64)
        self.assertEqual(result["verdict"], "CONTRADICTED")
        self.assertIsNone(result["assurance"])

    def test_registry_rollback_blocks_assurance(self):
        old = copy.deepcopy(self.registry)
        self.registry["sequence"] += 1
        self.registry["keys"][self.f.kid]["status"] = "REVOKED"

        result = self.evaluate(
            registry=old,
            registry_signature=registry_fixture.sign(
                self.authority, old
            )
        )

        self.assertEqual(
            result["registry_status"], "CHECKPOINT_MISMATCH"
        )
        self.assertNotEqual(result["verdict"], "SUPPORTED")

    def test_unknown_registry_authority_blocks_assurance(self):
        result = self.evaluate(registry_authority_keys={})
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")

    def test_no_observer_policy_override(self):
        self.assertNotIn(
            "observer_policy",
            inspect.signature(
                qualify_registered_control_assurance
            ).parameters
        )

    def test_rotated_signer_passes(self):
        import json

        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey
        )

        old = self.f.kid
        replacement = Ed25519PrivateKey.generate()

        self.registry["keys"][old]["status"] = "RETIRED"

        self.enroll(
            replacement,
            self.f.policy[old]["permissions"],
            replaces=old,
            start="2026-12-08T00:00:00Z"
        )

        evidence = self.f.complete_evidence()

        receipt = evidence["receipts"]["pre-commit"]
        receipt["attestation"] = registry_fixture.sign(
            replacement, receipt["event"]
        )

        outcome = evidence["outcomes"]["pre-commit"]

        outcome["event"]["execution_sha256"] = hashlib.sha256(
            json.dumps(
                receipt, sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True, allow_nan=False
            ).encode("ascii")
        ).hexdigest()

        outcome["attestation"] = registry_fixture.sign(
            replacement, outcome["event"]
        )

        evidence["enforcement_signature"] = registry_fixture.sign(
            replacement, evidence["enforcement_event"]
        )

        result = self.evaluate(**evidence)
        self.assertEqual(result["verdict"], "SUPPORTED", result)

    def test_invalid_signature_blocks_assurance(self):
        evidence = self.f.complete_evidence()
        evidence["receipts"]["pre-commit"]["attestation"][
            "signature"
        ] = "00" * 64

        result = self.evaluate(**evidence)
        self.assertEqual(result["verdict"], "INVALID_EVIDENCE")

    def test_unknown_signer_blocks_assurance(self):
        self.registry["keys"].clear()
        result = self.evaluate()
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertEqual(
            result["signer_diagnostics"]["execution:pre-commit"]["status"],
            "UNKNOWN_KEY"
        )

import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat
)

from provenance import signed_bytes
from signer_registry import (
    DOMAIN, ENROLLMENT, registry_digest,
    qualify_registry, qualify_registered_signature
)


def public(private):
    return private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )


def key_id(private):
    return hashlib.sha256(public(private)).hexdigest()


def sign(private, event):
    return {
        "algorithm": "Ed25519",
        "key_id": key_id(private),
        "signature": private.sign(signed_bytes(event)).hex()
    }


class SignerRegistryTests(unittest.TestCase):

    def setUp(self):
        self.authority = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.kid = key_id(self.signer)
        self.now = "2026-12-08T12:00:00Z"

        self.event = {
            "subject": "ci-runner",
            "operation": "security-check",
            "target": "repository",
            "context_id": "clone-a"
        }

        self.registry = {
            "domain": DOMAIN,
            "schema_version": "0.1",
            "registry_id": "vata-test",
            "sequence": 1,
            "issued_at": "2026-12-08T00:00:00Z",
            "expires_at": "2026-12-09T00:00:00Z",
            "keys": {}
        }

        self.add_signer(self.signer)

    def add_signer(self, private, replaces=None,
                   start="2026-12-01T00:00:00Z",
                   end="2027-01-01T00:00:00Z"):

        kid = key_id(private)

        entry = {
            "identity": "ci-observer",
            "public_key": public(private).hex(),
            "permissions": [dict(self.event)],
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

        entry["enrollment_proof"] = sign(private, enrollment)
        self.registry["keys"][kid] = entry

    def evaluate(self, **overrides):
        args = {
            "registry": self.registry,
            "signature": sign(self.authority, self.registry),
            "authority_keys": {
                key_id(self.authority): public(self.authority)
            },
            "expected_digest": registry_digest(self.registry),
            "evaluation_time": self.now
        }
        args.update(overrides)
        return qualify_registry(**args)

    def receipt(self, private=None):
        private = private or self.signer
        return qualify_registered_signature(
            self.event, sign(private, self.event),
            self.evaluate()
        )

    def test_approved_enrollment(self):
        self.assertEqual(self.receipt()["verdict"], "SUPPORTED")

    def test_unknown_signer(self):
        self.assertEqual(
            self.receipt(Ed25519PrivateKey.generate())["status"],
            "UNKNOWN_KEY"
        )

    def test_revoked_signer(self):
        self.registry["keys"][self.kid]["status"] = "REVOKED"
        self.assertEqual(self.receipt()["status"], "REVOKED")

    def test_retired_signer(self):
        self.registry["keys"][self.kid]["status"] = "RETIRED"
        self.assertEqual(self.receipt()["status"], "RETIRED")

    def test_expired_signer(self):
        self.add_signer(
            self.signer, end="2026-12-07T00:00:00Z"
        )
        self.assertEqual(self.receipt()["status"], "EXPIRED")

    def test_future_signer(self):
        self.add_signer(
            self.signer, start="2026-12-09T00:00:00Z"
        )
        self.assertEqual(
            self.receipt()["status"], "NOT_YET_VALID"
        )

    def test_rotation(self):
        self.registry["keys"][self.kid]["status"] = "RETIRED"
        replacement = Ed25519PrivateKey.generate()
        self.add_signer(
            replacement, replaces=self.kid,
            start="2026-12-08T00:00:00Z"
        )
        self.assertEqual(self.receipt()["status"], "RETIRED")
        self.assertEqual(
            self.receipt(replacement)["verdict"], "SUPPORTED"
        )

    def test_rotation_requires_old_key_retirement(self):
        self.add_signer(
            Ed25519PrivateKey.generate(),
            replaces=self.kid,
            start="2026-12-08T00:00:00Z"
        )
        self.assertEqual(
            self.evaluate()["verdict"], "INVALID_EVIDENCE"
        )

    def test_registry_tampering(self):
        signature = sign(self.authority, self.registry)
        self.registry["sequence"] += 1
        self.assertEqual(
            self.evaluate(signature=signature)["verdict"],
            "INVALID_EVIDENCE"
        )

    def test_unknown_registry_authority(self):
        self.assertEqual(
            self.evaluate(authority_keys={})["registry_status"],
            "UNKNOWN_KEY"
        )

    def test_checkpoint_required(self):
        self.assertEqual(
            self.evaluate(expected_digest=None)["registry_status"],
            "CHECKPOINT_MISSING"
        )

    def test_registry_rollback(self):
        import copy
        old = copy.deepcopy(self.registry)
        self.registry["sequence"] += 1
        self.registry["keys"][self.kid]["status"] = "REVOKED"
        result = self.evaluate(
            registry=old,
            signature=sign(self.authority, old)
        )
        self.assertEqual(
            result["registry_status"], "CHECKPOINT_MISMATCH"
        )
        self.assertEqual(result["observer_policy"], {})

    def test_expired_registry(self):
        self.assertEqual(
            self.evaluate(
                evaluation_time="2026-12-09T00:00:00Z"
            )["registry_status"],
            "REGISTRY_OUTSIDE_VALIDITY"
        )

    def test_invalid_proof_of_possession(self):
        self.registry["keys"][self.kid]["enrollment_proof"][
            "signature"
        ] = "00" * 64
        self.assertEqual(
            self.evaluate()["registry_status"],
            "ENROLLMENT_PROOF_INVALID"
        )

    def test_identity_substitution(self):
        self.registry["keys"][self.kid]["identity"] = "other"
        self.assertEqual(
            self.evaluate()["registry_status"],
            "ENROLLMENT_PROOF_INVALID"
        )

    def test_no_independent_identity_overclaim(self):
        result = self.evaluate()
        self.assertFalse(result["independent_identity_verified"])
        self.assertEqual(
            result["identity_assurance"], "AUTHORITY_ATTESTED"
        )

    def test_invalid_receipt_signature(self):
        signature = sign(self.signer, self.event)
        signature["signature"] = "00" * 64
        result = qualify_registered_signature(
            self.event, signature, self.evaluate()
        )
        self.assertEqual(result["status"], "INVALID_SIGNATURE")

    def test_unauthorized_scope(self):
        registry_result = self.evaluate()
        event = dict(self.event, context_id="other-clone")
        result = qualify_registered_signature(
            event, sign(self.signer, event), registry_result
        )
        self.assertEqual(
            result["status"], "UNAUTHORIZED_SIGNER_SCOPE"
        )

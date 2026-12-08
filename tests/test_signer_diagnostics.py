import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat
)

import test_control_coverage as coverage_fixture
import test_control_results as result_fixture
import test_control_assurance as assurance_fixture

from control_coverage import qualify_control_results
from provenance import signed_bytes


def unknown_signature(event):
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    return {
        "algorithm": "Ed25519",
        "key_id": hashlib.sha256(public).hexdigest(),
        "signature": private.sign(signed_bytes(event)).hex()
    }


class SignerDiagnosticsTests(unittest.TestCase):

    def setUp(self):
        self.f = coverage_fixture.ControlCoverageTests()
        self.f.setUp()
        self.name = "security-check"

    def test_unknown_signer_is_not_missing(self):
        receipt = self.f.receipts[self.name]
        receipt["attestation"] = unknown_signature(receipt["event"])
        result = self.f.evaluate()
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertEqual(result["missing_count"], 0)
        self.assertEqual(result["unknown_key_count"], 1)
        self.assertEqual(
            result["controls"][self.name]["provenance_status"],
            "UNKNOWN_KEY"
        )

    def test_missing_receipt_distinguished(self):
        del self.f.receipts[self.name]
        result = self.f.evaluate()
        self.assertEqual(result["missing_count"], 1)
        self.assertEqual(result["unknown_key_count"], 0)
        self.assertEqual(
            result["controls"][self.name]["provenance_status"],
            "MISSING_RECEIPT"
        )

    def test_invalid_signature_distinguished(self):
        self.f.receipts[self.name]["attestation"]["signature"] = "00" * 64
        result = self.f.evaluate()
        self.assertEqual(result["verdict"], "INVALID_EVIDENCE")
        self.assertEqual(
            result["controls"][self.name]["provenance_status"],
            "INVALID_SIGNATURE"
        )

    def test_unauthorized_scope_distinguished(self):
        self.f.policy[self.f.kid]["permissions"] = []
        result = self.f.evaluate()
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertEqual(
            result["controls"][self.name]["provenance_status"],
            "UNAUTHORIZED_SIGNER_SCOPE"
        )

    def test_malformed_unknown_signature_rejected(self):
        receipt = self.f.receipts[self.name]
        receipt["attestation"] = unknown_signature(receipt["event"])
        receipt["attestation"]["signature"] = "malformed"
        self.assertEqual(
            self.f.evaluate()["verdict"], "INVALID_EVIDENCE"
        )

    def test_unknown_result_signer(self):
        f = result_fixture.ControlResultTests()
        f.setUp()
        outcome = f.outcomes[self.name]
        outcome["attestation"] = unknown_signature(outcome["event"])
        result = qualify_control_results(
            f.f.required, f.f.receipts, f.f.policy, f.outcomes
        )
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertEqual(
            result["result_diagnostics"][self.name]["provenance_status"],
            "UNKNOWN_KEY"
        )

    def test_unknown_policy_signer(self):
        f = assurance_fixture.AssuranceTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        result = f.evaluate(
            signature=unknown_signature(f.manifest)
        )
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertEqual(
            result["policy_provenance_status"], "UNKNOWN_KEY"
        )

    def test_unknown_enforcement_signer(self):
        f = assurance_fixture.AssuranceTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        evidence = f.complete_evidence()
        evidence["enforcement_signature"] = unknown_signature(
            evidence["enforcement_event"]
        )
        result = f.evaluate(**evidence)
        self.assertEqual(result["verdict"], "NOT_ESTABLISHED")
        self.assertEqual(
            result["enforcement_provenance_status"], "UNKNOWN_KEY"
        )

    def test_trusted_signer_still_passes(self):
        result = self.f.evaluate()
        self.assertEqual(result["verdict"], "SUPPORTED")
        self.assertEqual(
            result["controls"][self.name]["provenance_status"],
            "VERIFIED_KEY_SIGNATURE"
        )

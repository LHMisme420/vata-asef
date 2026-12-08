import unittest
import hashlib
import json

import test_control_coverage as coverage_fixture
from control_coverage import qualify_control_results
from provenance import signed_bytes


class ControlResultTests(unittest.TestCase):

    def setUp(self):
        self.f = coverage_fixture.ControlCoverageTests()
        self.f.setUp()
        self.outcomes = {}

        for name in self.f.required:
            self.set_result(name, "PASSED")

    def set_result(self, name, status):
        receipt = self.f.receipts.get(name)

        digest = hashlib.sha256(json.dumps(
            receipt, sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False
        ).encode("ascii")).hexdigest() if receipt else None

        event = dict(
            self.f.required[name],
            domain="VATA-ASEF-CONTROL-RESULT-v0.1",
            schema_version="0.1",
            status=status,
            execution_sha256=digest
        )

        self.outcomes[name] = {
            "event": event,
            "attestation": {
                "algorithm": "Ed25519",
                "key_id": self.f.kid,
                "signature": self.f.private.sign(
                    signed_bytes(event)
                ).hex()
            }
        }

    def evaluate(self):
        return qualify_control_results(
            self.f.required,
            self.f.receipts,
            self.f.policy,
            self.outcomes
        )["verdict"]

    def test_all_passed(self):
        self.assertEqual(self.evaluate(), "SUPPORTED")

    def test_missing_result(self):
        del self.outcomes["security-check"]
        self.assertEqual(self.evaluate(), "NOT_ESTABLISHED")

    def test_failed_control(self):
        self.set_result("security-check", "FAILED")
        self.assertEqual(self.evaluate(), "CONTRADICTED")

    def test_skipped_control(self):
        del self.f.receipts["security-check"]
        self.set_result("security-check", "SKIPPED")
        self.assertEqual(self.evaluate(), "CONTRADICTED")

    def test_missing_execution(self):
        del self.f.receipts["security-check"]
        self.assertEqual(self.evaluate(), "NOT_ESTABLISHED")

    def test_tampered_result(self):
        self.outcomes["security-check"]["event"]["status"] = "FAILED"
        self.assertEqual(self.evaluate(), "INVALID_EVIDENCE")

    def test_failure_not_hidden_by_missing_result(self):
        self.set_result("security-check", "FAILED")
        del self.outcomes["policy-check"]
        self.assertEqual(self.evaluate(), "CONTRADICTED")

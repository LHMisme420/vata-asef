import json
import unittest
from pathlib import Path

from authscan_adapter import qualify_authscan
from mcp_authscan.report_verify import _load_keys

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures/authscan"


class AuthScanAdapterTests(unittest.TestCase):

    def setUp(self):
        self.keys = _load_keys(
            str(FIX / "test-keys.json")
        )

        self.signed = [
            p for p in sorted(FIX.glob("authscan*.json"))
            if json.loads(p.read_bytes()).get("signature")
        ]

        self.assertEqual(len(self.signed), 2)

    def test_original_signed_reports(self):
        for path in self.signed:
            with self.subTest(path=path.name):
                result = qualify_authscan(
                    path.read_bytes(), self.keys
                )
                self.assertEqual(
                    result["verdict"], "SUPPORTED"
                )

    def test_invalid_signature(self):
        for path in self.signed:
            with self.subTest(path=path.name):
                doc = json.loads(path.read_bytes())
                value = doc["signature"]["value"]
                doc["signature"]["value"] = (
                    ("A" if value[0] != "A" else "B")
                    + value[1:]
                )

                result = qualify_authscan(
                    json.dumps(doc).encode(), self.keys
                )

                self.assertEqual(
                    result["verdict"], "INVALID_EVIDENCE"
                )
                self.assertFalse(
                    result["strict_acceptance"]
                )

    def test_modified_content(self):
        for path in self.signed:
            with self.subTest(path=path.name):
                doc = json.loads(path.read_bytes())
                doc["target"] += "x"

                result = qualify_authscan(
                    json.dumps(doc).encode(), self.keys
                )

                self.assertEqual(
                    result["verdict"], "INVALID_EVIDENCE"
                )

    def test_missing_trust_anchor(self):
        for path in self.signed:
            with self.subTest(path=path.name):
                result = qualify_authscan(
                    path.read_bytes(), None
                )
                self.assertEqual(
                    result["verdict"], "NOT_ESTABLISHED"
                )

    def test_unsigned_report(self):
        raw = (
            FIX / "authscan_2026.11.30.2_loopback.json"
        ).read_bytes()

        result = qualify_authscan(raw, self.keys)

        self.assertEqual(
            result["verdict"], "NOT_ESTABLISHED"
        )

    def test_malformed_json(self):
        result = qualify_authscan(b"not-json", self.keys)
        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )

    def test_duplicate_json_keys(self):
        result = qualify_authscan(
            b'{"x":1,"x":2}', self.keys
        )
        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )

    def test_no_unsupported_security_inference(self):
        for path in self.signed:
            with self.subTest(path=path.name):
                result = qualify_authscan(
                    path.read_bytes(), self.keys
                )

                for field in (
                    "signer_identity",
                    "factual_accuracy",
                    "operational_authorization"
                ):
                    self.assertEqual(
                        result[field], "NOT_ESTABLISHED"
                    )


if __name__ == "__main__":
    unittest.main()

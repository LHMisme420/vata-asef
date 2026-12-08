import unittest

from gateway import qualify_artifact
import test_authscan_adapter as authscan
import test_siu_adapter as siu


class GatewayTests(unittest.TestCase):

    def setUp(self):
        self.a = authscan.AuthScanAdapterTests()
        self.a.setUp()

        self.s = siu.SIUAdapterTests()
        self.s.setUp()

    def test_authscan_signed_versions(self):
        for path in self.a.signed:
            with self.subTest(path=path.name):
                result = qualify_artifact(
                    "MCP_AUTHSCAN",
                    path.read_bytes(),
                    trusted_keys=self.a.keys
                )

                self.assertEqual(
                    result["verdict"], "SUPPORTED"
                )

    def test_siu_signed_record(self):
        result = qualify_artifact(
            "MCP_SIU",
            self.s.raw,
            public_key=self.s.key
        )

        self.assertEqual(
            result["verdict"], "SUPPORTED"
        )

    def test_siu_timestamp_commitment(self):
        result = qualify_artifact(
            "MCP_SIU",
            self.s.raw,
            public_key=self.s.key,
            ots_bytes=self.s.proof(self.s.raw)
        )

        self.assertEqual(
            result["timestamp_commitment"], "SUPPORTED"
        )

        self.assertEqual(
            result["historical_timestamp"],
            "NOT_ESTABLISHED"
        )

    def test_missing_trust(self):
        for path in self.a.signed:
            result = qualify_artifact(
                "MCP_AUTHSCAN", path.read_bytes()
            )

            self.assertEqual(
                result["verdict"], "NOT_ESTABLISHED"
            )

        result = qualify_artifact(
            "MCP_SIU", self.s.raw
        )

        self.assertEqual(
            result["verdict"], "NOT_ESTABLISHED"
        )

    def test_unsupported_format(self):
        result = qualify_artifact(
            "UNKNOWN_FORMAT", b"{}"
        )

        self.assertEqual(
            result["verdict"], "UNSUPPORTED_CLAIM_TYPE"
        )

    def test_incompatible_trust_inputs(self):
        result = qualify_artifact(
            "MCP_AUTHSCAN",
            self.a.signed[0].read_bytes(),
            public_key=self.s.key
        )

        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )

        result = qualify_artifact(
            "MCP_SIU",
            self.s.raw,
            trusted_keys=self.a.keys
        )

        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )

    def test_invalid_artifact_type(self):
        result = qualify_artifact(
            "MCP_SIU", {}
        )

        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )


if __name__ == "__main__":
    unittest.main()

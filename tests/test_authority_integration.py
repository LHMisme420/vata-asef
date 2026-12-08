import json
import unittest
import test_authority
from asef import qualify, digest, evidence_id

class AuthorityIntegrationTests(unittest.TestCase):

    def test_integrated_authority(self):
        fixture = test_authority.AuthorityTests()
        fixture.setUp()

        for case, signature, policy, expected in (
            ("valid", fixture.signature, fixture.policy, "SUPPORTED"),
            ("missing_policy", fixture.signature, None, "NOT_ESTABLISHED"),
            ("unknown_approver", fixture.signature, {}, "NOT_ESTABLISHED"),
            ("invalid_signature", "00" * 64, fixture.policy, "INVALID_EVIDENCE")
        ):
            with self.subTest(case=case):
                raw = json.dumps({
                    "grant": fixture.grant,
                    "signature": signature
                }).encode()

                record = {
                    "schema_version": "0.1",
                    "evidence_type": "AUTHORITY_RECORD",
                    "producer": "synthetic-test",
                    "subject": fixture.request["subject"],
                    "operation": fixture.request["operation"],
                    "scope": {
                        "target": fixture.request["target"],
                        "context_id": fixture.request["context_id"]
                    },
                    "observed_at": fixture.at,
                    "artifact_sha256": digest(raw),
                    "media_type": "application/json"
                }

                ref = evidence_id(record)
                claim = {
                    "schema_version": "0.1",
                    "claim_id": "authority-001",
                    "claim_type": "AUTHORITY_GRANTED",
                    "subject": record["subject"],
                    "operation": record["operation"],
                    "scope": record["scope"],
                    "evaluation_time": fixture.at,
                    "evidence_refs": [ref]
                }

                output = qualify(
                    claim,
                    {ref: record},
                    {digest(raw): raw},
                    authority_policy=policy
                )

                self.assertEqual(output["verdict"], expected)
                self.assertEqual(output["revocation"], "NOT_CHECKED")
                self.assertEqual(
                    output["runtime_authorization"],
                    "NOT_ESTABLISHED"
                )

if __name__ == "__main__":
    unittest.main()

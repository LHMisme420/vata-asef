import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authority import qualify_authority, grant_bytes, sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class AuthorityTests(unittest.TestCase):

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        pub = self.key.public_key().public_bytes_raw()
        self.kid = sha256(pub)

        self.request = {
            "subject": "agent-001",
            "operation": "read",
            "target": "resource-001",
            "context_id": "context-001"
        }

        self.grant = dict(
            self.request,
            schema_version="0.1",
            grant_id="grant-001",
            valid_from="2026-12-08T00:00:00Z",
            valid_until="2026-12-09T00:00:00Z",
            approver_key_id=self.kid
        )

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

        self.signature = self.key.sign(
            grant_bytes(self.grant)
        ).hex()

        self.at = "2026-12-08T12:00:00Z"

    def check(self, expected, **changes):
        args = {
            "grant": self.grant,
            "signature": self.signature,
            "policy": self.policy,
            "request": self.request,
            "at": self.at
        }

        args.update(changes)
        result = qualify_authority(**args)

        self.assertEqual(result["verdict"], expected)
        self.assertEqual(result["revocation"], "NOT_CHECKED")
        self.assertEqual(
            result["runtime_authorization"],
            "NOT_ESTABLISHED"
        )

    def test_valid_grant(self):
        self.check("SUPPORTED")

    def test_unknown_approver(self):
        self.check("NOT_ESTABLISHED", policy={})

    def test_altered_grant(self):
        self.check(
            "INVALID_EVIDENCE",
            grant=dict(self.grant, operation="delete")
        )

    def test_request_scope_mismatch(self):
        for field in self.request:
            with self.subTest(field=field):
                self.check(
                    "NOT_ESTABLISHED",
                    request=dict(self.request, **{field: "other"})
                )

    def test_approver_scope_restrictions(self):
        for field in ("operations", "targets", "subjects", "contexts"):
            with self.subTest(field=field):
                policy = {
                    self.kid: dict(
                        self.policy[self.kid], permissions=[]
                    )
                }
                self.check("NOT_ESTABLISHED", policy=policy)

    def test_validity_boundaries(self):
        cases = [
            ("2026-12-07T23:59:59Z", "NOT_ESTABLISHED"),
            ("2026-12-08T00:00:00Z", "SUPPORTED"),
            ("2026-12-08T23:59:59Z", "SUPPORTED"),
            ("2026-12-09T00:00:00Z", "NOT_ESTABLISHED")
        ]

        for at, expected in cases:
            with self.subTest(at=at):
                self.check(expected, at=at)

    def test_missing_inputs(self):
        for field in ("grant", "signature", "policy"):
            with self.subTest(field=field):
                self.check("NOT_ESTABLISHED", **{field: None})

    def test_invalid_timestamp(self):
        for at in (
            "not-a-date",
            "2026-12-08",
            "2026-12-08 12:00:00Z",
            "2026-02-30T12:00:00Z"
        ):
            with self.subTest(at=at):
                self.check("INVALID_EVIDENCE", at=at)

    def test_reversed_interval(self):
        grant = dict(
            self.grant,
            valid_until="2026-12-07T00:00:00Z"
        )
        sig = self.key.sign(grant_bytes(grant)).hex()
        self.check(
            "INVALID_EVIDENCE",
            grant=grant,
            signature=sig
        )

    def test_invalid_signature(self):
        self.check("INVALID_EVIDENCE", signature="00" * 64)

    def test_missing_policy_restriction(self):
        entry = dict(self.policy[self.kid])
        entry.pop("permissions")
        self.check(
            "INVALID_EVIDENCE",
            policy={self.kid: entry}
        )

if __name__ == "__main__":
    unittest.main()

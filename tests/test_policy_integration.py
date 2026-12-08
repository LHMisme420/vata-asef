import unittest
from itertools import product

import test_authority
import test_execution

from authority import qualify_authority, grant_bytes
from execution import qualify_execution
from provenance import signed_bytes
from scope_policy import FIELDS


class PolicyIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.a = test_authority.AuthorityTests()
        self.a.setUp()

        self.e = test_execution.ExecutionTests()
        self.e.setUp()

        self.allowed = [
            ("agent-001", "read",
             "resource-001", "context-001"),
            ("agent-002", "write",
             "resource-002", "context-002")
        ]

        self.permissions = [
            dict(zip(FIELDS, values))
            for values in self.allowed
        ]

    def combinations(self):
        return product(
            ("agent-001", "agent-002"),
            ("read", "write"),
            ("resource-001", "resource-002"),
            ("context-001", "context-002")
        )

    def test_authority_scope_isolation(self):
        f = self.a
        kid = f.grant["approver_key_id"]

        policy = {
            kid: dict(
                f.policy[kid],
                permissions=self.permissions
            )
        }

        supported = 0

        for values in self.combinations():
            request = dict(zip(FIELDS, values))
            grant = dict(f.grant, **request)
            signature = f.key.sign(
                grant_bytes(grant)
            ).hex()

            verdict = qualify_authority(
                grant, signature, policy,
                request, f.at
            )["verdict"]

            expected = (
                "SUPPORTED" if values in self.allowed
                else "NOT_ESTABLISHED"
            )

            with self.subTest(values=values):
                self.assertEqual(verdict, expected)

            supported += int(verdict == "SUPPORTED")

        self.assertEqual(supported, 2)

    def test_observer_scope_isolation(self):
        f = self.e

        policy = {
            f.kid: dict(
                f.policy[f.kid],
                permissions=self.permissions
            )
        }

        supported = 0

        for values in self.combinations():
            scope = dict(zip(FIELDS, values))
            request = dict(f.request, **scope)
            event = dict(f.event, **scope)

            attestation = dict(
                f.attestation,
                signature=f.key.sign(
                    signed_bytes(event)
                ).hex()
            )

            verdict = qualify_execution(
                event, attestation, policy, request
            )["verdict"]

            expected = (
                "SUPPORTED" if values in self.allowed
                else "NOT_ESTABLISHED"
            )

            with self.subTest(values=values):
                self.assertEqual(verdict, expected)

            supported += int(verdict == "SUPPORTED")

        self.assertEqual(supported, 2)

    def test_legacy_authority_policy_rejected(self):
        f = self.a
        kid = f.grant["approver_key_id"]

        policy = {
            kid: {
                "public_key": f.policy[kid]["public_key"],
                "subjects": ["agent-001"],
                "operations": ["read"],
                "targets": ["resource-001"],
                "contexts": ["context-001"]
            }
        }

        self.assertEqual(
            qualify_authority(
                f.grant, f.signature,
                policy, f.request, f.at
            )["verdict"],
            "INVALID_EVIDENCE"
        )


if __name__ == "__main__":
    unittest.main()

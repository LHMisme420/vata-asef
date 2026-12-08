import unittest
from itertools import product

from scope_policy import (
    FIELDS,
    scope_permitted,
    validate_policy_entry
)


class ScopePolicyTests(unittest.TestCase):

    def setUp(self):
        self.intended = [
            ("agent-001", "read",
             "resource-001", "context-001"),
            ("agent-002", "write",
             "resource-002", "context-002")
        ]

        self.entry = {
            "public_key": "synthetic-key",
            "permissions": [
                dict(zip(FIELDS, values))
                for values in self.intended
            ]
        }

    def test_all_permission_combinations(self):
        supported = 0

        for values in product(
            ("agent-001", "agent-002"),
            ("read", "write"),
            ("resource-001", "resource-002"),
            ("context-001", "context-002")
        ):
            with self.subTest(values=values):
                actual = scope_permitted(
                    self.entry,
                    dict(zip(FIELDS, values))
                )

                self.assertEqual(
                    actual, values in self.intended
                )

                supported += int(actual)

        self.assertEqual(supported, 2)

    def test_legacy_policy_rejected(self):
        with self.assertRaises(ValueError):
            validate_policy_entry({
                "public_key": "synthetic-key",
                "subjects": ["agent-001"],
                "operations": ["read"],
                "targets": ["resource-001"],
                "contexts": ["context-001"]
            })

    def test_missing_permission_field(self):
        permission = dict(
            self.entry["permissions"][0]
        )
        del permission["context_id"]

        with self.assertRaises(ValueError):
            validate_policy_entry(dict(
                self.entry,
                permissions=[permission]
            ))

    def test_duplicate_permission_rejected(self):
        permission = self.entry["permissions"][0]

        with self.assertRaises(ValueError):
            validate_policy_entry(dict(
                self.entry,
                permissions=[permission, permission]
            ))

    def test_empty_policy_denies(self):
        self.assertFalse(scope_permitted(
            dict(self.entry, permissions=[]),
            self.entry["permissions"][0]
        ))

    def test_blank_permission_rejected(self):
        permission = dict(
            self.entry["permissions"][0],
            subject=" "
        )

        with self.assertRaises(ValueError):
            validate_policy_entry(dict(
                self.entry,
                permissions=[permission]
            ))

    def test_wildcard_not_expanded(self):
        permission = dict(
            self.entry["permissions"][0],
            target="*"
        )

        self.assertFalse(scope_permitted(
            dict(self.entry, permissions=[permission]),
            self.entry["permissions"][0]
        ))


if __name__ == "__main__":
    unittest.main()

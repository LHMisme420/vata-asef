import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from chain import qualify_chain, row_digest, GENESIS, DOMAIN
from provenance import signed_bytes, key_id
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class ChainTests(unittest.TestCase):

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        pub = self.key.public_key().public_bytes_raw()
        self.kid = key_id(pub)
        self.trust = {self.kid: pub}
        self.rows = []
        head = GENESIS

        for sequence in range(1, 4):
            row = {
                "chain_id": "chain-001",
                "sequence": sequence,
                "previous_sha256": head,
                "record_sha256": format(sequence, "064x")
            }
            self.rows.append(row)
            head = row_digest(row)

        self.scope = {
            "subject": "agent-001",
            "operation": "audit",
            "target": "ledger-001",
            "context_id": "context-001"
        }

        self.checkpoint = {
            "domain": DOMAIN,
            "schema_version": "0.1",
            "chain_id": "chain-001",
            "sequence": 3,
            "head_sha256": head,
            "scope": self.scope
        }

        self.attestation = self.sign(self.checkpoint)

    def sign(self, checkpoint):
        return {
            "algorithm": "Ed25519",
            "key_id": self.kid,
            "signature": self.key.sign(
                signed_bytes(checkpoint)
            ).hex()
        }

    def check(self, expected, **changes):
        args = {
            "rows": self.rows,
            "checkpoint": self.checkpoint,
            "attestation": self.attestation,
            "trust_store": self.trust,
            "chain_id": "chain-001",
            "expected_scope": self.scope
        }

        args.update(changes)
        result = qualify_chain(**args)

        self.assertEqual(result["verdict"], expected)

        for field in (
            "completeness_beyond_checkpoint",
            "event_capture_completeness"
        ):
            self.assertEqual(
                result[field], "NOT_ESTABLISHED"
            )

        return result

    def test_complete_checkpoint(self):
        result = self.check("SUPPORTED")
        self.assertEqual(result["verified_rows"], 3)

    def test_missing_checkpoint(self):
        self.check("NOT_ESTABLISHED", checkpoint=None)

    def test_truncated_tail(self):
        self.check("CONTRADICTED", rows=self.rows[:-1])

    def test_missing_middle(self):
        self.check(
            "INVALID_EVIDENCE",
            rows=[self.rows[0], self.rows[2]]
        )

    def test_reordered_rows(self):
        self.check(
            "INVALID_EVIDENCE",
            rows=list(reversed(self.rows))
        )

    def test_duplicate_row(self):
        self.check(
            "INVALID_EVIDENCE",
            rows=[self.rows[0]] + self.rows
        )

    def test_broken_linkage(self):
        rows = [dict(row) for row in self.rows]
        rows[1]["previous_sha256"] = GENESIS
        self.check("INVALID_EVIDENCE", rows=rows)

    def test_rehashed_chain(self):
        rows = [dict(row) for row in self.rows]
        rows[0]["record_sha256"] = "ff" * 32
        head = GENESIS

        for row in rows:
            row["previous_sha256"] = head
            head = row_digest(row)

        self.check("CONTRADICTED", rows=rows)

    def test_invalid_checkpoint_signature(self):
        self.check(
            "INVALID_EVIDENCE",
            attestation=dict(
                self.attestation,
                signature="00" * 64
            )
        )

    def test_unknown_checkpoint_signer(self):
        self.check("NOT_ESTABLISHED", trust_store={})

    def test_uncheckpointed_extension(self):
        row = {
            "chain_id": "chain-001",
            "sequence": 4,
            "previous_sha256": row_digest(self.rows[-1]),
            "record_sha256": "ab" * 32
        }
        self.check(
            "NOT_ESTABLISHED",
            rows=self.rows + [row]
        )

    def test_cross_chain_checkpoint(self):
        checkpoint = dict(
            self.checkpoint,
            chain_id="chain-002"
        )
        self.check(
            "INVALID_EVIDENCE",
            checkpoint=checkpoint,
            attestation=self.sign(checkpoint)
        )

    def test_boolean_sequence(self):
        rows = [dict(row) for row in self.rows]
        rows[0]["sequence"] = True
        self.check("INVALID_EVIDENCE", rows=rows)

    def test_missing_chain(self):
        self.check("NOT_ESTABLISHED", rows=None)

if __name__ == "__main__":
    unittest.main()

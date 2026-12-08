import unittest

from asef import EVIDENCE, qualify, digest, evidence_id

class TimestampValidationTests(unittest.TestCase):

    def setUp(self):
        self.raw = b"synthetic evidence"

        self.record = {
            "schema_version": "0.1",
            "evidence_type": "INTEGRITY_RECORD",
            "producer": "validation-lab",
            "subject": "agent-001",
            "operation": "read",
            "scope": {
                "target": "resource-001",
                "context_id": "context-001"
            },
            "observed_at": "2026-12-08T12:00:00Z",
            "artifact_sha256": digest(self.raw),
            "media_type": "application/octet-stream"
        }

        self.invalid = [
            "not-a-timestamp",
            "2026-13-08T12:00:00Z",
            "2026-02-30T12:00:00Z",
            "2026-12-08T25:00:00Z",
            "2026-12-08T12:00:00",
            "",
            "2026-12-08T12:00:00Z\n",
            "2026-12-08T12:60:00Z",
            "2026-12-08T12:00:60Z",
            "2025-02-29T12:00:00Z"
        ]

    def evaluate(self, timestamp):
        record = dict(self.record, observed_at=timestamp)

        # Recompute the reference so rejection cannot
        # be attributed to an outdated evidence hash.
        ref = evidence_id(record)

        claim = {
            "schema_version": "0.1",
            "claim_id": "timestamp-challenge",
            "claim_type": "CONTENT_INTEGRITY",
            "subject": record["subject"],
            "operation": record["operation"],
            "scope": record["scope"],
            "evidence_refs": [ref]
        }

        return qualify(
            claim,
            {ref: record},
            {digest(self.raw): self.raw}
        )

    def test_invalid_schema_timestamps(self):
        for timestamp in self.invalid:
            with self.subTest(timestamp=timestamp):
                self.assertFalse(
                    EVIDENCE.is_valid(
                        dict(self.record, observed_at=timestamp)
                    )
                )

    def test_rehashed_invalid_timestamps(self):
        for timestamp in self.invalid:
            with self.subTest(timestamp=timestamp):
                self.assertEqual(
                    self.evaluate(timestamp)["verdict"],
                    "INVALID_EVIDENCE"
                )

    def test_valid_utc_timestamp(self):
        self.assertEqual(
            self.evaluate(
                "2026-12-08T12:00:00Z"
            )["verdict"],
            "SUPPORTED"
        )

    def test_valid_fractional_timestamp(self):
        self.assertEqual(
            self.evaluate(
                "2026-12-08T12:00:00.123Z"
            )["verdict"],
            "SUPPORTED"
        )

    def test_valid_leap_day(self):
        self.assertEqual(
            self.evaluate(
                "2028-02-29T12:00:00Z"
            )["verdict"],
            "SUPPORTED"
        )

if __name__ == "__main__":
    unittest.main()

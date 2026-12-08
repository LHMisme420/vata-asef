import hashlib
import json
import unittest
import importlib.util
from pathlib import Path

from siu_adapter import qualify_siu

from opentimestamps.core.timestamp import (
    DetachedTimestampFile, Timestamp
)
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.notary import PendingAttestation
from opentimestamps.core.serialize import BytesSerializationContext

spec = importlib.util.spec_from_file_location(
    "siu_native_fixture",
    Path(__import__("os").environ["ASEF_SIU_SOURCE"]) / "tests/test_verify.py"
)

fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class SIUAdapterTests(unittest.TestCase):

    def setUp(self):
        self.signed = fixture.sign_record(
            fixture.make_casefile(),
            fixture.PRIV,
            "op-1"
        )

        self.raw = fixture.b(self.signed)
        self.key = fixture.PUBDOC

    def proof(self, raw):
        stamp = Timestamp(
            hashlib.sha256(raw).digest()
        )

        stamp.attestations.add(
            PendingAttestation(
                "https://calendar.example.invalid"
            )
        )

        proof = DetachedTimestampFile(
            OpSHA256(), stamp
        )

        ctx = BytesSerializationContext()
        proof.serialize(ctx)

        return ctx.getbytes()

    def test_signed_original(self):
        result = qualify_siu(self.raw, self.key)
        self.assertEqual(result["verdict"], "SUPPORTED")
        self.assertEqual(result["integrity"], "SUPPORTED")
        self.assertEqual(result["provenance"], "SUPPORTED")

    def test_missing_public_key(self):
        result = qualify_siu(self.raw)
        self.assertEqual(
            result["verdict"], "NOT_ESTABLISHED"
        )

    def test_unsigned_record(self):
        result = qualify_siu(
            fixture.b(fixture.make_casefile()),
            self.key
        )
        self.assertEqual(
            result["verdict"], "NOT_ESTABLISHED"
        )

    def test_altered_record_digest(self):
        doc = json.loads(self.raw)
        doc["casefile_sha256"] = "0" * 64

        result = qualify_siu(
            fixture.b(doc), self.key
        )

        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )

    def test_timestamp_commitment(self):
        result = qualify_siu(
            self.raw, self.key,
            self.proof(self.raw)
        )

        self.assertEqual(
            result["verdict"], "SUPPORTED"
        )
        self.assertEqual(
            result["timestamp_commitment"], "SUPPORTED"
        )
        self.assertEqual(
            result["historical_timestamp"],
            "NOT_ESTABLISHED"
        )

    def test_timestamp_mismatch(self):
        result = qualify_siu(
            self.raw, self.key,
            self.proof(b"different record")
        )

        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )
        self.assertEqual(
            result["timestamp_commitment"],
            "NOT_ESTABLISHED"
        )

    def test_invalid_timestamp_proof(self):
        result = qualify_siu(
            self.raw, self.key, b"invalid proof"
        )

        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )

    def test_absent_timestamp(self):
        result = qualify_siu(self.raw, self.key)

        self.assertEqual(
            result["timestamp_commitment"],
            "NOT_ESTABLISHED"
        )

    def test_malformed_json(self):
        result = qualify_siu(b"not-json", self.key)
        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )

    def test_duplicate_json(self):
        result = qualify_siu(
            b'{"x":1,"x":2}', self.key
        )
        self.assertEqual(
            result["verdict"], "INVALID_EVIDENCE"
        )

    def test_no_unsupported_inference(self):
        result = qualify_siu(
            self.raw, self.key,
            self.proof(self.raw)
        )

        for field in (
            "historical_timestamp",
            "operator_identity",
            "factual_accuracy",
            "operational_authorization"
        ):
            self.assertEqual(
                result[field], "NOT_ESTABLISHED"
            )


if __name__ == "__main__":
    unittest.main()

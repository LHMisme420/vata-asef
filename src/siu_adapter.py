import hashlib
import json

from mcp_siu.verify import verify
from authscan_adapter import unique_object, reject_constant


def qualify_siu(raw, public_key=None, ots_bytes=None):
    result = {
        "adapter_version": "0.1",
        "artifact_format": "MCP_SIU",
        "artifact_sha256": None,
        "native_verdict": "NOT_ESTABLISHED",
        "integrity": "NOT_ESTABLISHED",
        "provenance": "NOT_ESTABLISHED",
        "timestamp_commitment": "NOT_ESTABLISHED",
        "historical_timestamp": "NOT_ESTABLISHED",
        "operator_identity": "NOT_ESTABLISHED",
        "factual_accuracy": "NOT_ESTABLISHED",
        "operational_authorization": "NOT_ESTABLISHED"
    }

    def finish(verdict, reason):
        return dict(result, verdict=verdict, reason=reason)

    try:
        if not isinstance(raw, bytes):
            raise ValueError("Expected artifact bytes")

        result["artifact_sha256"] = hashlib.sha256(raw).hexdigest()

        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=reject_constant
        )

        if not isinstance(doc, dict):
            raise ValueError("Expected record object")

        native = verify(
            raw,
            pub=public_key,
            ots_bytes=ots_bytes,
            do_bitcoin=False
        )

        result["native_verification"] = native
        result["native_verdict"] = native["verdict"]

        integrity = native["integrity"]["status"]
        provenance = native["provenance"]["status"]
        timestamp = native["timestamp"]["status"]

        result["native_integrity"] = integrity
        result["native_provenance"] = provenance
        result["native_timestamp"] = timestamp

        if integrity == "INTACT":
            result["integrity"] = "SUPPORTED"

        if (
            isinstance(provenance, str)
            and provenance.startswith("SIGNED_BY:")
            and provenance.split(":", 1)[1].strip()
            and public_key is not None
        ):
            result["provenance"] = "SUPPORTED"

        if timestamp == "COMMITS_OK" and ots_bytes is not None:
            result["timestamp_commitment"] = "SUPPORTED"

        if native["verdict"] == "FAILED":
            return finish(
                "INVALID_EVIDENCE",
                "Native verification failed"
            )

        if (
            native["verdict"] == "VERIFIED"
            and result["integrity"] == "SUPPORTED"
            and result["provenance"] == "SUPPORTED"
        ):
            return finish(
                "SUPPORTED",
                "Native integrity and provenance established"
            )

        return finish(
            "NOT_ESTABLISHED",
            "Required verification layers not established"
        )

    except (ValueError, TypeError, KeyError,
            AttributeError, OverflowError, RecursionError):
        return finish(
            "INVALID_EVIDENCE",
            "Malformed verification input"
        )

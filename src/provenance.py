import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

DOMAIN = b"VATA-ASEF-EVIDENCE-v0.1\x00"

def signed_bytes(record):
    return DOMAIN + json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False
    ).encode("ascii")

def key_id(public_key):
    return hashlib.sha256(public_key).hexdigest()

def verify_provenance(record, attestation, trust_store):
    if not isinstance(record, dict):
        return "INVALID_EVIDENCE"

    if attestation is None:
        return "NOT_ESTABLISHED"

    if not isinstance(attestation, dict):
        return "INVALID_EVIDENCE"

    if not isinstance(trust_store, dict):
        return "INVALID_EVIDENCE"

    if set(attestation) != {"algorithm", "key_id", "signature"}:
        return "INVALID_EVIDENCE"

    if attestation["algorithm"] != "Ed25519":
        return "INVALID_EVIDENCE"

    kid = attestation["key_id"]
    signature = attestation["signature"]

    if not isinstance(kid, str) or len(kid) != 64:
        return "INVALID_EVIDENCE"

    if any(c not in "0123456789abcdef" for c in kid):
        return "INVALID_EVIDENCE"

    if not isinstance(signature, str) or len(signature) != 128:
        return "INVALID_EVIDENCE"

    if any(c not in "0123456789abcdef" for c in signature):
        return "INVALID_EVIDENCE"

    if kid not in trust_store:
        return "UNKNOWN_KEY"

    public_key = trust_store[kid]

    if not isinstance(public_key, bytes) or len(public_key) != 32:
        return "INVALID_EVIDENCE"

    if key_id(public_key) != kid:
        return "INVALID_EVIDENCE"

    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(signature),
            signed_bytes(record)
        )
    except InvalidSignature:
        return "INVALID_SIGNATURE"
    except (ValueError, TypeError, OverflowError, RecursionError):
        return "INVALID_EVIDENCE"

    return "VERIFIED_KEY_SIGNATURE"

from authscan_adapter import qualify_authscan
from siu_adapter import qualify_siu

VERSION = "0.1"


def qualify_artifact(
    artifact_format,
    raw,
    *,
    trusted_keys=None,
    public_key=None,
    ots_bytes=None
):
    def reject(verdict, reason):
        return {
            "gateway_version": VERSION,
            "artifact_format": artifact_format,
            "verdict": verdict,
            "reason": reason
        }

    if not isinstance(raw, bytes):
        return reject(
            "INVALID_EVIDENCE",
            "Expected artifact bytes"
        )

    if artifact_format == "MCP_AUTHSCAN":
        if public_key is not None or ots_bytes is not None:
            return reject(
                "INVALID_EVIDENCE",
                "Incompatible verification inputs"
            )

        result = qualify_authscan(raw, trusted_keys)

    elif artifact_format == "MCP_SIU":
        if trusted_keys is not None:
            return reject(
                "INVALID_EVIDENCE",
                "Incompatible verification inputs"
            )

        result = qualify_siu(
            raw,
            public_key=public_key,
            ots_bytes=ots_bytes
        )

    else:
        return reject(
            "UNSUPPORTED_CLAIM_TYPE",
            "Unsupported artifact format"
        )

    return dict(result, gateway_version=VERSION)

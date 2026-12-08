from execution import _qualify_observation
import re

DOMAIN = "VATA-ASEF-OUTCOME-v0.1"

STATUSES = {"EFFECT_OBSERVED", "NO_EFFECT_OBSERVED"}

def qualify_outcome(event, attestation, policy, request):
    for obj in (event, request):
        if obj is None:
            continue

        if (
            not isinstance(obj, dict)
            or not isinstance(obj.get("outcome_status"), str)
            or obj["outcome_status"] not in STATUSES
            or not isinstance(obj.get("effect_id"), str)
            or not obj["effect_id"].strip()
            or not isinstance(obj.get("effect_sha256"), str)
            or not re.fullmatch(
                r"[a-f0-9]{64}", obj["effect_sha256"]
            )
        ):
            return {
                "rule_version": "0.1",
                "verdict": "INVALID_EVIDENCE",
                "rule": "OUT-001",
                "reason": "Malformed outcome observation",
                "outcome_status": "NOT_ESTABLISHED",
                "authority": "NOT_ESTABLISHED",
                "execution": "NOT_ESTABLISHED",
                "enforcement": "NOT_ESTABLISHED",
                "external_effect_verified": False
            }

    result = _qualify_observation(
        event,
        attestation,
        policy,
        request,
        DOMAIN,
        "OUTCOME_OBSERVED",
        ("outcome_status", "effect_id", "effect_sha256")
    )

    result.pop("outcome", None)

    result["outcome_status"] = (
        event["outcome_status"]
        if result["verdict"] == "SUPPORTED"
        else "NOT_ESTABLISHED"
    )

    result["authority"] = "NOT_ESTABLISHED"
    result["execution"] = "NOT_ESTABLISHED"
    result["enforcement"] = "NOT_ESTABLISHED"
    result["external_effect_verified"] = False

    if result["verdict"] == "SUPPORTED":
        result["rule"] = "OUT-002"
        result["reason"] = (
            "Trusted observer attests to requested outcome"
        )

    return result

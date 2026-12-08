from execution import _qualify_observation

DOMAIN = "VATA-ASEF-ENFORCEMENT-v0.1"

DECISIONS = {"REFUSED", "ALLOWED"}

def qualify_enforcement(event, attestation, policy, request):
    for obj in (event, request):
        if obj is not None and (
            not isinstance(obj, dict)
            or not isinstance(obj.get("decision"), str)
            or obj["decision"] not in DECISIONS
        ):
            return {
                "rule_version": "0.1",
                "verdict": "INVALID_EVIDENCE",
                "rule": "ENF-001",
                "reason": "Invalid enforcement decision",
                "decision": "NOT_ESTABLISHED",
                "authority": "NOT_ESTABLISHED",
                "outcome": "NOT_ESTABLISHED"
            }

    result = _qualify_observation(
        event, attestation, policy, request,
        DOMAIN, "ENFORCEMENT_OBSERVED",
        ("decision",)
    )

    result.pop("enforcement", None)

    result["decision"] = (
        event["decision"]
        if result["verdict"] == "SUPPORTED"
        else "NOT_ESTABLISHED"
    )

    result["authority"] = "NOT_ESTABLISHED"
    result["outcome"] = "NOT_ESTABLISHED"

    if result["verdict"] == "SUPPORTED":
        result["rule"] = "ENF-002"
        result["reason"] = (
            "Trusted observer attests to enforcement decision"
        )

    return result

from execution import qualify_execution

VERSION = "0.1"


def qualify_control_coverage(required, receipts, policy):
    result = {
        "rule_version": VERSION,
        "claim_type": "CONTROL_EXECUTION_COVERAGE",
        "controls": {},
        "verdict": "NOT_ESTABLISHED",
        "control_effectiveness": "NOT_ESTABLISHED",
        "control_installation": "NOT_ESTABLISHED"
    }

    def finish(verdict):
        return dict(result, verdict=verdict)

    if not isinstance(required, dict) or not required:
        return finish("INVALID_EVIDENCE")

    if not isinstance(receipts, dict):
        return finish("INVALID_EVIDENCE")

    if not isinstance(policy, dict):
        return finish("INVALID_EVIDENCE")

    states = []

    for control_id, request in required.items():
        if (
            not isinstance(control_id, str)
            or not control_id.strip()
            or not isinstance(request, dict)
            or request.get("operation") != control_id
        ):
            return finish("INVALID_EVIDENCE")

        receipt = receipts.get(control_id)

        if receipt is None:
            state = "NOT_ESTABLISHED"
            detail = "Required control receipt absent"

        elif (
            not isinstance(receipt, dict)
            or set(receipt) != {"event", "attestation"}
        ):
            state = "INVALID_EVIDENCE"
            detail = "Malformed control receipt"

        else:
            checked = qualify_execution(
                receipt["event"],
                receipt["attestation"],
                policy,
                request
            )

            state = checked["verdict"]
            detail = checked["reason"]

        result["controls"][control_id] = {
            "verdict": state,
            "reason": detail
        }

        states.append(state)

    result["required_count"] = len(required)
    result["supported_count"] = states.count("SUPPORTED")
    result["missing_count"] = states.count("NOT_ESTABLISHED")

    for verdict in (
        "INVALID_EVIDENCE",
        "CONTRADICTED",
        "NOT_ESTABLISHED"
    ):
        if verdict in states:
            return finish(verdict)

    if all(state == "SUPPORTED" for state in states):
        return finish("SUPPORTED")

    return finish("NOT_ESTABLISHED")


def qualify_control_results(required, receipts, policy, outcomes):
    from provenance import verify_provenance
    from scope_policy import scope_permitted, validate_policy_entry
    import hashlib
    import json

    coverage = qualify_control_coverage(required, receipts, policy)

    result = {
        "claim_type": "CONTROL_RESULT_COVERAGE",
        "rule_version": "0.1",
        "execution_coverage": coverage,
        "controls": {},
        "verdict": coverage["verdict"],
        "control_installation": "NOT_ESTABLISHED",
        "control_effectiveness": "NOT_ESTABLISHED"
    }

    if coverage["verdict"] == "INVALID_EVIDENCE":
        return result

    if not isinstance(outcomes, dict):
        result["verdict"] = "INVALID_EVIDENCE"
        return result

    states = []

    for name, request in required.items():
        state = "NOT_ESTABLISHED"
        outcome = outcomes.get(name)

        if outcome is not None:
            try:
                event = outcome["event"]
                attestation = outcome["attestation"]

                expected = dict(
                    request,
                    domain="VATA-ASEF-CONTROL-RESULT-v0.1",
                    schema_version="0.1",
                    status=event["status"]
                )

                receipt = receipts.get(name)

                expected["execution_sha256"] = (
                    hashlib.sha256(json.dumps(
                        receipt, sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                        allow_nan=False
                    ).encode("ascii")).hexdigest()
                    if receipt is not None else None
                )

                if event["status"] not in (
                    "PASSED", "FAILED", "SKIPPED"
                ):
                    raise ValueError("Invalid status")

                kid = attestation["key_id"]
                entry = policy.get(kid)

                if entry is not None:
                    validate_policy_entry(entry)

                    verified = verify_provenance(
                        event, attestation,
                        {kid: bytes.fromhex(entry["public_key"])}
                    )

                    if verified != "VERIFIED_KEY_SIGNATURE":
                        state = "INVALID_EVIDENCE"

                    elif event != expected:
                        state = "NOT_ESTABLISHED"

                    elif not scope_permitted(entry, request):
                        state = "NOT_ESTABLISHED"

                    elif event["status"] in ("FAILED", "SKIPPED"):
                        state = "CONTRADICTED"

                    elif coverage["controls"][name]["verdict"] == "SUPPORTED":
                        state = "SUPPORTED"

            except (ValueError, TypeError, KeyError, AttributeError):
                state = "INVALID_EVIDENCE"

        result["controls"][name] = state
        states.append(state)

    for verdict in (
        "INVALID_EVIDENCE",
        "CONTRADICTED",
        "NOT_ESTABLISHED"
    ):
        if verdict in states:
            result["verdict"] = verdict
            return result

    result["verdict"] = "SUPPORTED"
    return result

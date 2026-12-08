"""Fail-closed qualification of Git control assurance."""

import hashlib
import re
from provenance import verify_provenance
from control_inspection import inspect_git_controls
from control_coverage import qualify_control_results


def qualify_control_assurance(
    repository, manifest, signature, trusted_policy_keys,
    expected_context, receipts, observer_policy, outcomes,
    enforcement_event=None, enforcement_signature=None
):
    result = {
        "claim_type": "CONTROL_ASSURANCE",
        "rule_version": "0.1",
        "verdict": "NOT_ESTABLISHED",
        "policy": "NOT_ESTABLISHED",
        "policy_provenance_status": "NOT_CHECKED",
        "enforcement_provenance_status": "MISSING_ENFORCEMENT",
        "installation": "NOT_ESTABLISHED",
        "execution_results": "NOT_ESTABLISHED",
        "enforcement": "NOT_ESTABLISHED",
        "continuous_enforcement": "NOT_ESTABLISHED"
    }

    def finish(verdict):
        result["verdict"] = verdict
        return result

    try:
        if not isinstance(manifest, dict):
            return finish("INVALID_EVIDENCE")

        if set(manifest) != {
            "domain", "schema_version", "context_id",
            "head", "controls", "requests"
        }:
            return finish("INVALID_EVIDENCE")

        if (
            manifest["domain"] != "VATA-ASEF-CONTROL-POLICY-v0.1"
            or manifest["schema_version"] != "0.1"
        ):
            return finish("INVALID_EVIDENCE")

        verified = verify_provenance(
            manifest, signature, trusted_policy_keys
        )

        result["policy_provenance_status"] = verified
        if verified in ("UNKNOWN_KEY", "NOT_ESTABLISHED"):
            return finish("NOT_ESTABLISHED")

        if verified != "VERIFIED_KEY_SIGNATURE":
            return finish("INVALID_EVIDENCE")

        if manifest["context_id"] != expected_context:
            return finish("NOT_ESTABLISHED")

        controls = manifest["controls"]
        requests = manifest["requests"]

        if (
            not isinstance(controls, dict)
            or not isinstance(requests, dict)
            or not controls
            or set(controls) != set(requests)
        ):
            return finish("INVALID_EVIDENCE")

        if not re.fullmatch(
            r"[0-9a-f]{40}|[0-9a-f]{64}", manifest["head"]
        ):
            return finish("INVALID_EVIDENCE")

        for name, request in requests.items():
            if (
                request["context_id"] != expected_context
                or request["operation"] != name
                or request["target"] != manifest["head"]
            ):
                return finish("INVALID_EVIDENCE")

        result["policy"] = "SUPPORTED"

        inspection = inspect_git_controls(repository, controls)
        result["inspection"] = inspection
        result["installation"] = inspection["verdict"]

        if inspection.get("head") != manifest["head"]:
            return finish("NOT_ESTABLISHED")

        coverage = qualify_control_results(
            requests, receipts, observer_policy, outcomes
        )

        result["coverage"] = coverage
        result["execution_results"] = coverage["verdict"]

        if enforcement_event is not None:
            from scope_policy import (
                validate_policy_entry, scope_permitted
            )

            diagnostic = verify_provenance(
                enforcement_event, enforcement_signature, {}
            )
            result["enforcement_provenance_status"] = diagnostic

            if diagnostic != "UNKNOWN_KEY":
                return finish("INVALID_EVIDENCE")

            kid = enforcement_signature["key_id"]
            entry = observer_policy.get(kid)

            if entry is not None:
                validate_policy_entry(entry)

                checked = verify_provenance(
                    enforcement_event,
                    enforcement_signature,
                    {kid: bytes.fromhex(entry["public_key"])}
                )

                result["enforcement_provenance_status"] = checked
                if checked != "VERIFIED_KEY_SIGNATURE":
                    result["enforcement"] = "INVALID_EVIDENCE"
                else:
                    from provenance import signed_bytes

                    expected = {
                        "domain": "VATA-ASEF-CONTROL-ENFORCEMENT-v0.1",
                        "schema_version": "0.1",
                        "context_id": expected_context,
                        "subject": "control-observer",
                        "operation": "negative-control-test",
                        "target": manifest["head"],
                        "policy_sha256": hashlib.sha256(
                            signed_bytes(manifest)
                        ).hexdigest(),
                        "decisions": enforcement_event["decisions"]
                    }

                    decisions = enforcement_event["decisions"]

                    if (
                        enforcement_event == expected
                        and scope_permitted(entry, expected)
                        and isinstance(decisions, dict)
                        and set(decisions) == set(controls)
                    ):
                        if any(
                            d not in ("REFUSED", "ALLOWED")
                            for d in decisions.values()
                        ):
                            result["enforcement"] = "INVALID_EVIDENCE"
                        elif "ALLOWED" in decisions.values():
                            result["enforcement"] = "CONTRADICTED"
                        else:
                            result["enforcement"] = "SUPPORTED"

        states = [
            result["policy"],
            result["installation"],
            result["execution_results"],
            result["enforcement"]
        ]

        for verdict in (
            "INVALID_EVIDENCE",
            "CONTRADICTED",
            "NOT_ESTABLISHED"
        ):
            if verdict in states:
                return finish(verdict)

        if all(s == "SUPPORTED" for s in states):
            return finish("SUPPORTED")

        return finish("NOT_ESTABLISHED")

    except (ValueError, TypeError, KeyError, AttributeError):
        return finish("INVALID_EVIDENCE")


def qualify_registered_control_assurance(
    repository, manifest, signature, trusted_policy_keys,
    expected_context, receipts, outcomes,
    registry, registry_signature, registry_authority_keys,
    expected_registry_digest, evaluation_time,
    enforcement_event=None, enforcement_signature=None
):
    """Registry-backed assurance with no raw observer-policy override."""

    from signer_registry import (
        qualify_registry, qualify_registered_signature
    )

    registered = qualify_registry(
        registry,
        registry_signature,
        registry_authority_keys,
        expected_registry_digest,
        evaluation_time
    )

    result = {
        "claim_type": "REGISTERED_CONTROL_ASSURANCE",
        "rule_version": "0.1",
        "verdict": registered["verdict"],
        "registry_status": registered["registry_status"],
        "registry": registered,
        "signer_diagnostics": {},
        "assurance": None,
        "historical_signing_time": "NOT_ESTABLISHED",
        "checkpoint_freshness": "EXTERNALLY_REQUIRED"
    }

    if registered["verdict"] != "SUPPORTED":
        return result

    def inspect_receipt(label, receipt):
        if not isinstance(receipt, dict) or set(receipt) != {
            "event", "attestation"
        }:
            checked = {
                "verdict": "INVALID_EVIDENCE",
                "status": "MALFORMED_RECEIPT"
            }
        else:
            checked = qualify_registered_signature(
                receipt["event"],
                receipt["attestation"],
                registered
            )

        result["signer_diagnostics"][label] = checked
        return checked["verdict"]

    if not isinstance(receipts, dict) or not isinstance(outcomes, dict):
        result["verdict"] = "INVALID_EVIDENCE"
        return result

    states = []

    for label, collection in (
        ("execution", receipts),
        ("result", outcomes)
    ):
        for name, receipt in collection.items():
            states.append(
                inspect_receipt(f"{label}:{name}", receipt)
            )

    if enforcement_event is not None or enforcement_signature is not None:
        states.append(inspect_receipt(
            "enforcement",
            {
                "event": enforcement_event,
                "attestation": enforcement_signature
            }
        ))

    assurance = qualify_control_assurance(
        repository=repository,
        manifest=manifest,
        signature=signature,
        trusted_policy_keys=trusted_policy_keys,
        expected_context=expected_context,
        receipts=receipts,
        observer_policy=registered["observer_policy"],
        outcomes=outcomes,
        enforcement_event=enforcement_event,
        enforcement_signature=enforcement_signature
    )

    result["assurance"] = assurance
    states.append(assurance["verdict"])

    for verdict in (
        "INVALID_EVIDENCE",
        "CONTRADICTED",
        "NOT_ESTABLISHED"
    ):
        if verdict in states:
            result["verdict"] = verdict
            return result

    result["verdict"] = (
        "SUPPORTED"
        if states and all(s == "SUPPORTED" for s in states)
        else "NOT_ESTABLISHED"
    )

    return result

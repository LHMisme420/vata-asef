from authority import qualify_authority
from execution import qualify_execution

def reconcile(grant, grant_signature, authority_policy,
              event, event_attestation, execution_policy,
              request):

    execution = qualify_execution(
        event, event_attestation,
        execution_policy, request
    )

    output = {
        "schema_version": "0.1",
        "execution": execution,
        "authority": None,
        "relationship": "NOT_ESTABLISHED",
        "runtime_authorization": "NOT_ESTABLISHED",
        "revocation": "NOT_CHECKED",
        "enforcement": "NOT_ESTABLISHED",
        "outcome": "NOT_ESTABLISHED"
    }

    if execution["verdict"] == "INVALID_EVIDENCE":
        output["relationship"] = "INVALID_EVIDENCE"
        return output

    if execution["verdict"] != "SUPPORTED":
        return output

    authority_request = {
        field: request[field]
        for field in (
            "subject", "operation", "target", "context_id"
        )
    }

    authority = qualify_authority(
        grant,
        grant_signature,
        authority_policy,
        authority_request,
        request["observed_at"]
    )

    output["authority"] = authority

    if authority["verdict"] == "INVALID_EVIDENCE":
        output["relationship"] = "INVALID_EVIDENCE"

    elif authority["verdict"] == "SUPPORTED":
        output["relationship"] = "GRANT_COVERS_ATTESTED_ATTEMPT"

    else:
        output["relationship"] = "ATTEMPT_WITHOUT_ESTABLISHED_GRANT"

    return output

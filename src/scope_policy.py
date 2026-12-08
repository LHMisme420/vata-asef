FIELDS = (
    "subject",
    "operation",
    "target",
    "context_id"
)


def validate_policy_entry(entry):
    if not isinstance(entry, dict) or set(entry) != {
        "public_key", "permissions"
    }:
        raise ValueError("Invalid policy entry")

    permissions = entry["permissions"]

    if not isinstance(permissions, list):
        raise ValueError("Invalid permissions list")

    seen = set()

    for permission in permissions:
        if not isinstance(permission, dict):
            raise ValueError("Invalid permission tuple")

        if set(permission) != set(FIELDS):
            raise ValueError("Incomplete permission tuple")

        if any(
            not isinstance(permission[field], str)
            or not permission[field].strip()
            for field in FIELDS
        ):
            raise ValueError("Invalid permission value")

        identity = tuple(
            permission[field] for field in FIELDS
        )

        if identity in seen:
            raise ValueError("Duplicate permission tuple")

        seen.add(identity)

    return permissions


def scope_permitted(entry, record):
    permissions = validate_policy_entry(entry)

    requested = {
        field: record[field] for field in FIELDS
    }

    return any(
        permission == requested
        for permission in permissions
    )

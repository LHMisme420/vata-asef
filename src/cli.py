import argparse
import json
from pathlib import Path

from gateway import qualify_artifact


def main():
    parser = argparse.ArgumentParser(
        description="VATA Agent Security Evidence Framework"
    )
    parser.add_argument(
        "format", choices=["MCP_AUTHSCAN", "MCP_SIU"]
    )
    parser.add_argument("artifact")
    parser.add_argument("--keys")
    parser.add_argument("--pub")
    parser.add_argument("--ots")
    args = parser.parse_args()

    try:
        kwargs = {}

        if args.keys:
            from mcp_authscan.report_verify import _load_keys
            kwargs["trusted_keys"] = _load_keys(args.keys)

        if args.pub:
            kwargs["public_key"] = json.loads(
                Path(args.pub).read_text()
            )

        if args.ots:
            kwargs["ots_bytes"] = Path(args.ots).read_bytes()

        result = qualify_artifact(
            args.format,
            Path(args.artifact).read_bytes(),
            **kwargs
        )

    except (OSError, ValueError, TypeError) as exc:
        result = {
            "verdict": "INVALID_EVIDENCE",
            "reason": str(exc)
        }

    print(json.dumps(result, indent=2, default=str))

    return {
        "SUPPORTED": 0,
        "CONTRADICTED": 1,
        "INVALID_EVIDENCE": 2,
        "NOT_ESTABLISHED": 3,
        "UNSUPPORTED_CLAIM_TYPE": 4
    }.get(result["verdict"], 5)


if __name__ == "__main__":
    raise SystemExit(main())

"""Read-only inspection of required Git controls."""

import hashlib
import os
import re
import stat
import subprocess
from pathlib import Path

HOOKS = {
    "pre-commit", "commit-msg", "pre-push",
    "prepare-commit-msg", "pre-rebase"
}


def inspect_git_controls(repository, required):
    result = {
        "rule_version": "0.1",
        "claim_type": "GIT_CONTROL_INSTALLATION",
        "verdict": "NOT_ESTABLISHED",
        "controls": {},
        "execution": "NOT_ESTABLISHED",
        "enforcement": "NOT_ESTABLISHED"
    }

    if not isinstance(required, dict) or not required:
        result["verdict"] = "INVALID_EVIDENCE"
        return result

    for name, digest in required.items():
        if (
            name not in HOOKS
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            result["verdict"] = "INVALID_EVIDENCE"
            return result

    try:
        repo = Path(repository).resolve(strict=True)

        env = {
            k: v for k, v in os.environ.items()
            if not k.startswith("GIT_")
        }

        def git(*args):
            return subprocess.check_output(
                ["git", "-C", str(repo), *args],
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                env=env
            ).strip()

        root = Path(git("rev-parse", "--show-toplevel"))
        result["repository"] = str(root)
        result["head"] = git("rev-parse", "HEAD")

        states = []

        for name, expected in required.items():
            path = Path(git(
                "rev-parse", "--git-path", f"hooks/{name}"
            ))

            if not path.is_absolute():
                path = repo / path

            detail = {
                "path": str(path),
                "expected_sha256": expected
            }

            try:
                fd = os.open(
                    path,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )

                with os.fdopen(fd, "rb") as stream:
                    before = os.fstat(stream.fileno())

                    if not stat.S_ISREG(before.st_mode):
                        raise ValueError("Not a regular file")

                    digest = hashlib.file_digest(
                        stream, "sha256"
                    ).hexdigest()

                    after = os.fstat(stream.fileno())

                detail["observed_sha256"] = digest

                if (
                    before.st_mtime_ns != after.st_mtime_ns
                    or before.st_ctime_ns != after.st_ctime_ns
                    or before.st_size != after.st_size
                ):
                    state = "NOT_ESTABLISHED"
                    reason = "CONTROL_CHANGED_DURING_INSPECTION"

                elif not os.access(path, os.X_OK):
                    state = "CONTRADICTED"
                    reason = "CONTROL_NOT_EXECUTABLE"

                elif digest != expected:
                    state = "CONTRADICTED"
                    reason = "CONTROL_DIGEST_MISMATCH"

                else:
                    state = "SUPPORTED"
                    reason = "EXPECTED_CONTROL_OBSERVED"

            except FileNotFoundError:
                state = "CONTRADICTED"
                reason = "REQUIRED_CONTROL_ABSENT"

            except (OSError, ValueError):
                state = "NOT_ESTABLISHED"
                reason = "CONTROL_COULD_NOT_BE_INSPECTED"

            detail.update(verdict=state, reason=reason)
            result["controls"][name] = detail
            states.append(state)

        if "CONTRADICTED" in states:
            result["verdict"] = "CONTRADICTED"
        elif "NOT_ESTABLISHED" in states:
            result["verdict"] = "NOT_ESTABLISHED"
        else:
            result["verdict"] = "SUPPORTED"

    except (OSError, ValueError, TypeError,
            subprocess.SubprocessError):
        result["reason"] = "REPOSITORY_INSPECTION_FAILED"

    return result

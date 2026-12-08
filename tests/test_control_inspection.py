import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from control_inspection import inspect_git_controls


class ControlInspectionTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        root = Path(self.tmp.name)
        self.a = root / "clone-a"
        self.b = root / "clone-b"

        self.git("init", str(self.a))
        self.git(
            "-C", str(self.a),
            "-c", "user.name=ASEF",
            "-c", "user.email=asef@example.invalid",
            "commit", "--allow-empty", "--no-verify",
            "-m", "Controlled fixture"
        )

        self.git("clone", str(self.a), str(self.b))

        for repo in (self.a, self.b):
            self.git(
                "-C", str(repo), "config",
                "core.hooksPath", ".git/hooks"
            )

        self.code = b"#!/bin/sh\nexit 1\n"
        self.required = {
            "pre-commit": hashlib.sha256(
                self.code
            ).hexdigest()
        }

        self.hook = self.a / ".git/hooks/pre-commit"
        self.hook.write_bytes(self.code)
        self.hook.chmod(0o755)

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args],
            stderr=subprocess.PIPE
        )

    def inspect(self, repo):
        return inspect_git_controls(
            repo, self.required
        )

    def test_installed_control(self):
        self.assertEqual(
            self.inspect(self.a)["verdict"],
            "SUPPORTED"
        )

    def test_missing_control_in_other_clone(self):
        result = self.inspect(self.b)
        self.assertEqual(
            result["verdict"], "CONTRADICTED"
        )
        self.assertEqual(
            result["controls"]["pre-commit"]["reason"],
            "REQUIRED_CONTROL_ABSENT"
        )

    def test_modified_control(self):
        self.hook.write_bytes(b"#!/bin/sh\nexit 0\n")
        self.assertEqual(
            self.inspect(self.a)["verdict"],
            "CONTRADICTED"
        )

    def test_disabled_control(self):
        self.hook.chmod(0o644)
        self.assertEqual(
            self.inspect(self.a)["verdict"],
            "CONTRADICTED"
        )

    def test_redirected_hooks_directory(self):
        self.git(
            "-C", str(self.a), "config",
            "core.hooksPath", ".git/disabled-hooks"
        )
        self.assertEqual(
            self.inspect(self.a)["verdict"],
            "CONTRADICTED"
        )

    def test_installation_not_execution(self):
        result = self.inspect(self.a)
        self.assertEqual(
            result["execution"], "NOT_ESTABLISHED"
        )
        self.assertEqual(
            result["enforcement"], "NOT_ESTABLISHED"
        )

    def test_empty_policy(self):
        self.assertEqual(
            inspect_git_controls(
                self.a, {}
            )["verdict"],
            "INVALID_EVIDENCE"
        )

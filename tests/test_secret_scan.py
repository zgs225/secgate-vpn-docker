#!/usr/bin/env python3
"""Tests for scripts/secret-scan.py (stdlib unittest only, temp dirs)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNER = os.path.join(REPO_ROOT, "scripts", "secret-scan.py")
GIT = shutil.which("git")

# Build sensitive-looking fixtures dynamically so this test file itself stays
# clean when the scanner scans the repository.
LEAK_PRIVATE_IP = "10." + "1.2.3"
LEAK_PUBLIC_IP = "8." + "8.8.8"
LEAK_HOME = "/home/" + "realuser"
LEAK_USERS_HOME = "/Users/" + "realuser"
LEAK_WIN_HOME = "C:\\Users\\" + "realuser"
LEAK_INTERNAL_DOMAIN = "gateway." + "internal"
LEAK_PASSWORD_VALUE = "abc"
LEAK_PASSWORD_LINE = "=".join(("password", LEAK_PASSWORD_VALUE))
LEAK_RBW_ENTRY = "real-" + "item"
LEAK_RBW_LINE = "rbw" + " get " + LEAK_RBW_ENTRY
LEAK_TOKEN = "ghp_" + ("A" * 24)
LEAK_PRIVATE_KEY = "-----BEGIN " + "PRIVATE KEY-----"

FIXTURE_IP = "10." + "88.0.5"
FIXTURE_PASSWORD = "S3cret-" + "Fixture"
SAFE_RFC5737 = ("192.0.2.1", "198.51.100.7", "203.0.113.9")
SAFE_DOMAINS = (
    "vpn.example.com",
    "example.org",
    "example.net",
    "example.test",
    "github.com",
    "ghcr.io",
    "sdwanapp.qianxin.com",
)
SAFE_LINES = [
    "rfc5737 addresses: " + " ".join(SAFE_RFC5737),
    "domains: " + " ".join(SAFE_DOMAINS),
    "local: 127.0.0.1 0.0.0.0 netmask 255.255.255.0",
    "dns: 192.0.2.53",
    "ipv6 doc: 2001:db8::1",
    "attribution: yuez zgs225 yuez.me ghcr.io/zgs225/secgate-vpn-docker",
]


def assign(key: str, value: str) -> str:
    return key + " = " + value


class SecretScanTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="secgate-scan-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = os.path.join(self.tmp, "repo")
        os.makedirs(self.root)
        self.empty_allowlist = self.write_allowlist([])

    def write_allowlist(self, entries, name="allowlist.json"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"entries": entries}, handle)
        return path

    def write_file(self, rel: str, content: str | bytes):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        kwargs = {} if isinstance(content, bytes) else {"encoding": "utf-8"}
        with open(path, mode, **kwargs) as handle:
            handle.write(content)
        return path

    def run_scan(self, *extra, allowlist=None, root=None):
        cmd = [
            sys.executable,
            SCANNER,
            "--root",
            root or self.root,
            "--allowlist",
            allowlist or self.empty_allowlist,
            *extra,
        ]
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def json_findings(self, proc):
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertGreater(data["count"], 0)
        return data["findings"]

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", self.root, *args],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def init_git_repo(self):
        self.git("init", "-q")
        self.git("config", "user.email", "tests@example.invalid")
        self.git("config", "user.name", "SecGate Tests")


class WorktreeScanTests(SecretScanTestBase):
    def test_safe_content_passes(self):
        lines = list(SAFE_LINES)
        lines.append("placeholder: " + assign("password", "${VPN_PASSWORD}"))
        lines.append("placeholder: " + assign("password", "<secret>"))
        lines.append("placeholder: " + assign("password", "true"))
        lines.append("flag: --password-stdin --password-env --code-stdin")
        lines.append('rbw: rbw' + ' get "$SECGATE_RBW_ENTRY"')
        lines.append("rbw: rbw" + " get <rbw-entry>")
        lines.append("rbw: rbw" + " get ${RBW_ENTRY}")
        lines.append("author: alice bob")
        self.write_file("docs/safe.md", "\n".join(lines) + "\n")

        proc = self.run_scan("--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["count"], 0)
        self.assertEqual(data["mode"], "worktree")

        text = self.run_scan()
        self.assertEqual(text.returncode, 0, text.stdout + text.stderr)
        self.assertIn("OK", text.stdout)

    def test_each_rule_detects_and_redacts(self):
        payload = "\n".join(
            [
                "private " + LEAK_PRIVATE_IP,
                "public " + LEAK_PUBLIC_IP,
                "home " + LEAK_HOME,
                "home " + LEAK_USERS_HOME,
                "home " + LEAK_WIN_HOME,
                "domain " + LEAK_INTERNAL_DOMAIN,
                LEAK_PASSWORD_LINE,
                LEAK_RBW_LINE,
                "token " + LEAK_TOKEN,
                LEAK_PRIVATE_KEY,
            ]
        )
        self.write_file("notes/leak.txt", payload + "\n")
        proc = self.run_scan("--json")
        findings = self.json_findings(proc)
        rules = {item["rule"] for item in findings}
        for expected in (
            "private-ipv4",
            "public-ipv4",
            "home-path",
            "internal-domain",
            "secret-assignment",
            "rbw-entry",
            "secret-token",
        ):
            self.assertIn(expected, rules, findings)

        combined = proc.stdout + proc.stderr
        for raw in (
            LEAK_PRIVATE_IP,
            LEAK_PUBLIC_IP,
            LEAK_HOME,
            LEAK_PASSWORD_VALUE,
            LEAK_RBW_ENTRY,
            LEAK_TOKEN,
            "PRIVATE KEY",
        ):
            self.assertNotIn(raw, combined)

        text = self.run_scan()
        self.assertEqual(text.returncode, 1)
        self.assertNotIn(LEAK_PRIVATE_IP, text.stdout + text.stderr)
        self.assertNotIn(LEAK_PASSWORD_VALUE, text.stdout + text.stderr)
        self.assertIn("secret-assignment", text.stdout)
        self.assertIn("rbw-entry", text.stdout)

    def test_allowlist_exact_path_and_token(self):
        self.write_file(
            "tests/fixture.py",
            "\n".join([f'ip = "{FIXTURE_IP}"', assign("password", FIXTURE_PASSWORD)]) + "\n",
        )
        self.write_file("other/leak.txt", FIXTURE_IP + "\n")

        without = self.run_scan("--json")
        findings = self.json_findings(without)
        self.assertGreaterEqual(len(findings), 3)

        allow = self.write_allowlist(
            [
                {
                    "rule": "private-ipv4",
                    "path": "tests/**",
                    "token": FIXTURE_IP,
                    "reason": "test fixture",
                },
                {
                    "rule": "secret-assignment",
                    "path": "tests/**",
                    "token": FIXTURE_PASSWORD,
                    "reason": "test fixture password",
                },
            ],
            name="fixture-allow.json",
        )
        partial = self.run_scan("--json", allowlist=allow)
        remaining = self.json_findings(partial)
        self.assertEqual({item["path"] for item in remaining}, {"other/leak.txt"})
        self.assertTrue(all(item["rule"] == "private-ipv4" for item in remaining))

        os.remove(os.path.join(self.root, "other", "leak.txt"))
        clean = self.run_scan("--json", allowlist=allow)
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)

    def test_allowlist_rejects_broad_or_malformed_entries(self):
        self.write_file("notes/leak.txt", LEAK_PRIVATE_IP + "\n")
        bad_cases = {
            "bad-json": "{not json",
            "unknown-rule": json.dumps(
                {"entries": [{"rule": "not-a-rule", "path": "tests/**", "token": "t", "reason": "x"}]}
            ),
            "missing-reason": json.dumps(
                {"entries": [{"rule": "private-ipv4", "path": "tests/**", "token": "t"}]}
            ),
            "global-path": json.dumps(
                {"entries": [{"rule": "private-ipv4", "path": "**/*", "token": "t", "reason": "x"}]}
            ),
            "global-star": json.dumps(
                {"entries": [{"rule": "private-ipv4", "path": "**", "token": "t", "reason": "x"}]}
            ),
            "both-token-regex": json.dumps(
                {
                    "entries": [
                        {
                            "rule": "private-ipv4",
                            "path": "tests/**",
                            "token": "t",
                            "regex": "^t$",
                            "reason": "x",
                        }
                    ]
                }
            ),
            "extra-key": json.dumps(
                {
                    "entries": [
                        {
                            "rule": "private-ipv4",
                            "path": "tests/**",
                            "token": "t",
                            "reason": "x",
                            "scope": "history",
                        }
                    ]
                }
            ),
        }
        for name, body in bad_cases.items():
            with self.subTest(case=name):
                path = os.path.join(self.tmp, name + ".json")
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(body)
                proc = self.run_scan(allowlist=path)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

        missing = self.run_scan(allowlist=os.path.join(self.tmp, "missing.json"))
        self.assertEqual(missing.returncode, 2)

    def test_worktree_exclusions_and_binary_files(self):
        self.write_file("vendor/pkg.deb", LEAK_PRIVATE_IP + "\n")
        self.write_file("log/app.txt", LEAK_PRIVATE_IP + "\n")
        self.write_file("runtime/state.json", LEAK_PRIVATE_IP + "\n")
        self.write_file("root-home/.bashrc", LEAK_PRIVATE_IP + "\n")
        self.write_file("screenshots/gui-010101.png", LEAK_PRIVATE_IP + "\n")
        self.write_file("__pycache__/mod.py", LEAK_PRIVATE_IP + "\n")
        self.write_file(".git/config", LEAK_PRIVATE_IP + "\n")
        self.write_file("docs/binary.bin", b"\x00" + LEAK_PRIVATE_IP.encode() + b"\x00")

        proc = self.run_scan("--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_missing_root_is_config_error(self):
        proc = self.run_scan(root=os.path.join(self.tmp, "does-not-exist"))
        self.assertEqual(proc.returncode, 2)


@unittest.skipUnless(GIT, "git is required for history/staged tests")
class GitModeTests(SecretScanTestBase):
    def test_history_scan_added_lines_and_allowlist(self):
        self.init_git_repo()
        old_file = "docs/old.txt"
        self.write_file(old_file, LEAK_PRIVATE_IP + "\n" + LEAK_PASSWORD_LINE + "\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "initial commit with fixture leaks")
        # Delete the leak from the worktree; history must still find it.
        os.remove(os.path.join(self.root, old_file))
        self.write_file("README.md", "clean worktree\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "remove fixture leaks")

        clean_tree = self.run_scan("--json")
        self.assertEqual(clean_tree.returncode, 0, clean_tree.stdout + clean_tree.stderr)

        proc = self.run_scan("--history", "--json")
        findings = self.json_findings(proc)
        self.assertEqual({item["path"] for item in findings}, {old_file})
        self.assertEqual(
            {item["rule"] for item in findings},
            {"private-ipv4", "secret-assignment"},
        )
        combined = proc.stdout + proc.stderr
        self.assertNotIn(LEAK_PRIVATE_IP, combined)
        self.assertNotIn(LEAK_PASSWORD_VALUE, combined)
        self.assertTrue(all(item.get("commit") for item in findings))

        allow = self.write_allowlist(
            [
                {
                    "rule": "private-ipv4",
                    "path": "docs/**",
                    "token": LEAK_PRIVATE_IP,
                    "reason": "history fixture",
                },
                {
                    "rule": "secret-assignment",
                    "path": "docs/**",
                    "token": LEAK_PASSWORD_VALUE,
                    "reason": "history fixture password",
                },
            ],
            name="history-allow.json",
        )
        allowed = self.run_scan("--history", "--json", allowlist=allow)
        self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)

    def test_all_mode_scans_worktree_and_history(self):
        self.init_git_repo()
        self.write_file("docs/old.txt", LEAK_PRIVATE_IP + "\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "add old leak")
        self.write_file("docs/new.txt", LEAK_PUBLIC_IP + "\n")

        proc = self.run_scan("--all", "--json")
        findings = self.json_findings(proc)
        self.assertEqual({item["path"] for item in findings}, {"docs/old.txt", "docs/new.txt"})
        self.assertEqual({item["rule"] for item in findings}, {"private-ipv4", "public-ipv4"})

    def test_staged_scan(self):
        self.init_git_repo()
        self.write_file("README.md", "clean\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "initial")

        self.write_file("draft.txt", LEAK_PRIVATE_IP + "\n")
        unmapped = self.run_scan("--staged", "--json")
        self.assertEqual(unmapped.returncode, 0, unmapped.stdout + unmapped.stderr)

        self.git("add", "draft.txt")
        proc = self.run_scan("--staged", "--json")
        findings = self.json_findings(proc)
        self.assertEqual({item["path"] for item in findings}, {"draft.txt"})
        self.assertEqual({item["rule"] for item in findings}, {"private-ipv4"})

        allow = self.write_allowlist(
            [
                {
                    "rule": "private-ipv4",
                    "path": "draft.txt",
                    "token": LEAK_PRIVATE_IP,
                    "reason": "staged fixture",
                }
            ],
            name="staged-allow.json",
        )
        allowed = self.run_scan("--staged", "--json", allowlist=allow)
        self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)

    def test_history_outside_git_repo_fails_closed(self):
        self.write_file("notes/leak.txt", LEAK_PRIVATE_IP + "\n")
        proc = self.run_scan("--history")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for scripts/agent-setup.sh (stdlib unittest, temp HOME/repo).

The installer is exercised with an isolated PATH containing only a python3
symlink, so the tests never depend on pi / claude / codex being installed and
never touch the real home directory or repository.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SETUP_SCRIPT = os.path.join(REPO_ROOT, "scripts", "agent-setup.sh")
BASH = shutil.which("bash") or "/bin/bash"


class InstallConfigTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="secgate-setup-test-")
        self.tmp = self._tmp.name
        self.home = os.path.join(self.tmp, "home")
        self.repo = os.path.join(self.tmp, "repo")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.home)
        os.makedirs(self.bin)
        os.symlink(sys.executable, os.path.join(self.bin, "python3"))

        os.makedirs(os.path.join(self.repo, "control"))
        with open(
            os.path.join(self.repo, "control", "secgate_mcp.py"),
            "w",
            encoding="utf-8",
        ) as handle:
            handle.write("#!/usr/bin/env python3\n")
        skill_dir = os.path.join(self.repo, ".agents", "skills", "secgate-vpn")
        os.makedirs(os.path.join(skill_dir, "references"))
        with open(os.path.join(skill_dir, "SKILL.md"), "w", encoding="utf-8") as handle:
            handle.write("---\nname: secgate-vpn\ndescription: test skill\n---\n")
        with open(
            os.path.join(skill_dir, "references", "tools.md"), "w", encoding="utf-8"
        ) as handle:
            handle.write("tools\n")
        self.skill_dir = os.path.realpath(skill_dir)

        self.base_env = {
            "PATH": self.bin,
            "HOME": self.home,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        self.script = os.path.realpath(SETUP_SCRIPT)

    def tearDown(self):
        self._tmp.cleanup()

    # -- helpers -----------------------------------------------------------

    def run_setup(self, *args, extra_env=None, repo=True, home=True):
        cmd = [BASH, self.script] + list(args)
        if repo:
            cmd.extend(["--repo", self.repo])
        if home:
            cmd.extend(["--home", self.home])
        env = dict(self.base_env)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            cmd,
            env=env,
            cwd=self.tmp,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )

    def pi_config_path(self):
        return os.path.join(self.home, ".pi", "agent", "mcp.json")

    def codex_config_path(self):
        return os.path.join(self.home, ".codex", "config.toml")

    def agents_skill_link(self):
        return os.path.join(self.home, ".agents", "skills", "secgate-vpn")

    def claude_skill_link(self):
        return os.path.join(self.home, ".claude", "skills", "secgate-vpn")

    def expected_mcp_script(self):
        return os.path.join(os.path.realpath(self.repo), "control", "secgate_mcp.py")

    def write_pi_seed(self, data, mode=0o644):
        path = self.pi_config_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
        os.chmod(path, mode)
        return path

    def read_json(self, path):
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)

    def snapshot_tree(self, root):
        snapshot = {}
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, root)
                with open(full, "rb") as handle:
                    snapshot[rel] = handle.read()
        return snapshot

    # -- pi ----------------------------------------------------------------

    def test_pi_install_merges_preserves_trilium_and_sets_mode(self):
        seed = {
            "mcpServers": {
                "trilium": {"command": "trilium-mcp", "args": ["serve"]}
            },
            "customTopLevel": {"keep": True},
        }
        path = self.write_pi_seed(seed)
        before_repo = self.snapshot_tree(self.repo)

        proc = self.run_setup("--client", "pi")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

        data = self.read_json(path)
        self.assertEqual(data["mcpServers"]["trilium"], seed["mcpServers"]["trilium"])
        self.assertEqual(data["customTopLevel"], {"keep": True})
        self.assertEqual(data["$schema"], "https://pi.dev/schemas/mcp.schema.json")
        entry = data["mcpServers"]["secgate-vpn"]
        self.assertEqual(entry["command"], "python3")
        self.assertEqual(entry["args"], [self.expected_mcp_script()])
        self.assertTrue(os.path.isabs(entry["args"][0]))
        self.assertEqual(entry["env"], {"SECGATE_CONTAINER": "secgate-gui"})
        self.assertIn("description", entry)

        link = self.agents_skill_link()
        self.assertTrue(os.path.islink(link))
        self.assertEqual(os.path.realpath(link), self.skill_dir)
        self.assertFalse(os.path.lexists(self.claude_skill_link()))
        self.assertEqual(self.snapshot_tree(self.repo), before_repo)

    def test_pi_install_is_idempotent_and_container_override(self):
        proc = self.run_setup("--client", "pi")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        path = self.pi_config_path()
        with open(path, "rb") as handle:
            first = handle.read()

        proc = self.run_setup("--client", "pi")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(path, "rb") as handle:
            second = handle.read()
        self.assertEqual(first, second)
        data = self.read_json(path)
        self.assertEqual(list(data["mcpServers"]), ["secgate-vpn"])

        proc = self.run_setup("--client", "pi", "--container", "alt-container")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = self.read_json(path)
        self.assertEqual(
            data["mcpServers"]["secgate-vpn"]["env"],
            {"SECGATE_CONTAINER": "alt-container"},
        )
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_pi_print_config_is_valid_json_and_writes_nothing(self):
        before_repo = self.snapshot_tree(self.repo)
        proc = self.run_setup(
            "--client", "pi", "--print-config", "--container", "demo-ct"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        entry = data["mcpServers"]["secgate-vpn"]
        self.assertEqual(entry["args"], [self.expected_mcp_script()])
        self.assertEqual(entry["env"], {"SECGATE_CONTAINER": "demo-ct"})
        self.assertFalse(os.path.exists(os.path.dirname(self.pi_config_path())))
        self.assertFalse(os.path.lexists(self.agents_skill_link()))
        self.assertEqual(self.snapshot_tree(self.repo), before_repo)

    def test_pi_uninstall_removes_only_secgate_and_link(self):
        seed = {
            "mcpServers": {
                "trilium": {"command": "trilium-mcp", "args": ["serve"]},
                "other": {"command": "other", "args": []},
            },
            "customTopLevel": 123,
        }
        path = self.write_pi_seed(seed)
        proc = self.run_setup("--client", "pi")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        proc = self.run_setup("--client", "pi", "--uninstall")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = self.read_json(path)
        self.assertEqual(data["mcpServers"]["trilium"], seed["mcpServers"]["trilium"])
        self.assertEqual(data["mcpServers"]["other"], seed["mcpServers"]["other"])
        self.assertNotIn("secgate-vpn", data["mcpServers"])
        self.assertEqual(data["customTopLevel"], 123)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertFalse(os.path.lexists(self.agents_skill_link()))

        proc = self.run_setup("--client", "pi", "--uninstall")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.read_json(path)["mcpServers"], data["mcpServers"])

    def test_pi_check_detects_config_and_permissions(self):
        proc = self.run_setup("--client", "pi", "--check")
        self.assertEqual(proc.returncode, 1)
        proc = self.run_setup("--client", "pi")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = self.run_setup("--client", "pi", "--check")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        path = self.pi_config_path()
        os.chmod(path, 0o644)
        proc = self.run_setup("--client", "pi", "--check")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("600", proc.stdout)

    def test_invalid_json_is_not_clobbered(self):
        path = self.pi_config_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{ not valid json")
        os.chmod(path, 0o600)
        proc = self.run_setup("--client", "pi")
        self.assertEqual(proc.returncode, 2)
        with open(path, "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "{ not valid json")
        self.assertFalse(os.path.lexists(self.agents_skill_link()))

    def test_uninstall_preserves_foreign_skill_link(self):
        foreign = os.path.join(self.tmp, "foreign-skill")
        os.makedirs(foreign)
        link = self.agents_skill_link()
        os.makedirs(os.path.dirname(link), exist_ok=True)
        os.symlink(foreign, link)

        proc = self.run_setup("--client", "pi")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(os.path.realpath(link), os.path.realpath(foreign))
        self.assertIn("leaving it untouched", proc.stderr)

        proc = self.run_setup("--client", "pi", "--uninstall")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(os.path.islink(link))
        self.assertEqual(os.path.realpath(link), os.path.realpath(foreign))

    # -- codex -------------------------------------------------------------

    def test_codex_install_marked_block_preserves_existing_toml(self):
        original = (
            "# user codex config\n"
            'model = "gpt-5"\n'
            "\n"
            "[mcp_servers.other]\n"
            'command = "other-mcp"\n'
            'args = ["serve"]\n'
        )
        path = self.codex_config_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(original)
        os.chmod(path, 0o644)

        proc = self.run_setup("--client", "codex")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path, "r", encoding="utf-8") as handle:
            first = handle.read()
        self.assertIn('model = "gpt-5"', first)
        self.assertIn("[mcp_servers.other]", first)
        self.assertIn('command = "other-mcp"', first)
        self.assertEqual(
            first.count("# >>> secgate-vpn (managed by agent-setup.sh) >>>"), 1
        )
        self.assertEqual(first.count("# <<< secgate-vpn <<<"), 1)
        self.assertIn("[mcp_servers.secgate-vpn]", first)
        self.assertIn(self.expected_mcp_script(), first)
        self.assertIn('SECGATE_CONTAINER = "secgate-gui"', first)

        try:
            import tomllib

            with open(path, "rb") as handle:
                parsed = tomllib.load(handle)
            self.assertEqual(parsed["model"], "gpt-5")
            self.assertIn("other", parsed["mcp_servers"])
            server = parsed["mcp_servers"]["secgate-vpn"]
            self.assertEqual(server["command"], "python3")
            self.assertEqual(server["args"], [self.expected_mcp_script()])
            self.assertEqual(server["env"], {"SECGATE_CONTAINER": "secgate-gui"})
        except ImportError:
            pass

        proc = self.run_setup("--client", "codex")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(path, "r", encoding="utf-8") as handle:
            second = handle.read()
        self.assertEqual(first, second)
        self.assertEqual(
            second.count("# >>> secgate-vpn (managed by agent-setup.sh) >>>"), 1
        )

        proc = self.run_setup("--client", "codex", "--check")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        proc = self.run_setup("--client", "codex", "--print-config")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# >>> secgate-vpn (managed by agent-setup.sh) >>>", proc.stdout)
        self.assertIn(self.expected_mcp_script(), proc.stdout)

        proc = self.run_setup("--client", "codex", "--uninstall")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(path, "r", encoding="utf-8") as handle:
            after = handle.read()
        self.assertIn('model = "gpt-5"', after)
        self.assertIn("[mcp_servers.other]", after)
        self.assertIn('command = "other-mcp"', after)
        self.assertNotIn("secgate-vpn", after)
        self.assertFalse(os.path.lexists(self.agents_skill_link()))

    def test_codex_refuses_unmanaged_duplicate_table(self):
        path = self.codex_config_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        original = '[mcp_servers.secgate-vpn]\ncommand = "manual"\n'
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(original)
        proc = self.run_setup("--client", "codex")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unmanaged", proc.stderr)
        with open(path, "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), original)

    # -- claude / all / links ---------------------------------------------

    def test_all_clients_install_prints_claude_command_and_links(self):
        proc = self.run_setup("--client", "all")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("claude mcp add", proc.stdout)
        self.assertIn("--scope user", proc.stdout)
        self.assertIn("secgate-vpn", proc.stdout)
        self.assertIn(self.expected_mcp_script(), proc.stdout)

        for link in (self.agents_skill_link(), self.claude_skill_link()):
            self.assertTrue(os.path.islink(link), link)
            self.assertEqual(os.path.realpath(link), self.skill_dir)

        self.assertTrue(os.path.isfile(self.pi_config_path()))
        self.assertTrue(os.path.isfile(self.codex_config_path()))

        proc = self.run_setup("--client", "all", "--check")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        proc = self.run_setup("--client", "all", "--uninstall")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.lexists(self.agents_skill_link()))
        self.assertFalse(os.path.lexists(self.claude_skill_link()))
        self.assertNotIn(
            "secgate-vpn", self.read_json(self.pi_config_path())["mcpServers"]
        )
        with open(self.codex_config_path(), "r", encoding="utf-8") as handle:
            self.assertNotIn("secgate-vpn", handle.read())

    # -- project scope -----------------------------------------------------

    def test_project_scope_warns_and_writes_repo_local_configs(self):
        proc = self.run_setup("--client", "pi", "--scope", "project")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("trust", proc.stderr.lower())
        self.assertIn("gitignore", proc.stderr.lower())
        project_pi = os.path.join(self.repo, ".pi", "mcp.json")
        self.assertTrue(os.path.isfile(project_pi))
        self.assertEqual(stat.S_IMODE(os.stat(project_pi).st_mode), 0o600)
        data = self.read_json(project_pi)
        self.assertEqual(
            data["mcpServers"]["secgate-vpn"]["args"], [self.expected_mcp_script()]
        )
        self.assertFalse(os.path.exists(os.path.dirname(self.pi_config_path())))
        self.assertFalse(os.path.lexists(self.agents_skill_link()))

        proc = self.run_setup("--client", "claude", "--scope", "project")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("trust", proc.stderr.lower())
        project_claude = os.path.join(self.repo, ".mcp.json")
        self.assertTrue(os.path.isfile(project_claude))
        claude_data = self.read_json(project_claude)
        entry = claude_data["mcpServers"]["secgate-vpn"]
        self.assertEqual(entry["command"], "python3")
        self.assertEqual(entry["args"], [self.expected_mcp_script()])
        self.assertEqual(entry["env"], {"SECGATE_CONTAINER": "secgate-gui"})

        proc = self.run_setup("--client", "codex", "--scope", "project")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("not supported", proc.stderr)
        self.assertFalse(os.path.exists(self.codex_config_path()))

        proc = self.run_setup("--client", "pi", "--scope", "project", "--check")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        proc = self.run_setup("--client", "pi", "--scope", "project", "--uninstall")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = self.read_json(project_pi)
        self.assertNotIn("secgate-vpn", data.get("mcpServers", {}))

        proc = self.run_setup(
            "--client", "claude", "--scope", "project", "--uninstall"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        claude_data = self.read_json(project_claude)
        self.assertNotIn("secgate-vpn", claude_data.get("mcpServers", {}))

    # -- repository safety -------------------------------------------------

    def test_user_scope_never_modifies_repo(self):
        before = self.snapshot_tree(self.repo)
        proc = self.run_setup("--client", "all")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.snapshot_tree(self.repo), before)
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".pi")))
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".mcp.json")))
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".codex")))

        proc = self.run_setup("--client", "all", "--uninstall")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.snapshot_tree(self.repo), before)


if __name__ == "__main__":
    unittest.main()

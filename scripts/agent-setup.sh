#!/usr/bin/env bash
# Install/remove SecGate VPN MCP + skill configuration for pi, Claude Code, Codex.
#
# Default scope is user: only files under $HOME (and the skill symlinks) are
# written. Project scope writes gitignored local files (.pi/mcp.json / .mcp.json)
# for the current checkout and prints a trust warning.
set -euo pipefail

SCRIPT_PATH="${BASH_SOURCE[0]}"
case "$SCRIPT_PATH" in
  */*) SCRIPT_DIR="$(cd -- "${SCRIPT_PATH%/*}" && pwd)" ;;
  *) SCRIPT_DIR="$(pwd)" ;;
esac
export SECGATE_SETUP_SCRIPT_DIR="$SCRIPT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
  echo "agent-setup.sh: python3 not found in PATH" >&2
  exit 2
fi

exec python3 - "$@" <<'PY'
import argparse
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

SERVER_NAME = "secgate-vpn"
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SCHEMA_URL = "https://pi.dev/schemas/mcp.schema.json"
DESCRIPTION = "SecGate VPN 控制：状态、link 管理、连接/断开、2FA"
SKILL_REL = os.path.join(".agents", "skills", SERVER_NAME)

CODEX_START = "# >>> secgate-vpn (managed by agent-setup.sh) >>>"
CODEX_END = "# <<< secgate-vpn <<<"
CODEX_BLOCK_RE = re.compile(
    r"^# >>> secgate-vpn \(managed by agent-setup\.sh\) >>>\n"
    r".*?^# <<< secgate-vpn <<<\n?",
    re.MULTILINE | re.DOTALL,
)
UNMARKED_CODEX_RE = re.compile(r"^[ \t]*\[mcp_servers\.secgate-vpn\][ \t]*$", re.MULTILINE)


def warn(message):
    print("agent-setup.sh: " + message, file=sys.stderr)


def fail(message, code=2):
    print("agent-setup.sh: error: " + message, file=sys.stderr)
    raise SystemExit(code)


def resolve_home(arg):
    home = arg if arg else os.environ.get("HOME", "")
    if not home:
        fail("HOME is not set; pass --home DIR")
    home = os.path.realpath(os.path.abspath(os.path.expanduser(home)))
    if not os.path.isdir(home):
        fail("home directory does not exist: %s" % home)
    return home


def resolve_repo(arg):
    if arg:
        repo = arg
    else:
        script_dir = os.environ.get("SECGATE_SETUP_SCRIPT_DIR", os.getcwd())
        repo = None
        for cwd in (script_dir, os.getcwd()):
            try:
                out = subprocess.check_output(
                    ["git", "-C", cwd, "rev-parse", "--show-toplevel"],
                    stderr=subprocess.DEVNULL,
                    text=True,
                ).strip()
                if out:
                    repo = out
                    break
            except Exception:
                pass
        if not repo:
            candidate = os.path.dirname(os.path.abspath(script_dir))
            if os.path.isfile(os.path.join(candidate, "control", "secgate_mcp.py")):
                repo = candidate
        if not repo:
            fail("could not determine repo root; pass --repo DIR")
    repo = os.path.realpath(os.path.abspath(os.path.expanduser(repo)))
    if not os.path.isdir(repo):
        fail("repo is not a directory: %s" % repo)
    return repo


def resolve_container(arg):
    container = arg or os.environ.get("SECGATE_CONTAINER") or "secgate-gui"
    if not CONTAINER_RE.match(container):
        fail("invalid container name: %r" % (container,))
    return container


def mcp_script_path(repo):
    return os.path.join(repo, "control", "secgate_mcp.py")


def entry_env(container):
    env = {"SECGATE_CONTAINER": container}
    ssh_host = os.environ.get("SECGATE_SSH_HOST", "").strip()
    if ssh_host:
        if any(c.isspace() for c in ssh_host):
            fail("invalid SECGATE_SSH_HOST")
        env["SECGATE_SSH_HOST"] = ssh_host
    docker = os.environ.get("SECGATE_DOCKER", "").strip()
    if docker:
        if any(c.isspace() for c in docker):
            fail("invalid SECGATE_DOCKER")
        env["SECGATE_DOCKER"] = docker
    return env


def pi_entry(repo, container):
    return {
        "command": "python3",
        "args": [mcp_script_path(repo)],
        "env": entry_env(container),
        "description": DESCRIPTION,
    }


def claude_entry(repo, container):
    return {
        "command": "python3",
        "args": [mcp_script_path(repo)],
        "env": entry_env(container),
    }


def pi_config(repo, container):
    return {
        "$schema": SCHEMA_URL,
        "mcpServers": {SERVER_NAME: pi_entry(repo, container)},
    }


def toml_quote(value):
    return json.dumps(value, ensure_ascii=False)


def codex_block(repo, container):
    env = entry_env(container)
    env_parts = [f"{key} = {toml_quote(val)}" for key, val in env.items()]
    lines = [
        CODEX_START,
        "[mcp_servers.secgate-vpn]",
        'command = "python3"',
        "args = [%s]" % toml_quote(mcp_script_path(repo)),
        "env = { %s }" % ", ".join(env_parts),
        CODEX_END,
    ]
    return "\n".join(lines) + "\n"


def load_json_object(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        fail("cannot parse %s: %s" % (path, exc))
    if not isinstance(data, dict):
        fail("%s must contain a JSON object" % path)
    return data


def atomic_write(path, content, mode=0o600):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".secgate-setup-", dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def update_mcp_json(path, entry, *, uninstall=False, include_schema=False):
    existing = load_json_object(path)
    if uninstall:
        if existing is None:
            print("nothing to remove: %s" % path)
            return True
        servers = existing.get("mcpServers")
        if not isinstance(servers, dict) or SERVER_NAME not in servers:
            print("not present in %s" % path)
            return True
        del servers[SERVER_NAME]
        atomic_write(path, json.dumps(existing, ensure_ascii=False, indent=2) + "\n")
        print("removed %s from %s" % (SERVER_NAME, path))
        return True

    if existing is None:
        data = {}
        if include_schema:
            data["$schema"] = SCHEMA_URL
        data["mcpServers"] = {SERVER_NAME: entry}
    else:
        data = existing
        if include_schema and "$schema" not in data:
            data["$schema"] = SCHEMA_URL
        servers = data.get("mcpServers")
        if servers is None:
            servers = {}
            data["mcpServers"] = servers
        if not isinstance(servers, dict):
            fail("%s: mcpServers must be a JSON object" % path)
        servers[SERVER_NAME] = entry
    content = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    atomic_write(path, content)
    print("installed %s MCP config: %s" % (SERVER_NAME, path))
    return True


def write_codex(path, repo, container, *, uninstall=False):
    exists = os.path.exists(path)
    if uninstall:
        if not exists:
            print("nothing to remove: %s" % path)
            return True
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        cleaned = CODEX_BLOCK_RE.sub("", text)
        if cleaned == text:
            print("not present in %s" % path)
            return True
        if cleaned.strip() == "":
            new_text = ""
        else:
            new_text = cleaned
            if not new_text.endswith("\n"):
                new_text += "\n"
        atomic_write(path, new_text)
        print("removed %s block from %s" % (SERVER_NAME, path))
        return True

    if exists:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    else:
        text = ""
    cleaned = CODEX_BLOCK_RE.sub("", text)
    if UNMARKED_CODEX_RE.search(cleaned):
        fail(
            "%s already has an unmanaged [mcp_servers.%s] table; "
            "remove it before installing the managed block" % (path, SERVER_NAME)
        )
    block = codex_block(repo, container)
    prefix = cleaned.rstrip("\n")
    new_text = (prefix + "\n\n" + block) if prefix else block
    if exists and new_text == text:
        try:
            if stat.S_IMODE(os.stat(path).st_mode) == 0o600:
                print("up to date: %s" % path)
                return True
        except OSError:
            pass
    atomic_write(path, new_text)
    print("installed %s config: %s" % (SERVER_NAME, path))
    return True


def claude_base_args(repo, container, scope):
    env = entry_env(container)
    args = ["claude", "mcp", "add", "--scope", scope]
    for key, value in env.items():
        args.extend(["--env", "%s=%s" % (key, value)])
    args.extend([SERVER_NAME, "--", "python3", mcp_script_path(repo)])
    return args


def claude_user_cli(action, repo, container, home):
    env = os.environ.copy()
    env["HOME"] = home
    exe = shutil.which("claude", path=env.get("PATH", ""))
    if action == "install":
        cmd = claude_base_args(repo, container, "user")
    else:
        cmd = ["claude", "mcp", "remove", "--scope", "user", SERVER_NAME]
    if not exe:
        print("claude CLI not found; run:")
        print("  " + shlex.join(cmd))
        return True
    cmd[0] = exe
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
    except Exception as exc:
        warn("failed to run claude: %s" % exc)
        print("run manually: " + shlex.join(cmd))
        return False
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        warn(
            "claude command failed (rc=%d)%s"
            % (proc.returncode, (": " + detail) if detail else "")
        )
        print("run manually: " + shlex.join(cmd))
        return False
    print("claude user config updated via CLI (%s)" % action)
    return True


def skill_source(repo):
    return os.path.realpath(os.path.join(repo, SKILL_REL))


def skill_link_paths(home, clients):
    links = []
    if "pi" in clients or "codex" in clients:
        links.append(os.path.join(home, ".agents", "skills", SERVER_NAME))
    if "claude" in clients:
        links.append(os.path.join(home, ".claude", "skills", SERVER_NAME))
    return links


def install_skill_links(home, repo, clients):
    source = skill_source(repo)
    if not os.path.isdir(source):
        fail("skill directory not found: %s" % source)
    ok = True
    for dest in skill_link_paths(home, clients):
        if os.path.islink(dest):
            target = os.path.realpath(dest)
            if target == source:
                print("skill link ok: %s -> %s" % (dest, source))
            else:
                warn(
                    "%s points to %s; leaving it untouched" % (dest, target)
                )
        elif os.path.exists(dest):
            warn("%s exists and is not a symlink; leaving it untouched" % dest)
        else:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            os.symlink(source, dest)
            print("linked skill: %s -> %s" % (dest, source))
    return ok


def uninstall_skill_links(home, repo, clients):
    source = skill_source(repo)
    ok = True
    for dest in skill_link_paths(home, clients):
        if os.path.islink(dest):
            if os.path.realpath(dest) == source:
                os.unlink(dest)
                print("removed skill link: %s" % dest)
            else:
                print(
                    "left skill link untouched (points to %s): %s"
                    % (os.path.realpath(dest), dest)
                )
        elif os.path.exists(dest):
            warn("%s is not a symlink; leaving it untouched" % dest)
        else:
            print("skill link not present: %s" % dest)
    return ok


def check_skill_links(home, repo, clients):
    source = skill_source(repo)
    problems = []
    if not os.path.isdir(source):
        problems.append("skill directory not found: %s" % source)
    for dest in skill_link_paths(home, clients):
        if not os.path.islink(dest):
            problems.append("%s: missing or not a symlink" % dest)
            continue
        target = os.path.realpath(dest)
        if target != source:
            problems.append("%s: points to %s, expected %s" % (dest, target, source))
        else:
            print("[ok] skill link: %s" % dest)
    return problems


def check_mcp_json(path, entry, label):
    problems = []
    if not os.path.isfile(path):
        return ["%s: %s not found" % (label, path)]
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        return ["%s: cannot parse %s: %s" % (label, path, exc)]
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    current = servers.get(SERVER_NAME) if isinstance(servers, dict) else None
    if not isinstance(current, dict):
        return ["%s: mcpServers.%s missing in %s" % (label, SERVER_NAME, path)]
    if current.get("command") != entry["command"]:
        problems.append("%s: command mismatch in %s" % (label, path))
    if current.get("args") != entry["args"]:
        problems.append("%s: args mismatch in %s" % (label, path))
    current_env = current.get("env")
    if not isinstance(current_env, dict) or current_env.get("SECGATE_CONTAINER") != entry["env"]["SECGATE_CONTAINER"]:
        problems.append("%s: env.SECGATE_CONTAINER mismatch in %s" % (label, path))
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError as exc:
        problems.append("%s: stat %s failed: %s" % (label, path, exc))
    else:
        if mode != 0o600:
            problems.append("%s: %s mode is %o, expected 600" % (label, path, mode))
    if not problems:
        print("[ok] %s: %s" % (label, path))
    return problems


def check_codex(path, repo, container):
    problems = []
    if not os.path.isfile(path):
        return ["codex: %s not found" % path]
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        return ["codex: cannot read %s: %s" % (path, exc)]
    blocks = CODEX_BLOCK_RE.findall(text)
    if len(blocks) == 0:
        problems.append("codex: managed block missing in %s" % path)
    elif len(blocks) > 1:
        problems.append("codex: duplicate managed blocks in %s" % path)
    else:
        block = blocks[0]
        expected_args = "args = [%s]" % toml_quote(mcp_script_path(repo))
        if expected_args not in block:
            problems.append("codex: args mismatch in %s" % path)
        env_key = "SECGATE_CONTAINER = %s" % toml_quote(container)
        if env_key not in block:
            problems.append("codex: env.SECGATE_CONTAINER mismatch in %s" % path)
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode != 0o600:
            problems.append("codex: %s mode is %o, expected 600" % (path, mode))
    except OSError as exc:
        problems.append("codex: stat %s failed: %s" % (path, exc))
    try:
        import tomllib

        with open(path, "rb") as handle:
            parsed = tomllib.load(handle)
        servers = parsed.get("mcp_servers")
        if not isinstance(servers, dict) or SERVER_NAME not in servers:
            problems.append("codex: [mcp_servers.%s] not parseable in %s" % (SERVER_NAME, path))
    except ImportError:
        pass
    except Exception as exc:
        problems.append("codex: TOML parse failed for %s: %s" % (path, exc))
    if not problems:
        print("[ok] codex: %s" % path)
    return problems


def check_claude_user(repo, container, home):
    env = os.environ.copy()
    env["HOME"] = home
    exe = shutil.which("claude", path=env.get("PATH", ""))
    if not exe:
        print("[skip] claude: CLI not found; user-scope config is managed by claude CLI")
        return []
    try:
        proc = subprocess.run(
            [exe, "mcp", "list"],
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
        )
    except Exception as exc:
        return ["claude: failed to run claude mcp list: %s" % exc]
    output = (proc.stdout or "") + (proc.stderr or "")
    if SERVER_NAME not in output:
        return ["claude: claude mcp list does not show %s" % SERVER_NAME]
    print("[ok] claude: user-scope server listed")
    return []


def print_config(args, repo, container):
    if args.client == "codex":
        sys.stdout.write(codex_block(repo, container))
    elif args.client == "claude":
        if args.scope == "project":
            payload = {"mcpServers": {SERVER_NAME: claude_entry(repo, container)}}
            sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        else:
            print(shlex.join(claude_base_args(repo, container, "user")))
    else:
        sys.stdout.write(json.dumps(pi_config(repo, container), ensure_ascii=False, indent=2) + "\n")


def install(args, clients, repo, home, container):
    ok = True
    if (args.client == "all" or args.client == "pi"):
        path = (
            os.path.join(home, ".pi", "agent", "mcp.json")
            if args.scope == "user"
            else os.path.join(repo, ".pi", "mcp.json")
        )
        ok = update_mcp_json(
            path,
            pi_entry(repo, container),
            include_schema=True,
        ) and ok
    if args.client in ("all", "claude"):
        if args.scope == "user":
            ok = claude_user_cli("install", repo, container, home) and ok
        else:
            ok = update_mcp_json(
                os.path.join(repo, ".mcp.json"),
                claude_entry(repo, container),
            ) and ok
    if args.client in ("all", "codex"):
        if args.scope == "user":
            ok = write_codex(
                os.path.join(home, ".codex", "config.toml"), repo, container
            ) and ok
        else:
            warn("codex project scope is not supported; skipping codex")
    if args.scope == "user":
        ok = install_skill_links(home, repo, clients) and ok
    return ok


def uninstall(args, clients, repo, home, container):
    ok = True
    if args.client in ("all", "pi"):
        path = (
            os.path.join(home, ".pi", "agent", "mcp.json")
            if args.scope == "user"
            else os.path.join(repo, ".pi", "mcp.json")
        )
        ok = update_mcp_json(path, None, uninstall=True) and ok
    if args.client in ("all", "claude"):
        if args.scope == "user":
            ok = claude_user_cli("uninstall", repo, container, home) and ok
        else:
            ok = update_mcp_json(
                os.path.join(repo, ".mcp.json"), None, uninstall=True
            ) and ok
    if args.client in ("all", "codex"):
        if args.scope == "user":
            ok = write_codex(
                os.path.join(home, ".codex", "config.toml"),
                repo,
                container,
                uninstall=True,
            ) and ok
        else:
            warn("codex project scope is not supported; skipping codex")
    if args.scope == "user":
        ok = uninstall_skill_links(home, repo, clients) and ok
    return ok


def check(args, clients, repo, home, container):
    problems = []
    if args.client in ("all", "pi"):
        path = (
            os.path.join(home, ".pi", "agent", "mcp.json")
            if args.scope == "user"
            else os.path.join(repo, ".pi", "mcp.json")
        )
        problems.extend(check_mcp_json(path, pi_entry(repo, container), "pi"))
    if args.client in ("all", "claude"):
        if args.scope == "user":
            problems.extend(check_claude_user(repo, container, home))
        else:
            problems.extend(
                check_mcp_json(
                    os.path.join(repo, ".mcp.json"),
                    claude_entry(repo, container),
                    "claude",
                )
            )
    if args.client in ("all", "codex"):
        if args.scope == "user":
            problems.extend(
                check_codex(
                    os.path.join(home, ".codex", "config.toml"), repo, container
                )
            )
        else:
            print("[skip] codex: project scope is not supported")
    if args.scope == "user":
        problems.extend(check_skill_links(home, repo, clients))
    for problem in problems:
        print("[FAIL] %s" % problem)
    if problems:
        print("check failed: %d problem(s)" % len(problems))
        return False
    print("check passed")
    return True


def main():
    parser = argparse.ArgumentParser(
        prog="agent-setup.sh",
        description="Install SecGate VPN MCP + skill config for pi / Claude Code / Codex.",
    )
    parser.add_argument("--client", choices=("pi", "claude", "codex", "all"), default="all")
    parser.add_argument("--scope", choices=("user", "project"), default="user")
    operations = parser.add_mutually_exclusive_group()
    operations.add_argument("--uninstall", action="store_true", help="remove managed entries/links")
    operations.add_argument("--check", action="store_true", help="validate installed config")
    operations.add_argument("--print-config", action="store_true", help="print config and exit without writing")
    parser.add_argument("--repo", help="repository root (default: git rev-parse --show-toplevel)")
    parser.add_argument("--home", help="home directory override (default: $HOME)")
    parser.add_argument("--container", help="container name (default: $SECGATE_CONTAINER or secgate-gui)")
    args = parser.parse_args()

    home = resolve_home(args.home)
    repo = resolve_repo(args.repo)
    container = resolve_container(args.container)
    clients = ["pi", "claude", "codex"] if args.client == "all" else [args.client]

    if args.scope == "project":
        warn(
            "WARNING: project-scope MCP config auto-executes after project trust; "
            "keep .pi/mcp.json / .mcp.json gitignored and never commit live configs"
        )

    if not args.uninstall:
        script = mcp_script_path(repo)
        if not os.path.isfile(script):
            fail("control script not found: %s (pass --repo DIR)" % script)

    if args.print_config:
        print_config(args, repo, container)
        return 0
    if args.check:
        return 0 if check(args, clients, repo, home, container) else 1
    if args.uninstall:
        return 0 if uninstall(args, clients, repo, home, container) else 1
    return 0 if install(args, clients, repo, home, container) else 1


if __name__ == "__main__":
    sys.exit(main())
PY

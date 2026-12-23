#!/usr/bin/env bash
# Static checks for the repository: Python syntax, shell syntax, agent
# templates (JSON/TOML), workflow YAML, skill frontmatter and Claude symlink.
# Optional: docker compose config when the docker CLI is available.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

FAIL=0
PASS=0

pass() { PASS=$((PASS + 1)); printf '  \033[32m✔\033[0m %s\n' "$*"; }
fail() { FAIL=$((FAIL + 1)); printf '  \033[31m✘\033[0m %s\n' "$*"; }
info() { printf '  \033[36m·\033[0m %s\n' "$*"; }
section() { printf '\n== %s\n' "$*"; }

shopt -s nullglob

section "Python syntax (py_compile)"
py_files=(control/*.py tests/*.py scripts/secret-scan.py)
if [ "${#py_files[@]}" -eq 0 ]; then
  fail "no Python files found"
else
  if python3 -m py_compile "${py_files[@]}"; then
    pass "py_compile: ${#py_files[@]} files"
  else
    fail "py_compile failed"
  fi
fi

section "Shell syntax (bash -n)"
sh_files=(scripts/*.sh docker-entrypoint.sh tests/test_integration.sh)
missing_sh=0
for f in "${sh_files[@]}"; do
  [ -e "$f" ] || { fail "missing shell file: $f"; missing_sh=1; }
done
if [ "${#sh_files[@]}" -gt 0 ] && [ "$missing_sh" -eq 0 ]; then
  if bash -n "${sh_files[@]}"; then
    pass "bash -n: ${#sh_files[@]} files"
  else
    fail "bash -n failed"
  fi
fi

section "Template examples (JSON / TOML)"
if [ -f agent/mcp.json.example ]; then
  if python3 - <<'PY'
import json
import pathlib
import sys

path = pathlib.Path("agent/mcp.json.example")
text = path.read_text(encoding="utf-8").replace("__SECGATE_REPO__", "/tmp/secgate-repo")
try:
    data = json.loads(text)
except Exception as exc:  # noqa: BLE001
    print(f"invalid JSON: {exc}", file=sys.stderr)
    sys.exit(1)
if not isinstance(data, dict) or not isinstance(data.get("mcpServers"), dict):
    print("agent/mcp.json.example must contain an mcpServers object", file=sys.stderr)
    sys.exit(1)
PY
  then
    pass "agent/mcp.json.example is valid JSON (placeholder replaced)"
  else
    fail "agent/mcp.json.example JSON parse failed"
  fi
else
  fail "missing agent/mcp.json.example"
fi

if [ -f agent/codex.config.toml.example ]; then
  if python3 - <<'PY'
import pathlib
import sys

try:
    import tomllib
except ModuleNotFoundError:
    print("python3 >= 3.11 with tomllib is required", file=sys.stderr)
    sys.exit(1)

path = pathlib.Path("agent/codex.config.toml.example")
text = path.read_text(encoding="utf-8").replace("__SECGATE_REPO__", "/tmp/secgate-repo")
try:
    data = tomllib.loads(text)
except Exception as exc:  # noqa: BLE001
    print(f"invalid TOML: {exc}", file=sys.stderr)
    sys.exit(1)
if not isinstance(data, dict) or not isinstance(data.get("mcp_servers"), dict):
    print("agent/codex.config.toml.example must contain [mcp_servers.secgate-vpn]", file=sys.stderr)
    sys.exit(1)
PY
  then
    pass "agent/codex.config.toml.example is valid TOML (placeholder replaced)"
  else
    fail "agent/codex.config.toml.example TOML parse failed"
  fi
else
  fail "missing agent/codex.config.toml.example"
fi

if [ -f scripts/secret-scan-allowlist.json ]; then
  if python3 -c 'import json, sys; d = json.load(open(sys.argv[1], encoding="utf-8")); sys.exit(0 if isinstance(d, dict) and isinstance(d.get("entries"), list) else 1)' scripts/secret-scan-allowlist.json; then
    pass "scripts/secret-scan-allowlist.json is valid JSON"
  else
    fail "scripts/secret-scan-allowlist.json is invalid"
  fi
else
  fail "missing scripts/secret-scan-allowlist.json"
fi

section "Workflow YAML"
if python3 -c 'import yaml' >/dev/null 2>&1; then
  if python3 - <<'PY'
import glob
import sys

import yaml

files = sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))
if not files:
    print("no workflow files found", file=sys.stderr)
    sys.exit(1)
for name in files:
    try:
        with open(name, "r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except Exception as exc:  # noqa: BLE001
        print(f"{name}: invalid YAML: {exc}", file=sys.stderr)
        sys.exit(1)
    if not isinstance(data, dict):
        print(f"{name}: top-level YAML must be a mapping", file=sys.stderr)
        sys.exit(1)
print(f"parsed {len(files)} workflow file(s)")
PY
  then
    pass "workflow YAML parsed"
  else
    fail "workflow YAML parse failed"
  fi
else
  info "PyYAML not installed; skipping workflow YAML parse (CI installs pyyaml)"
fi

section "Skill frontmatter and Claude symlink"
if [ -f .agents/skills/secgate-vpn/SKILL.md ]; then
  if python3 - <<'PY'
import pathlib
import re
import sys

path = pathlib.Path(".agents/skills/secgate-vpn/SKILL.md")
lines = path.read_text(encoding="utf-8").splitlines()
if not lines or lines[0].strip() != "---":
    print("SKILL.md must start with a YAML frontmatter block", file=sys.stderr)
    sys.exit(1)
end = None
for index in range(1, len(lines)):
    if lines[index].strip() == "---":
        end = index
        break
if end is None:
    print("SKILL.md frontmatter closing --- not found", file=sys.stderr)
    sys.exit(1)
block = lines[1:end]
fields = {}
i = 0
while i < len(block):
    line = block[i]
    if not line.strip() or line.lstrip().startswith("#"):
        i += 1
        continue
    if ":" not in line:
        print(f"invalid frontmatter line: {line!r}", file=sys.stderr)
        sys.exit(1)
    key, value = line.split(":", 1)
    key = key.strip()
    value = value.strip()
    if value in (">", ">-", "|", "|-"):
        parts = []
        i += 1
        while i < len(block) and (block[i].startswith((" ", "\t")) or not block[i].strip()):
            if block[i].strip():
                parts.append(block[i].strip())
            i += 1
        fields[key] = " ".join(parts)
        continue
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    fields[key] = value
    i += 1
name = fields.get("name", "")
description = fields.get("description", "").strip()
if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name):
    print(f"invalid skill name: {name!r}", file=sys.stderr)
    sys.exit(1)
if not description:
    print("skill description must be non-empty", file=sys.stderr)
    sys.exit(1)
print(f"skill frontmatter ok: name={name}")
PY
  then
    pass "SKILL.md frontmatter name/description valid"
  else
    fail "SKILL.md frontmatter invalid"
  fi
else
  fail "missing .agents/skills/secgate-vpn/SKILL.md"
fi

CLAUDE_SKILL_LINK=.claude/skills/secgate-vpn
if [ -L "$CLAUDE_SKILL_LINK" ] && [ -e "$CLAUDE_SKILL_LINK" ]; then
  pass "Claude skill symlink exists and resolves"
else
  fail "$CLAUDE_SKILL_LINK must be a symlink whose target exists"
fi

section "Docker Compose config (optional)"
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  if out=$(docker compose config -q 2>&1); then
    pass "docker compose config is valid"
  else
    fail "docker compose config failed: ${out:0:500}"
  fi
else
  info "docker compose not available; skipping compose config"
fi

printf '\nstatic-check: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]

#!/usr/bin/env python3
"""Stdlib-only secret scanner for the secgate-vpn-docker repository.

Modes:
  worktree (default)  scan files under --root
  --history           scan added lines in `git log -p --all`
  --all               worktree + history
  --staged            scan staged blobs (git index)

Exit codes: 0 clean, 1 findings, 2 tool/config error (fail closed).
Findings are always redacted in output/JSON; raw matched values never leave
this process. Allowlist entries are exact path glob + rule + token/regex +
reason; broad global allow entries are rejected.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
DEFAULT_ALLOWLIST = os.path.join(SCRIPT_DIR, "secret-scan-allowlist.json")

RULES = (
    "private-ipv4",
    "public-ipv4",
    "private-ipv6",
    "public-ipv6",
    "internal-domain",
    "home-path",
    "secret-assignment",
    "secret-token",
    "rbw-entry",
)

EXCLUDED_DIRS = {
    ".git",
    "log",
    "runtime",
    "root-home",
    "__pycache__",
    ".venv",
    "node_modules",
}
MAX_FILE_BYTES = 5 * 1024 * 1024

# Public attribution is intentionally retained in this repository (see LICENSE,
# GHCR paths and SECURITY.md). Never report these identifiers as secrets.
PUBLIC_ATTRIBUTION_DOMAINS = {"yuez.me"}
PUBLIC_ATTRIBUTION_HOME_USERS = {"yuez", "zgs225"}

# Documentation/test-safe domains per spec: example.com/org/net/test plus the
# actual public project/vendor/doc hosts we reference.
SAFE_DOMAIN_SUFFIXES = (
    "example.com",
    "example.org",
    "example.net",
    "example.test",
    "qianxin.com",
    "github.com",
    "ghcr.io",
    "pypi.org",
    "npmjs.org",
)

INTERNAL_DOMAIN_SUFFIXES = (
    "internal",
    "corp",
    "lan",
    "local",
    "intranet",
    "private",
    "home.arpa",
)

# Common file extensions / code words that look like TLDs but are not hosts.
NON_DOMAIN_TLDS = {
    "py", "pyc", "pyo", "sh", "bash", "zsh", "md", "markdown", "rst", "txt",
    "json", "jsonl", "yml", "yaml", "toml", "ini", "cfg", "conf", "xml",
    "html", "htm", "css", "scss", "js", "mjs", "cjs", "ts", "tsx", "jsx",
    "vue", "pem", "crt", "key", "pub", "png", "jpg", "jpeg", "gif", "webp",
    "svg", "ico", "pdf", "deb", "rpm", "part", "sha256", "md5", "log", "sock",
    "lock", "env", "example", "service", "timer", "desktop", "socket",
    "gitignore", "dockerignore", "license", "bak", "tmp", "csv", "tsv",
    "sql", "db", "sqlite", "bin", "so", "a", "o", "exe", "dll", "whl", "tar",
    "gz", "tgz", "xz", "zip", "7z", "jar", "class", "map", "go", "rs", "c",
    "h", "cc", "cpp", "hpp", "rb", "php", "pl", "lua", "vim", "nix",
}

RFC5737_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
PRIVATE_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
)
PRIVATE_IPV6_NETWORKS = (
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)
DOC_IPV6_NETWORKS = (ipaddress.ip_network("2001:db8::/32"),)

IPV4_RE = re.compile(
    r"(?<![0-9A-Za-z_])([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})"
    r"(?![0-9A-Za-z_])(?!\.[0-9])"
)
IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z_:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Za-z_:])"
)
DOMAIN_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,24})(?![A-Za-z0-9_-])"
)

# Plausible public gTLDs. Two-letter TLDs are treated as ccTLDs; longer
# dotted identifiers in code (self.assertEqual, os.path, json.dumps, ...) are
# not domains.
KNOWN_GTLDS = {
    "com", "org", "net", "edu", "gov", "mil", "int", "biz", "pro",
    "mobi", "app", "dev", "cloud", "tech", "xyz", "site", "top",
    "store", "asia", "cat", "coop", "jobs", "tel", "travel", "aero",
    "museum", "post",
}

CC_TLDS = set(
    "ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh "
    "bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr "
    "cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo "
    "fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr "
    "ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr "
    "kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn "
    "mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz "
    "om pa pe pf pg ph pk pl pm pn pr ps pt pw qa re ro rs ru rw sa sb sc sd "
    "se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk "
    "tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws "
    "ye yt za zm zw".split()
)
HOME_POSIX_RE = re.compile(r"(?<![A-Za-z0-9_.-])/(?:home|Users)/([A-Za-z0-9._-]+)")
HOME_WIN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])C:[\\/]+Users[\\/]+([A-Za-z0-9._-]+)"
)
SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<key>password|passwd|pwd|secret|token|api_key|apikey|otp|code|auth)"
    r"(?![A-Za-z0-9_-])\s*[:=]\s*"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`|[^\s,;]+)"
)
RBW_GET_RE = re.compile(r"(?<![A-Za-z0-9_-])rbw\s+get(?:\s|$)")
TOKEN_PATTERNS = (
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("bearer-token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*")),
)

SAFE_ASSIGN_VALUES = {
    "true", "false", "yes", "no", "on", "off", "null", "none", "nil",
    "undefined", "empty", "required", "string", "str", "int", "bool",
    "password", "passwd", "secret", "token", "code", "auth",
    "password-stdin", "password-env", "code-stdin", "code-env",
    "--password", "--code", "***", "****", "xxxx", "changeme-placeholder",
}


@dataclass
class Finding:
    rule: str
    path: str
    line: int
    token: str
    detail: str
    commit: str = ""

    def redacted(self) -> str:
        return redact_token(self.token)

    def public_dict(self) -> dict:
        out = {
            "rule": self.rule,
            "path": self.path,
            "line": self.line,
            "match": self.redacted(),
            "detail": self.detail,
        }
        if self.commit:
            out["commit"] = self.commit
        return out


def redact_token(token: str) -> str:
    """Short redacted preview; never return the full sensitive value."""
    if len(token) <= 4:
        return "***"
    if len(token) <= 8:
        return token[0] + "***"
    return token[:2] + "***" + token[-1]


class ScannerError(Exception):
    """Configuration/tool error => exit 2 (fail closed)."""


class AllowlistError(ScannerError):
    pass


def _glob_to_regex(pattern: str) -> re.Pattern:
    out = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    return re.compile("^" + "".join(out) + "$")


class Allowlist:
    def __init__(self, entries: list[dict], path: str):
        self.path = path
        self.entries = entries
        for entry in entries:
            if "regex" in entry:
                entry["_regex"] = re.compile(entry["regex"])
            entry["_path_re"] = _glob_to_regex(entry["path"])

    def is_allowed(self, finding: Finding) -> bool:
        for entry in self.entries:
            if entry["rule"] != finding.rule:
                continue
            if not entry["_path_re"].match(finding.path):
                continue
            if "token" in entry:
                if entry["token"] == finding.token:
                    return True
            elif entry["_regex"].search(finding.token):
                return True
        return False


def _validate_path_pattern(pattern: object) -> str:
    if not isinstance(pattern, str) or not pattern.strip():
        raise AllowlistError("allowlist path must be a non-empty string")
    if pattern != pattern.strip():
        raise AllowlistError("allowlist path must not have surrounding whitespace")
    if pattern.startswith("/") or pattern.startswith("\\") or ".." in pattern.split("/"):
        raise AllowlistError(f"allowlist path must be repo-relative: {pattern!r}")
    if not re.match(r"^[A-Za-z0-9._-]", pattern):
        raise AllowlistError(f"allowlist path must start with a literal path component: {pattern!r}")
    if not re.search(r"[A-Za-z0-9]", pattern):
        raise AllowlistError(f"allowlist path is too broad: {pattern!r}")
    if pattern in {"*", "**", "**/*", "**/**"}:
        raise AllowlistError(f"global allowlist paths are forbidden: {pattern!r}")
    return pattern


def load_allowlist(path: str) -> Allowlist:
    if not os.path.exists(path):
        raise AllowlistError(f"allowlist not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise AllowlistError(f"cannot parse allowlist {path}: {exc}") from exc
    if not isinstance(data, dict) or set(data.keys()) != {"entries"}:
        raise AllowlistError("allowlist JSON must be an object with only an 'entries' array")
    entries = data["entries"]
    if not isinstance(entries, list):
        raise AllowlistError("allowlist 'entries' must be an array")
    allowed_keys = {"rule", "path", "token", "regex", "reason"}
    cleaned = []
    for index, entry in enumerate(entries):
        where = f"allowlist entry #{index}"
        if not isinstance(entry, dict):
            raise AllowlistError(f"{where} must be an object")
        extra = set(entry.keys()) - allowed_keys
        if extra:
            raise AllowlistError(f"{where} has unsupported keys: {sorted(extra)}")
        rule = entry.get("rule")
        if rule not in RULES:
            raise AllowlistError(f"{where} has unknown rule: {rule!r}")
        _validate_path_pattern(entry.get("path"))
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise AllowlistError(f"{where} requires a non-empty reason")
        has_token = "token" in entry
        has_regex = "regex" in entry
        if has_token == has_regex:
            raise AllowlistError(f"{where} must have exactly one of 'token' or 'regex'")
        if has_token:
            token = entry["token"]
            if not isinstance(token, str) or not token:
                raise AllowlistError(f"{where} token must be a non-empty string")
        else:
            pattern = entry["regex"]
            if not isinstance(pattern, str) or not pattern:
                raise AllowlistError(f"{where} regex must be a non-empty string")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise AllowlistError(f"{where} invalid regex: {exc}") from exc
        cleaned.append(dict(entry))
    return Allowlist(cleaned, path)


def _add_finding(findings, seen, rule, path, line, token, detail, commit=""):
    key = (rule, path, line, token, commit)
    if key in seen:
        return
    seen.add(key)
    findings.append(Finding(rule=rule, path=path, line=line, token=token, detail=detail, commit=commit))


def _classify_ipv4(token: str):
    parts = [int(p) for p in token.split(".")]
    if any(p < 0 or p > 255 for p in parts):
        return None
    if any(len(p) > 1 and p.startswith("0") for p in token.split(".")):
        return None
    if parts == [0, 0, 0, 0]:
        return None
    if token == "127.0.0.1":
        return None
    if parts[0] == 255 and parts[1] == 255:
        return None  # netmask like 255.255.255.0 / 255.255.0.0
    addr = ipaddress.IPv4Address(token)
    if any(addr in net for net in RFC5737_NETWORKS):
        return None  # RFC5737 documentation range
    if any(addr in net for net in PRIVATE_IPV4_NETWORKS):
        return "private-ipv4"
    return "public-ipv4"


def _classify_ipv6(token: str):
    if ":" not in token:
        return None
    if not re.search(r"[0-9A-Fa-f]", token):
        return None
    try:
        addr = ipaddress.IPv6Address(token)
    except ValueError:
        return None
    if addr.is_unspecified or addr.is_loopback:
        return None
    if any(addr in net for net in DOC_IPV6_NETWORKS):
        return None
    if any(addr in net for net in PRIVATE_IPV6_NETWORKS):
        return "private-ipv6"
    if addr.is_multicast:
        return None
    return "public-ipv6"


def _domain_is_safe(domain: str) -> bool:
    lower = domain.lower()
    if any(lower == suffix or lower.endswith("." + suffix) for suffix in SAFE_DOMAIN_SUFFIXES):
        return True
    if any(lower == suffix or lower.endswith("." + suffix) for suffix in PUBLIC_ATTRIBUTION_DOMAINS):
        return True
    return False


def _scan_line(line: str, path: str, line_no: int, commit: str, findings, seen) -> None:
    def add(rule, token, detail):
        _add_finding(findings, seen, rule, path, line_no, token, detail, commit)

    for match in IPV4_RE.finditer(line):
        token = match.group(0)
        rule = _classify_ipv4(token)
        if rule == "private-ipv4":
            add(rule, token, "private/loopback/link-local/CGNAT/fake-ip IPv4 address")
        elif rule == "public-ipv4":
            add(rule, token, "public IPv4 address (not RFC5737)")

    for match in IPV6_RE.finditer(line):
        token = match.group(1)
        rule = _classify_ipv6(token)
        if rule == "private-ipv6":
            add(rule, token, "private IPv6 address")
        elif rule == "public-ipv6":
            add(rule, token, "public IPv6 address (not documentation range)")

    for match in DOMAIN_CANDIDATE_RE.finditer(line):
        domain = match.group(1)
        lower = domain.lower()
        labels = lower.split(".")
        tld = labels[-1]
        if tld in NON_DOMAIN_TLDS:
            continue
        start = match.start(1)
        if start > 0 and line[start - 1] == "/" and not (start > 1 and line[start - 2] == "/"):
            # Single-slash path component such as config/env.local, not a host.
            continue
        if any(lower == s or lower.endswith("." + s) for s in INTERNAL_DOMAIN_SUFFIXES):
            add("internal-domain", domain, "internal/private domain suffix")
            continue
        if _domain_is_safe(domain):
            continue
        if tld not in KNOWN_GTLDS and tld not in CC_TLDS:
            continue
        add("internal-domain", domain, "non-allowlisted FQDN")

    for regex in (HOME_POSIX_RE, HOME_WIN_RE):
        for match in regex.finditer(line):
            user = match.group(1)
            token = match.group(0)
            if set(user) <= {".", "_", "-"}:
                continue
            if user.lower() in PUBLIC_ATTRIBUTION_HOME_USERS:
                continue
            add("home-path", token, "personal home directory path")

    for match in SECRET_ASSIGN_RE.finditer(line):
        key = match.group("key").lower()
        raw_value = match.group("value")
        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'`":
            value = value[1:-1]
        if not value or len(value) < 3:
            continue
        lower = value.lower()
        if lower in SAFE_ASSIGN_VALUES:
            continue
        if value.startswith(("$", "<", "{", "(", "[", "!")):
            continue
        if "${{" in value or "${" in value or value.startswith("{{"):
            continue
        if raw_value[0] not in "\"'`":
            if any(ch in value for ch in "()[]{}\"'`$;"):
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_]", value):
                continue
            if re.fullmatch(r"[A-Z][A-Z0-9]*_[A-Z0-9_]+", value.rstrip(".,:;")):
                # Log/error constant name (e.g. an error-code enum), not a secret.
                continue
        add("secret-assignment", value, f"literal value assigned to '{key}'")

    for subtype, regex in TOKEN_PATTERNS:
        for match in regex.finditer(line):
            add("secret-token", match.group(0), f"credential token pattern ({subtype})")

    for match in RBW_GET_RE.finditer(line):
        rest = line[match.end():]
        try:
            parts = shlex.split(rest, posix=True)
        except ValueError:
            parts = rest.split()
        for part in parts:
            if part.startswith("-"):
                continue
            if not part:
                continue
            if part.startswith(("$", "<", "{", "(", "`")) or "$" in part:
                break
            if part in {"...", "entry", "item"}:
                break
            add("rbw-entry", part, "literal rbw entry name (use env/placeholder instead)")
            break


def _is_excluded_rel(rel: str, allowlist_paths: set[str]) -> bool:
    rel = rel.replace("\\", "/")
    parts = rel.split("/")
    if any(part in EXCLUDED_DIRS for part in parts[:-1]):
        return True
    if parts and parts[-1] in EXCLUDED_DIRS:
        return True
    if rel.endswith((".deb", ".part", ".pyc", ".pyo")):
        return True
    if rel.startswith("screenshots/gui-") and rel.endswith(".png"):
        return True
    if rel in allowlist_paths:
        return True
    return False


def _read_text_file(path: str) -> str | None:
    try:
        size = os.path.getsize(path)
        if size == 0 or size > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_text(rel: str, text: str, findings, seen, commit: str = "") -> None:
    for line_no, line in enumerate(text.splitlines(), start=1):
        _scan_line(line, rel, line_no, commit, findings, seen)


def _allowlist_rel_paths(root: str, allowlist_path: str) -> set[str]:
    paths = {"scripts/secret-scan-allowlist.json"}
    root_abs = os.path.abspath(root)
    allow_abs = os.path.abspath(allowlist_path)
    try:
        rel = os.path.relpath(allow_abs, root_abs)
    except ValueError:
        return paths
    if rel == ".." or rel.startswith("../") or rel.startswith("..\\"):
        return paths
    paths.add(rel.replace(os.sep, "/"))
    return paths


def scan_worktree(root: str, allowlist: Allowlist, allowlist_rel: set[str]):
    findings: list[Finding] = []
    seen = set()
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for name in sorted(filenames):
            abs_path = os.path.join(dirpath, name)
            rel = os.path.relpath(abs_path, root).replace(os.sep, "/")
            if _is_excluded_rel(rel, allowlist_rel):
                continue
            if os.path.islink(abs_path) or not os.path.isfile(abs_path):
                continue
            text = _read_text_file(abs_path)
            if text is None:
                continue
            scanned += 1
            scan_text(rel, text, findings, seen)
    return findings, scanned


def _run_git(root: str, args: list[str]) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(
            ["git", "-C", root] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise ScannerError(f"cannot run git: {exc}") from exc
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip().splitlines()
        detail = msg[-1] if msg else f"git exited {proc.returncode}"
        raise ScannerError(f"git {' '.join(args[:2])} failed: {detail}")
    return proc


def _parse_git_path(raw: str) -> str | None:
    value = raw.strip()
    if value == "/dev/null":
        return None
    if value.startswith('"') and value.endswith('"'):
        try:
            value = value[1:-1].encode("utf-8").decode("unicode_escape")
        except (UnicodeDecodeError, ValueError):
            pass
    if value.startswith("b/"):
        return value[2:]
    if value.startswith("a/"):
        return value[2:]
    return None


def scan_history(root: str, allowlist: Allowlist, allowlist_rel: set[str]):
    proc = _run_git(
        root,
        ["log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--pretty=format:__SECGATE_COMMIT__%H"],
    )
    findings: list[Finding] = []
    seen = set()
    commit = ""
    current_file = None
    state = "none"
    new_line_no = 0
    lines_scanned = 0
    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("__SECGATE_COMMIT__"):
            commit = raw_line[len("__SECGATE_COMMIT__"):].strip()
            current_file = None
            state = "none"
            continue
        if raw_line.startswith("diff --git "):
            current_file = None
            state = "header"
            continue
        if state in ("header", "oldfile") and raw_line.startswith("--- "):
            state = "oldfile"
            continue
        if state in ("header", "oldfile") and raw_line.startswith("+++ "):
            current_file = _parse_git_path(raw_line[4:])
            state = "hunk_wait"
            continue
        if raw_line.startswith("@@"):
            match = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw_line)
            if match:
                new_line_no = int(match.group(1))
                state = "hunk"
            continue
        if state != "hunk":
            continue
        if raw_line.startswith("+"):
            content = raw_line[1:]
            if current_file and not _is_excluded_rel(current_file, allowlist_rel):
                lines_scanned += 1
                _scan_line(content, current_file, new_line_no, commit, findings, seen)
            new_line_no += 1
        elif raw_line.startswith(" "):
            new_line_no += 1
        elif raw_line.startswith("-"):
            continue
        elif raw_line.startswith("\\"):
            continue
    return findings, lines_scanned


def scan_staged(root: str, allowlist: Allowlist, allowlist_rel: set[str]):
    listing = _run_git(root, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
    findings: list[Finding] = []
    seen = set()
    scanned = 0
    for rel in listing.stdout.split("\0"):
        rel = rel.replace("\\", "/")
        if not rel or _is_excluded_rel(rel, allowlist_rel):
            continue
        blob = subprocess.run(
            ["git", "-C", root, "show", f":{rel}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if blob.returncode != 0:
            raise ScannerError(f"cannot read staged blob for {rel}")
        data = blob.stdout
        if not data or len(data) > MAX_FILE_BYTES or b"\0" in data[:8192]:
            continue
        text = data.decode("utf-8", errors="replace")
        scanned += 1
        scan_text(rel, text, findings, seen)
    return findings, scanned


def _apply_allowlist(findings: list[Finding], allowlist: Allowlist) -> list[Finding]:
    return [f for f in findings if not allowlist.is_allowed(f)]


def _output(findings: list[Finding], as_json: bool, mode: str, scanned: int) -> None:
    if as_json:
        payload = {
            "mode": mode,
            "scanned": scanned,
            "count": len(findings),
            "findings": [f.public_dict() for f in findings],
        }
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        return
    for finding in findings:
        commit = f" commit={finding.commit[:12]}" if finding.commit else ""
        print(
            f"{finding.path}:{finding.line}: {finding.rule}: {finding.detail} "
            f"(match: {finding.redacted()}){commit}"
        )
    if not findings:
        print(f"secret-scan: OK ({mode}, {scanned} lines/files scanned)")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scan repository text for secrets and internal identifiers.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--history", action="store_true", help="scan added lines in git history")
    modes.add_argument("--all", action="store_true", help="scan worktree and git history")
    modes.add_argument("--staged", action="store_true", help="scan staged blobs in the git index")
    parser.add_argument("--json", action="store_true", help="emit JSON findings (redacted)")
    parser.add_argument("--allowlist", default=DEFAULT_ALLOWLIST, help="path to allowlist JSON")
    parser.add_argument("--root", default=REPO_ROOT, help="repository root to scan")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(sys.argv[1:] if argv is None else argv)
        root = os.path.abspath(args.root)
        if not os.path.isdir(root):
            raise ScannerError(f"root is not a directory: {root}")
        allowlist_path = os.path.abspath(args.allowlist)
        allowlist = load_allowlist(allowlist_path)
        allowlist_rel = _allowlist_rel_paths(root, allowlist_path)

        mode = "worktree"
        findings: list[Finding] = []
        scanned = 0
        if args.history:
            mode = "history"
            findings, scanned = scan_history(root, allowlist, allowlist_rel)
        elif args.staged:
            mode = "staged"
            findings, scanned = scan_staged(root, allowlist, allowlist_rel)
        elif args.all:
            mode = "all"
            f1, s1 = scan_worktree(root, allowlist, allowlist_rel)
            f2, s2 = scan_history(root, allowlist, allowlist_rel)
            findings = f1 + f2
            scanned = s1 + s2
        else:
            findings, scanned = scan_worktree(root, allowlist, allowlist_rel)

        findings = _apply_allowlist(findings, allowlist)
        findings.sort(key=lambda f: (f.path, f.line, f.rule, f.commit))
        _output(findings, args.json, mode, scanned)
        return 1 if findings else 0
    except SystemExit as exc:
        # argparse uses exit code 2 for usage errors; keep that contract.
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2
    except ScannerError as exc:
        print(f"secret-scan: error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # fail closed on unexpected errors
        print(f"secret-scan: error: unexpected failure: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

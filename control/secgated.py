#!/usr/bin/env python3
"""SecGate VPN control daemon (stdlib only).

Owns the vendor SDK session and exposes a line-delimited JSON RPC server over
a Unix domain socket.  Credentials are stored separately from link metadata
and are never logged, persisted in state/events, or returned in API results.

Wire notes:
  * status.events, when requested via include_events>0, are the most recent N
    events returned in chronological order (oldest -> newest).
  * tunnel.routes is only present when include_routes=true.
  * disconnect is synchronous (logout + wait tun0 gone) and idempotent; an
    active connect/2FA operation is cancelled first.

Env:
  SECGATE_RUNTIME_DIR   default /opt/sslvpnclient/runtime
  SECGATE_SOCKET        default <runtime>/secgate/control.sock
  SECGATE_SDK_SO        default /opt/sslvpnclient/files/bin/libsslvpnsdk.so
  SECGATE_2FA_TTL       default 120 (seconds)
  SECGATE_2FA_MAX_ATTEMPTS default 3
Optional tuning:
  SECGATE_TUNNEL_WAIT_SECONDS default 10
  SECGATE_TUN_GONE_WAIT_SECONDS default 5
"""

from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import logging
import os
import re
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timezone

try:  # package import (tests / python -m)
    from .secgate_sdk import (
        SslVpnStatus,
        SecgateSdk,
        StatusCodeConnect,
        gm_mode_for_edition,
        map_connect_rc,
        map_login_rc,
        map_tunnel_rc,
        status_name,
    )
except ImportError:  # direct script execution / symlink in /usr/local/bin
    from secgate_sdk import (  # type: ignore
        SslVpnStatus,
        SecgateSdk,
        StatusCodeConnect,
        gm_mode_for_edition,
        map_connect_rc,
        map_login_rc,
        map_tunnel_rc,
        status_name,
    )

logger = logging.getLogger("secgated")

DEFAULT_RUNTIME_DIR = "/opt/sslvpnclient/runtime"
MAX_LINE_BYTES = 65536
EVENT_RING_SIZE = 200
OPERATION_RING_SIZE = 20
CHALLENGE_HISTORY_SIZE = 64
VERIFY_RESULT_HISTORY_SIZE = 64

TERMINAL_OP_STATES = {"succeeded", "failed", "cancelled", "expired"}

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


# ---------------------------------------------------------------------------
# Errors / small helpers
# ---------------------------------------------------------------------------

def make_error(code: str, message: str, retryable: bool = False, details=None) -> dict:
    return {
        "code": str(code),
        "message": str(message),
        "retryable": bool(retryable),
        "details": dict(details) if details else {},
    }


class DaemonError(Exception):
    def __init__(self, code: str, message: str, retryable: bool = False, details=None):
        super().__init__(message)
        self.code = str(code)
        self.message = str(message)
        self.retryable = bool(retryable)
        self.details = dict(details) if details else {}

    def to_error(self) -> dict:
        return make_error(self.code, self.message, self.retryable, self.details)


class DaemonLockError(RuntimeError):
    pass


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: str, data) -> None:
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".secgate-", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _fingerprint(data) -> str:
    raw = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _env_number(name: str, default, cast=float):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return cast(raw)
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() not in {"0", "false", "no", "off"}


def _prefix_to_mask(prefix: int) -> str:
    if prefix <= 0:
        return "0.0.0.0"
    if prefix >= 32:
        return "255.255.255.255"
    value = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _check_allowed(params: dict, allowed: set) -> None:
    unknown = sorted(k for k in params if k not in allowed)
    if unknown:
        raise DaemonError("INVALID_ARGUMENT", f"未知参数: {unknown[0]}", False, {"unknown": unknown})


def _require(params: dict, key: str):
    if key not in params:
        raise DaemonError("INVALID_ARGUMENT", f"缺少参数: {key}", False, {"field": key})
    return params[key]


def _opt_bool(params: dict, key: str, default: bool) -> bool:
    if key not in params:
        return default
    value = params[key]
    if not isinstance(value, bool):
        raise DaemonError("INVALID_ARGUMENT", f"{key} 必须是布尔值", False, {"field": key})
    return value


def _opt_int(params: dict, key: str, default: int, lo: int, hi: int) -> int:
    if key not in params:
        return default
    value = params[key]
    if not _is_int(value) or not (lo <= value <= hi):
        raise DaemonError(
            "INVALID_ARGUMENT",
            f"{key} 必须是 {lo}..{hi} 的整数",
            False,
            {"field": key},
        )
    return int(value)


def _validate_link_id(value, field: str = "link_id") -> str:
    if not isinstance(value, str) or not ID_RE.match(value):
        raise DaemonError(
            "INVALID_ARGUMENT",
            "链路 id 格式无效（需匹配 ^[a-z0-9][a-z0-9_-]{0,31}$）",
            False,
            {"field": field},
        )
    return value


def _validate_host(value) -> str:
    if not isinstance(value, str):
        raise DaemonError("INVALID_ARGUMENT", "host 必须是字符串", False, {"field": "host"})
    if not (1 <= len(value) <= 253):
        raise DaemonError("INVALID_ARGUMENT", "host 长度必须为 1..253", False, {"field": "host"})
    if value.startswith("-"):
        raise DaemonError("INVALID_ARGUMENT", "host 不能以 '-' 开头", False, {"field": "host"})
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in value):
        raise DaemonError("INVALID_ARGUMENT", "host 含非法空白或控制字符", False, {"field": "host"})
    if not HOST_RE.match(value):
        raise DaemonError("INVALID_ARGUMENT", "host 含非法字符", False, {"field": "host"})
    return value


def _validate_username(value) -> str:
    if not isinstance(value, str) or not (1 <= len(value) <= 128):
        raise DaemonError("INVALID_ARGUMENT", "username 长度必须为 1..128", False, {"field": "username"})
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise DaemonError("INVALID_ARGUMENT", "username 含控制字符", False, {"field": "username"})
    return value


def _validate_password(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise DaemonError("INVALID_ARGUMENT", "password 必须是字符串", False, {"field": "password"})
    if len(value) > 256:
        raise DaemonError("INVALID_ARGUMENT", "password 长度不能超过 256", False, {"field": "password"})
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise DaemonError("INVALID_ARGUMENT", "password 含控制字符", False, {"field": "password"})
    return value


def _validate_name(value, default: str) -> str:
    if value is None:
        return default
    if not isinstance(value, str) or len(value) > 128:
        raise DaemonError("INVALID_ARGUMENT", "name 必须是不超过 128 字符的字符串", False, {"field": "name"})
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise DaemonError("INVALID_ARGUMENT", "name 含控制字符", False, {"field": "name"})
    return value


def _validate_code(value) -> str:
    if not isinstance(value, str) or not (1 <= len(value) <= 64):
        raise DaemonError("INVALID_ARGUMENT", "code 必须是 1..64 字符的字符串", False, {"field": "code"})
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in value):
        raise DaemonError("INVALID_ARGUMENT", "code 含非法空白或控制字符", False, {"field": "code"})
    return value


def _validate_token(value, field: str) -> str:
    if not isinstance(value, str) or not (1 <= len(value) <= 64):
        raise DaemonError("INVALID_ARGUMENT", f"{field} 必须是 1..64 字符的字符串", False, {"field": field})
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in value):
        raise DaemonError("INVALID_ARGUMENT", f"{field} 含非法空白或控制字符", False, {"field": field})
    return value


def _validate_idempotency_key(value):
    if value is None:
        return None
    if not isinstance(value, str) or not (1 <= len(value) <= 128):
        raise DaemonError(
            "INVALID_ARGUMENT",
            "idempotency_key 必须是不超过 128 字符的非空字符串",
            False,
            {"field": "idempotency_key"},
        )
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise DaemonError("INVALID_ARGUMENT", "idempotency_key 含控制字符", False, {"field": "idempotency_key"})
    return value


# ---------------------------------------------------------------------------
# Unix socket server plumbing
# ---------------------------------------------------------------------------

class ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, server_address, handler_class):
        super().__init__(server_address, handler_class)
        self.daemon_ctrl = None


class RpcRequestHandler(socketserver.StreamRequestHandler):
    def _send(self, obj: dict) -> None:
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionError, OSError):
            pass

    def _wire_error(self, message: str) -> dict:
        return {"ok": False, "error": make_error("INVALID_ARGUMENT", message, False)}

    def handle(self) -> None:
        daemon = self.server.daemon_ctrl
        if daemon is None:
            return
        while True:
            try:
                line = self.rfile.readline(MAX_LINE_BYTES + 1)
            except (ConnectionError, OSError):
                break
            if not line:
                break
            if len(line) > MAX_LINE_BYTES:
                self._send(self._wire_error("请求超过 64KB 限制"))
                break
            try:
                text = line.decode("utf-8")
            except UnicodeDecodeError:
                self._send(self._wire_error("请求不是有效 UTF-8"))
                continue
            if not text.strip():
                continue
            try:
                req = json.loads(text)
            except Exception:
                self._send(self._wire_error("JSON 解析失败"))
                continue
            if not isinstance(req, dict):
                self._send(self._wire_error("请求必须是 JSON 对象"))
                continue
            self._send(daemon.dispatch(req))


# ---------------------------------------------------------------------------
# Daemon core
# ---------------------------------------------------------------------------

class SecgateDaemon:
    def __init__(
        self,
        runtime_dir=None,
        socket_path=None,
        sdk_factory=None,
        sdk_path=None,
        ttl=None,
        max_attempts=None,
        clock=None,
        tunnel_wait_seconds=None,
        tun_gone_wait_seconds=None,
        sweep_interval: float = 0.2,
        trust_cert_first=None,
    ):
        self.runtime_dir = runtime_dir or os.environ.get("SECGATE_RUNTIME_DIR") or DEFAULT_RUNTIME_DIR
        self.control_dir = os.path.join(self.runtime_dir, "secgate")
        os.makedirs(self.control_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.control_dir, 0o700)
        except OSError:
            pass
        self.socket_path = (
            socket_path
            or os.environ.get("SECGATE_SOCKET")
            or os.path.join(self.control_dir, "control.sock")
        )
        self.links_path = os.path.join(self.control_dir, "links.json")
        self.secrets_path = os.path.join(self.control_dir, "secrets.json")
        self.state_path = os.path.join(self.control_dir, "state.json")
        self.lock_path = os.path.join(self.control_dir, "daemon.lock")

        self._clock = clock or time.time
        ttl_value = ttl if ttl is not None else _env_number("SECGATE_2FA_TTL", 120, int)
        try:
            ttl_value = int(ttl_value)
        except (TypeError, ValueError):
            ttl_value = 120
        if ttl_value <= 0:
            ttl_value = 120
        self.ttl = ttl_value

        attempts_value = max_attempts if max_attempts is not None else _env_number("SECGATE_2FA_MAX_ATTEMPTS", 3, int)
        try:
            attempts_value = int(attempts_value)
        except (TypeError, ValueError):
            attempts_value = 3
        if attempts_value < 1:
            attempts_value = 3
        self.max_attempts = attempts_value

        # First-use server certificate trust (TOFU).  The vendor GUI asks the
        # user once; headless control defaults to trusting on first use, which
        # can be disabled with SECGATE_TRUST_CERT_FIRST=0.
        self.trust_cert_first = (
            _env_bool("SECGATE_TRUST_CERT_FIRST", True)
            if trust_cert_first is None
            else bool(trust_cert_first)
        )

        if tunnel_wait_seconds is None:
            tunnel_wait_seconds = _env_number("SECGATE_TUNNEL_WAIT_SECONDS", 10.0, float)
        self._tunnel_wait = max(0.0, float(tunnel_wait_seconds))
        if tun_gone_wait_seconds is None:
            tun_gone_wait_seconds = _env_number("SECGATE_TUN_GONE_WAIT_SECONDS", 5.0, float)
        self._tun_gone_wait = max(0.0, float(tun_gone_wait_seconds))
        self.sweep_interval = max(0.05, float(sweep_interval))

        self.state_lock = threading.RLock()
        self.cond = threading.Condition(self.state_lock)
        self.sdk_lock = threading.RLock()

        self._lock_fd = None
        self._acquire_instance_lock()

        self._shutdown = threading.Event()
        self._stop_sweeper = threading.Event()
        self._started = False
        self._stopped = False
        self._server = None
        self._server_thread = None
        self._sweeper_thread = None
        self._shutting_down = False
        self._gui_probe_cache = (0.0, False)

        # Persistent stores (passwords only in secrets.json, mode 0600).
        self.links: dict = {}
        self.secrets: dict = {}
        self._load_store()

        # Runtime state.
        self.state = "disconnected"
        self.since = self._iso()
        self.active_link_id = None
        self.active_op = None
        self.pending_challenge = None
        self.operations = []
        self.events = deque(maxlen=EVENT_RING_SIZE)
        self.last_error = None
        self.last_callback_status = None
        self.challenge_history = {}
        self.verify_results = {}
        self.op_idem_key = {}
        self.idem_ops = {}
        self.idem_create = {}
        self.idem_delete = {}
        self.sdk_cache = {
            "virtual_addr": "",
            "local_addr": "",
            "mask": "",
            "dns": "",
            "route_count": 0,
            "send_bytes": "",
            "recv_bytes": "",
            "duration": "",
            "sdk_version": "",
            "status_callback": None,
        }

        # SDK backend (injectable).
        self.sdk = None
        if sdk_factory is not None:
            try:
                self.sdk = sdk_factory()
            except Exception as exc:
                logger.error("初始化注入的 SDK 后端失败: %s", exc)
                self.sdk = None
        else:
            try:
                self.sdk = SecgateSdk(sdk_path=sdk_path)
            except Exception as exc:
                logger.error("加载 SecGate SDK 失败: %s", exc)
                self.sdk = None
        if self.sdk is not None:
            setter = getattr(self.sdk, "set_status_listener", None)
            if callable(setter):
                try:
                    setter(self._on_sdk_status)
                except Exception as exc:
                    logger.warning("注册 SDK 状态监听失败: %s", exc)

    # -- clock / time ------------------------------------------------------
    def _now(self) -> float:
        try:
            return float(self._clock())
        except Exception:
            return time.time()

    def _iso(self, ts=None) -> str:
        return _iso_utc(self._now() if ts is None else ts)

    # -- single instance ---------------------------------------------------
    def _acquire_instance_lock(self) -> None:
        fd = None
        try:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise DaemonLockError(f"daemon.lock 已被占用: {self.lock_path}") from exc
            try:
                os.ftruncate(fd, 0)
                os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            except OSError:
                pass
            self._lock_fd = fd
        except DaemonLockError:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        except Exception as exc:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise DaemonLockError(f"无法锁定 daemon.lock: {exc}") from exc

    def _release_instance_lock(self) -> None:
        fd = self._lock_fd
        self._lock_fd = None
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    # -- persistent link / secret store -----------------------------------
    def _load_store(self) -> None:
        links = {}
        try:
            with open(self.links_path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            entries = doc.get("links", []) if isinstance(doc, dict) else []
            if isinstance(entries, list):
                for item in entries:
                    if not isinstance(item, dict):
                        continue
                    lid = item.get("id")
                    if isinstance(lid, str) and ID_RE.match(lid):
                        try:
                            port = int(item.get("port", 443))
                        except (TypeError, ValueError):
                            port = 443
                        links[lid] = {
                            "id": lid,
                            "name": str(item.get("name", lid)),
                            "host": str(item.get("host", "")),
                            "port": port,
                            "edition": item.get("edition") if item.get("edition") in ("domestic", "international") else "domestic",
                            "username": str(item.get("username", "")),
                            "created_at": str(item.get("created_at", self._iso())),
                            "updated_at": str(item.get("updated_at", self._iso())),
                        }
        except FileNotFoundError:
            pass
        except Exception as exc:
            logger.warning("读取 links.json 失败，已忽略: %s", exc)
            links = {}
        self.links = links
        for p in (self.links_path, self.secrets_path):
            try:
                if os.path.exists(p):
                    os.chmod(p, 0o600)
            except OSError:
                pass

        secrets = {}
        try:
            with open(self.secrets_path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            if isinstance(doc, dict):
                for lid, pwd in doc.items():
                    if isinstance(lid, str) and isinstance(pwd, str) and lid in self.links:
                        secrets[lid] = pwd
        except FileNotFoundError:
            pass
        except Exception as exc:
            logger.warning("读取 secrets.json 失败，已忽略: %s", exc)
            secrets = {}
        self.secrets = secrets

    def _save_links_locked(self) -> None:
        links_doc = {
            "version": 1,
            "links": [dict(self.links[lid]) for lid in self.links],
        }
        _atomic_write_json(self.links_path, links_doc)
        _atomic_write_json(self.secrets_path, dict(self.secrets))

    # -- state persistence / events ---------------------------------------
    def _set_state_locked(self, new_state: str) -> None:
        if self.state != new_state:
            self.state = new_state
            self.since = self._iso()

    def _event_locked(self, level: str, event: str, message: str, link_id=None, operation_id=None) -> None:
        self.events.append(
            {
                "ts": self._iso(),
                "level": level,
                "event": event,
                "link_id": link_id,
                "operation_id": operation_id,
                "message": str(message),
            }
        )

    def _op_public(self, op) -> dict:
        if op is None:
            return None
        return {
            "operation_id": op.get("operation_id"),
            "type": op.get("type"),
            "link_id": op.get("link_id"),
            "state": op.get("state"),
            "step": op.get("step"),
            "created_at": op.get("created_at"),
            "updated_at": op.get("updated_at"),
            "error": copy.deepcopy(op.get("error")),
        }

    def _challenge_view_locked(self, ch) -> dict:
        return {
            "challenge_id": ch["challenge_id"],
            "kind": ch["kind"],
            "prompt": ch["prompt"],
            "phone_hint": ch.get("phone_hint", ""),
            "expires_at": _iso_utc(ch["expires_at"]),
            "attempts_remaining": int(ch["attempts_remaining"]),
            "sms_requested": bool(ch.get("sms_requested", False)),
        }

    def _link_summary_locked(self, link_id: str) -> dict:
        rec = self.links[link_id]
        return {
            "id": rec["id"],
            "name": rec["name"],
            "host": rec["host"],
            "port": int(rec["port"]),
            "edition": rec["edition"],
            "username": rec["username"],
            "has_password": link_id in self.secrets,
            "created_at": rec["created_at"],
            "updated_at": rec["updated_at"],
            "active": self.active_link_id == link_id,
        }

    def _find_op_locked(self, op_id: str):
        for op in reversed(self.operations):
            if op.get("operation_id") == op_id:
                return op
        return None

    def _state_snapshot_locked(self) -> dict:
        tunnel = {
            "tun_present": False,
            "tun_name": "tun0",
            "virtual_ip": self.sdk_cache["virtual_addr"],
            "local_addr": self.sdk_cache["local_addr"],
            "mask": self.sdk_cache["mask"],
            "dns": self.sdk_cache["dns"],
            "routes_count": int(self.sdk_cache["route_count"] or 0),
            "send_bytes": self.sdk_cache["send_bytes"],
            "recv_bytes": self.sdk_cache["recv_bytes"],
            "duration": self.sdk_cache["duration"],
            "status_callback": status_name(self.sdk_cache.get("status_callback")),
        }
        return {
            "updated_at": self._iso(),
            "state": self.state,
            "since": self.since,
            "active_link_id": self.active_link_id,
            "active_operation": self._op_public(self.active_op),
            "pending_challenge": self._challenge_view_locked(self.pending_challenge)
            if self.pending_challenge
            else None,
            "tunnel": tunnel,
            "last_error": copy.deepcopy(self.last_error),
            "operations": [self._op_public(op) for op in self.operations[-OPERATION_RING_SIZE:]],
            "events": copy.deepcopy(list(self.events)),
        }

    def _persist_state_locked(self) -> None:
        try:
            _atomic_write_json(self.state_path, self._state_snapshot_locked())
        except Exception as exc:
            logger.warning("写入 state.json 失败: %s", exc)

    def _touch_locked(self) -> None:
        self.cond.notify_all()
        self._persist_state_locked()

    # -- SDK status callback ----------------------------------------------
    def _on_sdk_status(self, status: int) -> None:
        try:
            status = int(status)
        except Exception:
            return
        name = status_name(status)
        need_logout = False  # logout is never needed from callback itself
        try:
            with self.cond:
                self.last_callback_status = status
                self.sdk_cache["status_callback"] = status
                if status == SslVpnStatus.OFFLINE and self.state == "connected":
                    err = make_error("SESSION_DROPPED", "隧道已断开", True)
                    self._set_state_locked("disconnected")
                    self.active_link_id = None
                    self.pending_challenge = None
                    if self.active_op is not None and self.active_op.get("state") not in TERMINAL_OP_STATES:
                        self.active_op["state"] = "failed"
                        self.active_op["step"] = self.active_op.get("step") or "tunnel"
                        self.active_op["updated_at"] = self._iso()
                        self.active_op["error"] = copy.deepcopy(err)
                        self.active_op = None
                    self.last_error = err
                    self._event_locked("warning", "tunnel_offline", "SDK 报告隧道离线", link_id=None)
                    self._touch_locked()
                elif status == SslVpnStatus.FRESHACL:
                    self._event_locked("info", "acl_refreshed", "SDK 刷新了 ACL")
                    self._touch_locked()
                else:
                    # Record callback status without overring the state machine.
                    self._event_locked(
                        "info",
                        "sdk_status",
                        f"SDK 状态回调: {name}",
                        link_id=self.active_link_id,
                    )
                    self._touch_locked()
        except Exception:
            logger.exception("处理 SDK 状态回调失败")
        if need_logout:
            pass

    # -- OS probes ---------------------------------------------------------
    def _run_ip(self, args):
        try:
            proc = subprocess.run(
                ["ip", *args],
                capture_output=True,
                text=True,
                timeout=1,
                check=False,
            )
            return proc.returncode, proc.stdout
        except Exception:
            return 1, ""

    def _probe_tun_present(self) -> bool:
        rc, out = self._run_ip(["-o", "link", "show", "tun0"])
        return rc == 0 and "tun0" in out

    def _probe_os(self) -> dict:
        info = {"tun_present": False, "addr": "", "mask": "", "routes_count": 0}
        present = self._probe_tun_present()
        info["tun_present"] = present
        if not present:
            return info
        rc, out = self._run_ip(["-o", "-4", "addr", "show", "dev", "tun0"])
        if rc == 0:
            for line in out.splitlines():
                m = re.search(r"\binet\s+([0-9.]+)/(\d+)", line)
                if m:
                    info["addr"] = m.group(1)
                    info["mask"] = _prefix_to_mask(int(m.group(2)))
                    break
        rc, out = self._run_ip(["-o", "route", "show", "dev", "tun0"])
        if rc == 0:
            info["routes_count"] = len([ln for ln in out.splitlines() if ln.strip()])
        return info

    def _probe_gui(self) -> bool:
        now = time.monotonic()
        cached_at, cached_value = self._gui_probe_cache
        if now - cached_at < 1.0:
            return cached_value
        result = self._probe_gui_uncached()
        self._gui_probe_cache = (now, result)
        return result

    def _probe_gui_uncached(self) -> bool:
        try:
            entries = os.listdir("/proc")
        except Exception:
            return False
        for entry in entries:
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/cmdline", "rb") as fh:
                    raw = fh.read(4096)
            except Exception:
                continue
            if not raw:
                continue
            for part in raw.split(b"\x00"):
                if not part:
                    continue
                text = part.decode("utf-8", "replace")
                if "/files/bin/sslvpn" in text or os.path.basename(text) == "sslvpn":
                    return True
        return False

    def _wait_tun_gone(self, max_wait: float) -> None:
        if max_wait <= 0:
            return
        deadline = time.monotonic() + max_wait
        while True:
            if not self._probe_tun_present():
                return
            if time.monotonic() >= deadline:
                return
            time.sleep(0.1)

    # -- SDK cache / logout ------------------------------------------------
    def _refresh_sdk_cache(self) -> None:
        sdk = self.sdk
        if sdk is None:
            return
        if not self.sdk_lock.acquire(blocking=False):
            return
        try:
            updates = {}
            for field, fn_name in (
                ("virtual_addr", "virtual_addr"),
                ("local_addr", "local_addr"),
                ("mask", "mask"),
                ("dns", "dns"),
                ("send_bytes", "send_bytes"),
                ("recv_bytes", "recv_bytes"),
                ("duration", "duration"),
                ("sdk_version", "sdk_version"),
            ):
                try:
                    val = getattr(sdk, fn_name)()
                    updates[field] = "" if val is None else str(val)
                except Exception:
                    pass
            try:
                updates["route_count"] = int(sdk.route_count())
            except Exception:
                pass
            try:
                cb = sdk.status_callback()
                updates["status_callback"] = None if cb is None else int(cb)
            except Exception:
                pass
            if updates:
                with self.cond:
                    self.sdk_cache.update(updates)
        finally:
            self.sdk_lock.release()

    def _fetch_routes(self) -> list:
        sdk = self.sdk
        if sdk is None:
            return []
        if not self.sdk_lock.acquire(blocking=False):
            return []
        try:
            try:
                raw_routes = sdk.routes() or []
            except Exception:
                return []
            out = []
            for item in raw_routes:
                if not isinstance(item, dict):
                    continue
                try:
                    metric = int(item.get("metric", 0))
                except (TypeError, ValueError):
                    metric = 0
                out.append(
                    {
                        "target": str(item.get("target", "")),
                        "mask": str(item.get("mask", "")),
                        "metric": metric,
                    }
                )
            return out
        finally:
            self.sdk_lock.release()

    def _best_effort_logout(self, timeout=None) -> None:
        sdk = self.sdk
        if sdk is None:
            return
        acquired = False
        try:
            if timeout is None:
                acquired = self.sdk_lock.acquire()
            else:
                acquired = self.sdk_lock.acquire(timeout=max(0.0, float(timeout)))
            if not acquired:
                return
            sdk.logout()
        except Exception as exc:
            logger.warning("SDK logout 调用失败: %s", type(exc).__name__)
        finally:
            if acquired:
                self.sdk_lock.release()

    def _safe_error_info(self) -> str:
        sdk = self.sdk
        if sdk is None:
            return ""
        if not self.sdk_lock.acquire(blocking=False):
            return ""
        try:
            try:
                info = sdk.error_info()
            except Exception:
                return ""
            return "" if info is None else str(info)
        finally:
            self.sdk_lock.release()

    # -- session / status builders ----------------------------------------
    def _client_view(self, cache: dict) -> dict:
        return {
            "daemon_running": True,
            "sdk_loaded": self.sdk is not None,
            "sdk_version": str(cache.get("sdk_version", "") or ""),
            "daemon_pid": os.getpid(),
            "gui_running": self._probe_gui(),
        }

    def _build_session(self, include_routes: bool = False) -> dict:
        self._refresh_sdk_cache()
        os_info = self._probe_os()
        routes_list = self._fetch_routes() if include_routes else None

        with self.cond:
            cache = dict(self.sdk_cache)
            cb = cache.get("status_callback")
            if cb is None:
                cb = self.last_callback_status
            route_count = int(cache.get("route_count") or 0)
            if route_count <= 0 and os_info.get("routes_count"):
                route_count = int(os_info["routes_count"])
            tunnel = {
                "tun_present": bool(os_info["tun_present"]),
                "tun_name": "tun0",
                "virtual_ip": str(cache.get("virtual_addr") or os_info.get("addr") or ""),
                "local_addr": str(cache.get("local_addr") or ""),
                "mask": str(cache.get("mask") or os_info.get("mask") or ""),
                "dns": str(cache.get("dns") or ""),
                "routes_count": route_count,
                "send_bytes": str(cache.get("send_bytes") or ""),
                "recv_bytes": str(cache.get("recv_bytes") or ""),
                "duration": str(cache.get("duration") or ""),
                "status_callback": status_name(cb),
            }
            if include_routes:
                tunnel["routes"] = copy.deepcopy(routes_list or [])
            session = {
                "state": self.state,
                "since": self.since,
                "active_link_id": self.active_link_id,
                "active_operation": self._op_public(self.active_op),
                "pending_challenge": self._challenge_view_locked(self.pending_challenge)
                if self.pending_challenge
                else None,
                "tunnel": tunnel,
                "client": self._client_view(cache),
                "last_error": copy.deepcopy(self.last_error),
            }
        return session

    # -- challenge bookkeeping --------------------------------------------
    def _record_challenge_history_locked(self, challenge_id: str, status: str, op_id=None, used_by_key=None) -> None:
        self.challenge_history[challenge_id] = {
            "status": status,
            "ts": self._iso(),
            "operation_id": op_id,
            "used_by_key": used_by_key,
        }
        while len(self.challenge_history) > CHALLENGE_HISTORY_SIZE:
            oldest = next(iter(self.challenge_history))
            self.challenge_history.pop(oldest, None)

    def _record_verify_result_locked(self, challenge_id: str, op_id, error=None, rc=None) -> None:
        self.verify_results[challenge_id] = {
            "challenge_id": challenge_id,
            "op_id": op_id,
            "error": copy.deepcopy(error),
            "rc": rc,
            "done": True,
            "ts": self._iso(),
        }
        while len(self.verify_results) > VERIFY_RESULT_HISTORY_SIZE:
            oldest = next(iter(self.verify_results))
            self.verify_results.pop(oldest, None)
        self.cond.notify_all()

    def _challenge_history_error_locked(self, challenge_id: str) -> DaemonError:
        hist = self.challenge_history.get(challenge_id)
        if hist is None:
            return DaemonError("CHALLENGE_NOT_FOUND", "未找到双因素认证挑战", False, {"challenge_id": challenge_id})
        status = hist.get("status")
        if status == "expired":
            return DaemonError("CHALLENGE_EXPIRED", "双因素认证挑战已过期", False, {"challenge_id": challenge_id})
        if status == "too_many":
            return DaemonError(
                "TOO_MANY_ATTEMPTS",
                "双因素认证尝试次数过多",
                False,
                {"attempts_remaining": 0, "challenge_id": challenge_id},
            )
        if status in ("used", "invalidated"):
            return DaemonError(
                "CHALLENGE_ALREADY_USED",
                "双因素认证挑战已被使用或取消",
                False,
                {"challenge_id": challenge_id},
            )
        return DaemonError("CHALLENGE_NOT_FOUND", "未找到双因素认证挑战", False, {"challenge_id": challenge_id})

    def _clear_challenge_for_op_locked(self, op_id: str, status: str) -> bool:
        ch = self.pending_challenge
        if ch is not None and ch.get("operation_id") == op_id:
            self._record_challenge_history_locked(
                ch["challenge_id"],
                status,
                op_id=op_id,
                used_by_key=ch.get("used_by_key") or self.op_idem_key.get(op_id),
            )
            self.pending_challenge = None
            return True
        return False

    def _expire_challenge_locked(self, ch: dict) -> bool:
        if self.pending_challenge is not ch:
            return False
        cid = ch["challenge_id"]
        op_id = ch["operation_id"]
        self._record_challenge_history_locked(
            cid, "expired", op_id=op_id, used_by_key=ch.get("used_by_key") or self.op_idem_key.get(op_id)
        )
        self.pending_challenge = None
        err = make_error("CHALLENGE_EXPIRED", "双因素认证挑战已过期", False, {"challenge_id": cid})
        op = self._find_op_locked(op_id)
        if op is not None and op.get("state") not in TERMINAL_OP_STATES:
            op["state"] = "failed"
            op["step"] = "awaiting_2fa"
            op["updated_at"] = self._iso()
            op["error"] = copy.deepcopy(err)
            if self.active_op is op:
                self.active_op = None
            self._set_state_locked("disconnected")
            self.active_link_id = None
            self.last_error = copy.deepcopy(err)
            self._event_locked(
                "warning",
                "challenge_expired",
                "双因素认证挑战已过期",
                link_id=op.get("link_id"),
                operation_id=op_id,
            )
        else:
            if self.active_op is None and self.state in ("awaiting_2fa", "connecting"):
                self._set_state_locked("disconnected")
                self.active_link_id = None
                self.last_error = copy.deepcopy(err)
            self._event_locked("warning", "challenge_expired", "双因素认证挑战已过期", operation_id=op_id)
        if ch.get("verifying"):
            self._record_verify_result_locked(cid, op_id, error=copy.deepcopy(err), rc=None)
        self._touch_locked()
        return True

    def _expire_now(self, challenge_id=None) -> None:
        need_logout = False
        with self.cond:
            ch = self.pending_challenge
            if (
                ch is not None
                and (challenge_id is None or ch["challenge_id"] == challenge_id)
                and self._now() >= ch["expires_at"]
            ):
                need_logout = self._expire_challenge_locked(ch)
        if need_logout:
            self._best_effort_logout()

    def _sweep_once(self) -> None:
        need_logout = False
        with self.cond:
            ch = self.pending_challenge
            if ch is not None and self._now() >= ch["expires_at"]:
                need_logout = self._expire_challenge_locked(ch)
        if need_logout:
            self._best_effort_logout()

    def _sweep_loop(self) -> None:
        while not self._stop_sweeper.wait(self.sweep_interval):
            try:
                self._sweep_once()
            except Exception:
                logger.exception("2FA 过期清理线程出错")

    # -- operation helpers -------------------------------------------------
    def _new_operation_id_locked(self) -> str:
        ts = int(self._now())
        while True:
            op_id = f"op_{ts}_{os.urandom(3).hex()}"
            if self._find_op_locked(op_id) is None:
                return op_id

    def _append_operation_locked(self, op: dict) -> None:
        self.operations.append(op)
        while len(self.operations) > OPERATION_RING_SIZE:
            self.operations.pop(0)

    def _latest_connect_op_locked(self, link_id: str):
        for op in reversed(self.operations):
            if op.get("type") == "connect" and op.get("link_id") == link_id:
                return op
        return None

    def _wait_op_until(self, op_id: str, deadline: float, stop_on_awaiting_input: bool = False):
        timed_out = False
        with self.cond:
            while True:
                op = self._find_op_locked(op_id)
                if op is None or op.get("state") in TERMINAL_OP_STATES:
                    return op, timed_out
                if stop_on_awaiting_input and op.get("state") == "awaiting_input":
                    return op, timed_out
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    return op, timed_out
                self.cond.wait(timeout=min(remaining, 0.5))

    # -- worker helpers ----------------------------------------------------
    def _enter_challenge(self, op_id: str, link_id: str, kind: str, prompt: str, phone_hint: str, sms_requested: bool) -> None:
        now_ts = self._now()
        with self.cond:
            op = self._find_op_locked(op_id)
            if op is None or op.get("state") != "running" or self._shutting_down:
                return
            ch = {
                "challenge_id": "chg_" + os.urandom(4).hex(),
                "operation_id": op_id,
                "kind": kind,
                "prompt": prompt,
                "phone_hint": phone_hint or "",
                "expires_at": now_ts + self.ttl,
                "attempts_remaining": self.max_attempts,
                "sms_requested": bool(sms_requested),
                "verifying": False,
                "used_by_key": None,
            }
            self.pending_challenge = ch
            self._set_state_locked("awaiting_2fa")
            op["state"] = "awaiting_input"
            op["step"] = "awaiting_2fa"
            op["updated_at"] = self._iso()
            op["error"] = None
            self.last_error = None
            self._event_locked(
                "info",
                "challenge_created",
                f"等待 {kind} 双因素认证",
                link_id=link_id,
                operation_id=op_id,
            )
            self._touch_locked()

    def _fail_operation(self, op_id: str, err: dict, logout: bool = True, challenge_status: str = "invalidated") -> None:
        if logout:
            self._best_effort_logout()
        with self.cond:
            op = self._find_op_locked(op_id)
            if op is None or op.get("state") == "cancelled":
                return
            if op.get("state") in TERMINAL_OP_STATES:
                return
            op["state"] = "failed"
            op["updated_at"] = self._iso()
            op["error"] = copy.deepcopy(err)
            if self.active_op is op:
                self.active_op = None
            if self.pending_challenge is not None and self.pending_challenge.get("operation_id") == op_id:
                self._record_challenge_history_locked(
                    self.pending_challenge["challenge_id"],
                    challenge_status,
                    op_id=op_id,
                    used_by_key=self.pending_challenge.get("used_by_key") or self.op_idem_key.get(op_id),
                )
                self.pending_challenge = None
            self._set_state_locked("disconnected")
            self.active_link_id = None
            self.last_error = copy.deepcopy(err)
            self._event_locked(
                "error",
                "operation_failed",
                f"操作失败: {err.get('code')}",
                link_id=op.get("link_id"),
                operation_id=op_id,
            )
            self._touch_locked()

    def _cleanup_failed_connect(self, op_id: str, err: dict, logout: bool = True) -> None:
        self._fail_operation(op_id, err, logout=logout, challenge_status="invalidated")

    def _finish_tunnel(self, op_id: str, link_id: str) -> None:
        sdk = self.sdk
        if sdk is None:
            self._fail_operation(op_id, make_error("SDK_ERROR", "SDK 未加载", False), logout=False)
            return
        with self.sdk_lock:
            with self.cond:
                op = self._find_op_locked(op_id)
                if op is None or op.get("state") != "running" or self._shutting_down:
                    return
                op["step"] = "tunnel"
                op["updated_at"] = self._iso()
                self._touch_locked()
            try:
                rc = int(sdk.start_tunnel())
            except Exception as exc:
                logger.error("StartTunnel 异常: %s", type(exc).__name__)
                rc = -1
        if rc != 0:
            code, msg, retryable = map_tunnel_rc(rc)
            info = self._safe_error_info()
            if info:
                msg = f"{msg}: {info}"
            self._fail_operation(op_id, make_error(code, msg, retryable, {"sdk_rc": rc}), logout=True)
            return

        # Wait for the tunnel / callback, but never block forever.
        deadline = time.monotonic() + self._tunnel_wait
        while True:
            with self.cond:
                op = self._find_op_locked(op_id)
                if op is None or op.get("state") != "running" or self._shutting_down:
                    return
                if self.last_callback_status == SslVpnStatus.ONLINE:
                    break
            if self._probe_tun_present():
                break
            if self._tunnel_wait <= 0 or time.monotonic() >= deadline:
                break
            time.sleep(0.05)

        with self.cond:
            op = self._find_op_locked(op_id)
            if op is None or op.get("state") != "running" or self._shutting_down:
                return
            op["state"] = "succeeded"
            op["step"] = "tunnel"
            op["updated_at"] = self._iso()
            op["error"] = None
            if self.active_op is op:
                self.active_op = None
            self.pending_challenge = None
            self._set_state_locked("connected")
            self.active_link_id = link_id
            self.last_error = None
            self._event_locked(
                "info",
                "connected",
                "VPN 隧道已连接",
                link_id=link_id,
                operation_id=op_id,
            )
            self._touch_locked()

    def _trust_cert_first_and_retry(self, link: dict):
        """Accept the gateway certificate on first use and retry Connect.

        Mirrors the GUI's first-use certificate prompt (trust-on-first-use).
        Returns the new Connect rc, or None when not handled.
        """
        if not self.trust_cert_first or self.sdk is None:
            return None
        info = None
        try:
            with self.sdk_lock:
                info = self.sdk.current_session_cert_info()
                if not info:
                    return None
                accepted = self.sdk.add_cert_info(
                    info.get("host", ""),
                    info.get("port", ""),
                    info.get("issuer", ""),
                    info.get("subject", ""),
                    info.get("fingerprint", ""),
                )
        except Exception as exc:
            logger.warning("证书首次信任失败: %s", type(exc).__name__)
            return None
        if not accepted:
            logger.warning(
                "SDK 未接受首次使用的证书 host=%s port=%s",
                info.get("host"),
                info.get("port"),
            )
            return None
        logger.warning(
            "按 TOFU 信任网关证书 host=%s port=%s fingerprint=%s",
            info.get("host"),
            info.get("port"),
            info.get("fingerprint"),
        )
        with self.cond:
            self._event_locked(
                "warning",
                "cert_trusted",
                "已按 TOFU 信任网关证书 %s:%s fingerprint=%s"
                % (info.get("host"), info.get("port"), info.get("fingerprint")),
                link_id=link.get("id"),
            )
            self._touch_locked()
        try:
            with self.sdk_lock:
                return int(self.sdk.connect(link["host"], int(link["port"])))
        except Exception as exc:
            logger.error("证书信任后重试 Connect 异常: %s", type(exc).__name__)
            return -1

    def _run_connect(self, op_id: str, link: dict, password: str) -> None:
        link_id = link["id"]
        try:
            if self.sdk is None:
                self._cleanup_failed_connect(op_id, make_error("SDK_ERROR", "SDK 未加载", False), logout=False)
                return

            with self.sdk_lock:
                with self.cond:
                    op = self._find_op_locked(op_id)
                    if op is None or op.get("state") != "running" or self._shutting_down:
                        return
                    op["step"] = "connect"
                    op["updated_at"] = self._iso()
                    self._touch_locked()
                try:
                    self.sdk.set_link(link["host"], int(link["port"]), link["edition"], link["username"], password)
                    rc = int(self.sdk.connect(link["host"], int(link["port"])))
                    sdk_exc = False
                except Exception as exc:
                    logger.error("Connect 异常: %s", type(exc).__name__)
                    rc = -1
                    sdk_exc = True

            if sdk_exc:
                self._cleanup_failed_connect(
                    op_id, make_error("SDK_ERROR", "连接网关时 SDK 异常", False), logout=False
                )
                return
            if rc == StatusCodeConnect.CERT_FIRST:
                retry_rc = self._trust_cert_first_and_retry(link)
                if retry_rc is not None:
                    rc = retry_rc
            if rc != 0:
                code, msg, retryable = map_connect_rc(rc)
                info = self._safe_error_info()
                if info:
                    msg = f"{msg}: {info}"
                err = make_error(code, msg, retryable, {"sdk_rc": rc})
                self._cleanup_failed_connect(op_id, err, logout=False)
                return

            with self.sdk_lock:
                with self.cond:
                    op = self._find_op_locked(op_id)
                    if op is None or op.get("state") != "running" or self._shutting_down:
                        return
                    op["step"] = "login"
                    op["updated_at"] = self._iso()
                    self._touch_locked()
                try:
                    rc = int(self.sdk.login(link["username"], password))
                    sdk_exc = False
                except Exception as exc:
                    logger.error("Login 异常: %s", type(exc).__name__)
                    rc = -1
                    sdk_exc = True

            if sdk_exc:
                self._cleanup_failed_connect(
                    op_id, make_error("AUTH_FAILED", "登录时 SDK 异常", False), logout=True
                )
                return

            if rc == 0:
                self._finish_tunnel(op_id, link_id)
                return

            if rc == 6:  # SMS_VERIFY
                req_rc = -1
                phone = ""
                with self.sdk_lock:
                    with self.cond:
                        op = self._find_op_locked(op_id)
                        if op is None or op.get("state") != "running" or self._shutting_down:
                            return
                    try:
                        req_rc = int(self.sdk.sms_request())
                    except Exception:
                        req_rc = -1
                    try:
                        phone = str(self.sdk.sms_phone() or "")
                    except Exception:
                        phone = ""
                self._enter_challenge(
                    op_id,
                    link_id,
                    kind="sms",
                    prompt="请输入短信验证码",
                    phone_hint=phone,
                    sms_requested=(req_rc == 0),
                )
                return

            if rc == 8:  # OPT_Verify
                self._enter_challenge(
                    op_id,
                    link_id,
                    kind="otp",
                    prompt="请输入 OTP 动态码",
                    phone_hint="",
                    sms_requested=False,
                )
                return

            if rc == 9:  # QAXID_Verify
                self._enter_challenge(
                    op_id,
                    link_id,
                    kind="qaxid",
                    prompt="请通过奇安信 ID / 图形端完成动态码验证",
                    phone_hint="",
                    sms_requested=False,
                )
                return

            code, msg, retryable = map_login_rc(rc)
            info = self._safe_error_info()
            if info:
                msg = f"{msg}: {info}"
            err = make_error(code, msg, retryable, {"sdk_rc": rc})
            self._cleanup_failed_connect(op_id, err, logout=True)
        except Exception:
            logger.exception("连接工作线程异常")
            self._cleanup_failed_connect(op_id, make_error("INTERNAL", "连接过程中发生内部错误", False), logout=True)

    def _run_submit2fa(self, op_id: str, challenge_id: str, code: str) -> None:
        try:
            kind = None
            link_id = None
            aborted = False
            expire_before = False
            with self.cond:
                ch = self.pending_challenge
                op = self._find_op_locked(op_id)
                if ch is None or ch.get("challenge_id") != challenge_id:
                    err = self._challenge_history_error_locked(challenge_id).to_error()
                    self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
                    return
                if self._now() >= ch["expires_at"]:
                    expire_before = True
                    # remember kind/link for cleanup below
                    kind = ch["kind"]
                    link_id = op.get("link_id") if op else None
                elif op is None or op.get("state") != "running" and op.get("state") != "awaiting_input":
                    err = make_error("CHALLENGE_ALREADY_USED", "双因素认证挑战已被取消", False, {"challenge_id": challenge_id})
                    ch["verifying"] = False
                    self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
                    return
                else:
                    kind = ch["kind"]
                    link_id = op.get("link_id") if op else None

            if expire_before:
                self._expire_now(challenge_id)
                self._best_effort_logout()
                return

            sdk = self.sdk
            if sdk is None:
                err = make_error("SDK_ERROR", "SDK 未加载", False)
                self._fail_operation(op_id, err, logout=False, challenge_status="invalidated")
                self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
                return

            rc = None
            sdk_exc = False
            with self.sdk_lock:
                with self.cond:
                    op = self._find_op_locked(op_id)
                    ch = self.pending_challenge
                    if (
                        op is None
                        or op.get("state") == "cancelled"
                        or self._shutting_down
                        or ch is None
                        or ch.get("challenge_id") != challenge_id
                    ):
                        aborted = True
                    elif self._now() >= ch["expires_at"]:
                        aborted = True
                        expire_before = True
                if not aborted:
                    try:
                        if kind == "sms":
                            rc = int(sdk.sms_verify(code))
                        else:
                            rc = int(sdk.otp_verify(code))
                    except Exception as exc:
                        logger.error("2FA 验证 SDK 异常: %s", type(exc).__name__)
                        sdk_exc = True
                        rc = -1

            if aborted:
                if expire_before:
                    self._expire_now(challenge_id)
                    self._best_effort_logout()
                else:
                    with self.cond:
                        err = self._challenge_history_error_locked(challenge_id).to_error()
                        self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
                        self._touch_locked()
                return

            if sdk_exc:
                err = make_error("SDK_ERROR", "2FA 验证时 SDK 异常", False)
                self._fail_operation(op_id, err, logout=True, challenge_status="invalidated")
                self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
                return

            need_logout = False
            need_tunnel = False
            with self.cond:
                ch = self.pending_challenge
                op = self._find_op_locked(op_id)
                if op is None or op.get("state") == "cancelled" or self._shutting_down:
                    aborted = True
                    err = make_error("CHALLENGE_ALREADY_USED", "双因素认证挑战已被取消", False, {"challenge_id": challenge_id})
                    self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
                elif ch is None or ch.get("challenge_id") != challenge_id:
                    hist_err = self._challenge_history_error_locked(challenge_id).to_error()
                    self._record_verify_result_locked(challenge_id, op_id, error=hist_err, rc=None)
                    aborted = True
                elif self._now() >= ch["expires_at"]:
                    need_logout = self._expire_challenge_locked(ch)
                    self._record_verify_result_locked(challenge_id, op_id, error=make_error(
                        "CHALLENGE_EXPIRED", "双因素认证挑战已过期", False, {"challenge_id": challenge_id}
                    ), rc=None)
                    aborted = True
                elif rc == 0:
                    ch["verifying"] = False
                    key = self.op_idem_key.get(op_id)
                    self._record_challenge_history_locked(
                        challenge_id, "used", op_id=op_id, used_by_key=key or ch.get("used_by_key")
                    )
                    self.pending_challenge = None
                    op["state"] = "running"
                    op["step"] = "tunnel"
                    op["updated_at"] = self._iso()
                    op["error"] = None
                    self.active_op = op
                    self._set_state_locked("connecting")
                    self.last_error = None
                    self._event_locked(
                        "info",
                        "2fa_verified",
                        "双因素认证通过，启动隧道",
                        link_id=op.get("link_id"),
                        operation_id=op_id,
                    )
                    self._record_verify_result_locked(challenge_id, op_id, error=None, rc=rc)
                    self._touch_locked()
                    need_tunnel = True
                else:
                    ch["attempts_remaining"] = max(0, int(ch.get("attempts_remaining", 0)) - 1)
                    remaining = ch["attempts_remaining"]
                    if remaining <= 0:
                        ch["verifying"] = False
                        err = make_error(
                            "TOO_MANY_ATTEMPTS",
                            "双因素认证尝试次数过多",
                            False,
                            {"attempts_remaining": 0, "challenge_id": challenge_id},
                        )
                        self._record_challenge_history_locked(
                            challenge_id, "too_many", op_id=op_id, used_by_key=self.op_idem_key.get(op_id)
                        )
                        self.pending_challenge = None
                        op["state"] = "failed"
                        op["step"] = "awaiting_2fa"
                        op["updated_at"] = self._iso()
                        op["error"] = copy.deepcopy(err)
                        if self.active_op is op:
                            self.active_op = None
                        self._set_state_locked("disconnected")
                        self.active_link_id = None
                        self.last_error = copy.deepcopy(err)
                        self._event_locked(
                            "error",
                            "too_many_attempts",
                            "2FA 尝试次数过多，已断开",
                            link_id=op.get("link_id"),
                            operation_id=op_id,
                        )
                        self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
                        need_logout = True
                    else:
                        ch["verifying"] = False
                        err = make_error(
                            "INVALID_2FA_CODE",
                            "验证码错误",
                            False,
                            {"attempts_remaining": remaining, "challenge_id": challenge_id},
                        )
                        op["state"] = "awaiting_input"
                        op["step"] = "awaiting_2fa"
                        op["updated_at"] = self._iso()
                        op["error"] = None
                        self.last_error = copy.deepcopy(err)
                        self._event_locked(
                            "warning",
                            "2fa_wrong_code",
                            "2FA 验证码错误",
                            link_id=op.get("link_id"),
                            operation_id=op_id,
                        )
                        self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
                        need_logout = False
                    self._touch_locked()

            if need_logout:
                self._best_effort_logout()
            if need_tunnel and not aborted:
                self._finish_tunnel(op_id, link_id)
        except Exception:
            logger.exception("2FA 验证工作线程异常")
            try:
                err = make_error("INTERNAL", "2FA 验证过程中发生内部错误", False)
                self._fail_operation(op_id, err, logout=True, challenge_status="invalidated")
                with self.cond:
                    self._record_verify_result_locked(challenge_id, op_id, error=err, rc=None)
            except Exception:
                pass

    def _run_disconnect_sync(self, op_id: str) -> None:
        self._best_effort_logout()
        self._wait_tun_gone(self._tun_gone_wait)
        with self.cond:
            op = self._find_op_locked(op_id)
            if op is not None:
                op["state"] = "succeeded"
                op["step"] = "logout"
                op["updated_at"] = self._iso()
                op["error"] = None
            if self.active_op is op:
                self.active_op = None
            self.pending_challenge = None
            self._set_state_locked("disconnected")
            self.active_link_id = None
            self.last_error = None
            self._event_locked(
                "info",
                "disconnected",
                "VPN 已断开",
                link_id=op.get("link_id") if op else None,
                operation_id=op_id,
            )
            self._touch_locked()

    def _begin_disconnect_locked(self, target_link_id, idem_key=None) -> dict:
        # Cancel a running/awaiting connect operation (and its challenge).
        if self.active_op is not None and self.active_op.get("type") == "connect":
            op_old = self.active_op
            if op_old.get("state") not in TERMINAL_OP_STATES:
                op_old["state"] = "cancelled"
                op_old["updated_at"] = self._iso()
                op_old["error"] = None
            self._clear_challenge_for_op_locked(op_old["operation_id"], "invalidated")
            self.active_op = None
        now = self._iso()
        op_id = self._new_operation_id_locked()
        op = {
            "operation_id": op_id,
            "type": "disconnect",
            "link_id": target_link_id,
            "state": "running",
            "step": "logout",
            "created_at": now,
            "updated_at": now,
            "error": None,
        }
        self._append_operation_locked(op)
        self.active_op = op
        if idem_key:
            self.op_idem_key[op_id] = idem_key
        self._set_state_locked("disconnecting")
        if target_link_id is not None:
            self.active_link_id = target_link_id
        self._event_locked(
            "info",
            "disconnect_started",
            "开始断开连接",
            link_id=target_link_id,
            operation_id=op_id,
        )
        self._touch_locked()
        return op

    # -- RPC method handlers ----------------------------------------------
    def _handle_get_status(self, params: dict) -> dict:
        _check_allowed(params, {"include_routes", "include_events"})
        include_routes = _opt_bool(params, "include_routes", False)
        include_events = _opt_int(params, "include_events", 0, 0, 1000)
        session = self._build_session(include_routes=include_routes)
        if include_events > 0:
            with self.cond:
                session["events"] = copy.deepcopy(list(self.events)[-include_events:])
        return session

    def _handle_list_links(self, params: dict) -> dict:
        _check_allowed(params, set())
        with self.cond:
            return {
                "links": [self._link_summary_locked(lid) for lid in self.links],
                "active_link_id": self.active_link_id,
                "active_operation": self._op_public(self.active_op),
            }

    def _handle_create_link(self, params: dict) -> dict:
        _check_allowed(
            params,
            {"id", "name", "host", "port", "edition", "username", "password", "idempotency_key"},
        )
        host = _validate_host(_require(params, "host"))
        username = _validate_username(_require(params, "username"))
        port = _opt_int(params, "port", 443, 1, 65535)
        edition = params.get("edition", "domestic")
        if edition not in ("domestic", "international"):
            raise DaemonError(
                "INVALID_ARGUMENT",
                "edition 必须是 domestic 或 international",
                False,
                {"field": "edition"},
            )
        password = _validate_password(params.get("password"))
        idem_key = _validate_idempotency_key(params.get("idempotency_key"))

        raw_id = params.get("id")
        explicit_id = _validate_link_id(raw_id, "id") if raw_id is not None else None
        raw_name = params.get("name")
        explicit_name = _validate_name(raw_name, "") if raw_name is not None else None
        fingerprint = _fingerprint(
            {
                "id": explicit_id,
                "name": explicit_name,
                "host": host,
                "port": port,
                "edition": edition,
                "username": username,
                "password": password,
            }
        )
        with self.cond:
            if idem_key is not None and idem_key in self.idem_create:
                entry = self.idem_create[idem_key]
                if entry["fingerprint"] != fingerprint:
                    raise DaemonError(
                        "INVALID_ARGUMENT",
                        "idempotency_key 与先前请求参数不一致",
                        False,
                        {"field": "idempotency_key"},
                    )
                if entry["link_id"] in self.links:
                    return copy.deepcopy(entry["result"])
                # The previously created link no longer exists; allow a fresh create.
                self.idem_create.pop(idem_key, None)
            if explicit_id is None:
                while True:
                    link_id = "link-" + os.urandom(4).hex()
                    if link_id not in self.links:
                        break
            else:
                link_id = explicit_id
                if link_id in self.links:
                    raise DaemonError("LINK_EXISTS", f"链路已存在: {link_id}", False, {"link_id": link_id})
            name = explicit_name if raw_name is not None else link_id
            now = self._iso()
            rec = {
                "id": link_id,
                "name": name,
                "host": host,
                "port": port,
                "edition": edition,
                "username": username,
                "created_at": now,
                "updated_at": now,
            }
            self.links[link_id] = rec
            if password is not None:
                self.secrets[link_id] = password
            self._save_links_locked()
            result = {"link": self._link_summary_locked(link_id), "created": True}
            if idem_key is not None:
                self.idem_create[idem_key] = {
                    "link_id": link_id,
                    "fingerprint": fingerprint,
                    "result": copy.deepcopy(result),
                }
            self._event_locked(
                "info",
                "link_created",
                f"已创建链路 {link_id}",
                link_id=link_id,
            )
            self._touch_locked()
            return result

    def _handle_delete_link(self, params: dict) -> dict:
        _check_allowed(params, {"link_id", "force", "idempotency_key"})
        link_id = _validate_link_id(_require(params, "link_id"))
        force = _opt_bool(params, "force", False)
        idem_key = _validate_idempotency_key(params.get("idempotency_key"))
        fingerprint = _fingerprint({"link_id": link_id, "force": force})

        need_disconnect = False
        with self.cond:
            if idem_key is not None and idem_key in self.idem_delete:
                entry = self.idem_delete[idem_key]
                if entry["fingerprint"] != fingerprint:
                    raise DaemonError(
                        "INVALID_ARGUMENT",
                        "idempotency_key 与先前请求参数不一致",
                        False,
                        {"field": "idempotency_key"},
                    )
                return copy.deepcopy(entry["result"])
            if link_id not in self.links:
                raise DaemonError("LINK_NOT_FOUND", f"链路不存在: {link_id}", False, {"link_id": link_id})
            active_op_link = None
            if self.active_op is not None and self.active_op.get("link_id") == link_id:
                active_op_link = self.active_op
            is_active = self.active_link_id == link_id or active_op_link is not None
            if not force:
                if active_op_link is not None and active_op_link.get("state") not in TERMINAL_OP_STATES:
                    raise DaemonError(
                        "CONFLICT_OPERATION_IN_PROGRESS",
                        "该链路有进行中的操作",
                        True,
                        {
                            "link_id": link_id,
                            "operation_id": active_op_link.get("operation_id"),
                        },
                    )
                if self.active_link_id == link_id:
                    raise DaemonError(
                        "LINK_CONNECTED",
                        "链路处于连接/活动状态，需先断开或使用 force",
                        False,
                        {"link_id": link_id},
                    )
            else:
                need_disconnect = is_active

        disconnected = False
        disconnect_op_id = None
        if need_disconnect:
            # Cancel any active connect op and run a synchronous disconnect first.
            with self.cond:
                disc = self._begin_disconnect_locked(link_id, None)
                disconnect_op_id = disc["operation_id"]
            self._run_disconnect_sync(disconnect_op_id)
            disconnected = True

        with self.cond:
            if link_id not in self.links:
                raise DaemonError("LINK_NOT_FOUND", f"链路不存在: {link_id}", False, {"link_id": link_id})
            del self.links[link_id]
            self.secrets.pop(link_id, None)
            self._save_links_locked()
            result = {"deleted": True, "link_id": link_id, "disconnected": disconnected}
            if idem_key is not None:
                self.idem_delete[idem_key] = {"fingerprint": fingerprint, "result": copy.deepcopy(result)}
            self._event_locked(
                "info",
                "link_deleted",
                f"已删除链路 {link_id}",
                link_id=link_id,
            )
            self._touch_locked()
            return result

    def _handle_connect(self, params: dict) -> dict:
        _check_allowed(params, {"link_id", "wait_seconds", "idempotency_key"})
        link_id = _validate_link_id(_require(params, "link_id"))
        wait_seconds = _opt_int(params, "wait_seconds", 0, 0, 20)
        idem_key = _validate_idempotency_key(params.get("idempotency_key"))

        mode = None
        op_id = None
        existing = None
        link_copy = None
        password = None

        with self.cond:
            if link_id not in self.links:
                raise DaemonError("LINK_NOT_FOUND", f"链路不存在: {link_id}", False, {"link_id": link_id})
            if self.active_op is not None and self.active_op.get("state") not in TERMINAL_OP_STATES:
                active = self.active_op
                active_key = self.op_idem_key.get(active["operation_id"])
                if (idem_key is not None and active_key == idem_key) or active.get("link_id") == link_id:
                    mode = "existing"
                    existing = copy.deepcopy(self._op_public(active))
                else:
                    raise DaemonError(
                        "CONFLICT_OPERATION_IN_PROGRESS",
                        "已有进行中的操作",
                        True,
                        {
                            "operation_id": active.get("operation_id"),
                            "link_id": active.get("link_id"),
                        },
                    )
            if mode is None:
                if self.state == "connected" and self.active_link_id is not None:
                    if self.active_link_id == link_id:
                        last_op = self._latest_connect_op_locked(link_id)
                        mode = "already_connected"
                        existing = copy.deepcopy(self._op_public(last_op)) if last_op else None
                    else:
                        raise DaemonError(
                            "ALREADY_CONNECTED",
                            "已连接到其他链路",
                            False,
                            {"active_link_id": self.active_link_id},
                        )
                elif self.active_link_id is not None and self.state != "disconnected":
                    if self.active_link_id != link_id:
                        raise DaemonError(
                            "ALREADY_CONNECTED",
                            "已连接到其他链路",
                            False,
                            {"active_link_id": self.active_link_id},
                        )
                    last_op = self._latest_connect_op_locked(link_id)
                    mode = "already_connected"
                    existing = copy.deepcopy(self._op_public(last_op)) if last_op else None

            if mode is None:
                if link_id not in self.secrets:
                    raise DaemonError(
                        "CREDENTIAL_MISSING",
                        "链路缺少密码",
                        False,
                        {"link_id": link_id},
                    )
                password = self.secrets[link_id]
                link_copy = dict(self.links[link_id])
                op_id = self._new_operation_id_locked()
                now = self._iso()
                op = {
                    "operation_id": op_id,
                    "type": "connect",
                    "link_id": link_id,
                    "state": "running",
                    "step": "connect",
                    "created_at": now,
                    "updated_at": now,
                    "error": None,
                }
                self._append_operation_locked(op)
                self.active_op = op
                if idem_key is not None:
                    self.op_idem_key[op_id] = idem_key
                self._set_state_locked("connecting")
                self.active_link_id = link_id
                self.pending_challenge = None
                self.last_error = None
                self._event_locked(
                    "info",
                    "connect_started",
                    f"开始连接链路 {link_id}",
                    link_id=link_id,
                    operation_id=op_id,
                )
                self._touch_locked()

        if mode == "existing":
            return {"operation": existing, "session": self._build_session()}
        if mode == "already_connected":
            return {
                "already_connected": True,
                "operation": existing,
                "session": self._build_session(),
            }

        # Start the background worker (password only held in local/worker arg).
        worker = threading.Thread(
            target=self._run_connect,
            args=(op_id, link_copy, password),
            daemon=True,
            name=f"secgate-connect-{op_id}",
        )
        worker.start()

        deadline = time.monotonic() + float(wait_seconds)
        self._wait_op_until(op_id, deadline, stop_on_awaiting_input=True)
        with self.cond:
            op = self._find_op_locked(op_id)
            op_public = copy.deepcopy(self._op_public(op)) if op is not None else None
        return {"operation": op_public, "session": self._build_session()}

    def _handle_disconnect(self, params: dict) -> dict:
        _check_allowed(params, {"link_id", "wait_seconds", "idempotency_key"})
        raw_link_id = params.get("link_id")
        link_id = _validate_link_id(raw_link_id) if raw_link_id is not None else None
        _opt_int(params, "wait_seconds", 0, 0, 20)
        idem_key = _validate_idempotency_key(params.get("idempotency_key"))

        already = False
        active_existing_id = None
        op_id = None
        wait_existing = False

        with self.cond:
            active = self.active_op
            if active is not None and active.get("state") not in TERMINAL_OP_STATES:
                if active.get("type") == "disconnect":
                    if link_id is not None and active.get("link_id") and active.get("link_id") != link_id:
                        raise DaemonError(
                            "NOT_CONNECTED",
                            "当前活动链路与请求不一致",
                            False,
                            {"active_link_id": active.get("link_id")},
                        )
                    active_existing_id = active["operation_id"]
                    wait_existing = True
                else:  # connect
                    expected_link = self.active_link_id or active.get("link_id")
                    if link_id is not None and expected_link is not None and link_id != expected_link:
                        raise DaemonError(
                            "NOT_CONNECTED",
                            "当前活动链路与请求不一致",
                            False,
                            {"active_link_id": expected_link},
                        )
                    target = link_id if link_id is not None else expected_link
                    op = self._begin_disconnect_locked(target, idem_key)
                    op_id = op["operation_id"]
            elif self.active_link_id is None:
                already = True
            else:
                if link_id is not None and link_id != self.active_link_id:
                    raise DaemonError(
                        "NOT_CONNECTED",
                        "当前活动链路与请求不一致",
                        False,
                        {"active_link_id": self.active_link_id},
                    )
                op = self._begin_disconnect_locked(self.active_link_id, idem_key)
                op_id = op["operation_id"]

        if already:
            return {
                "disconnected": True,
                "already_disconnected": True,
                "operation": None,
                "session": self._build_session(),
            }

        if wait_existing:
            deadline = time.monotonic() + 10.0
            self._wait_op_until(active_existing_id, deadline)
            with self.cond:
                op = self._find_op_locked(active_existing_id)
                op_public = copy.deepcopy(self._op_public(op)) if op else None
                disconnected = bool(op and op.get("state") == "succeeded")
            return {
                "disconnected": True if disconnected else bool(op_public),
                "already_disconnected": False,
                "operation": op_public,
                "session": self._build_session(),
            }

        self._run_disconnect_sync(op_id)
        with self.cond:
            op = self._find_op_locked(op_id)
            op_public = copy.deepcopy(self._op_public(op)) if op else None
        return {
            "disconnected": True,
            "already_disconnected": False,
            "operation": op_public,
            "session": self._build_session(),
        }

    def _handle_request_sms_code(self, params: dict) -> dict:
        _check_allowed(params, {"challenge_id"})
        raw_cid = params.get("challenge_id")
        challenge_id = _validate_token(raw_cid, "challenge_id") if raw_cid is not None else None

        need_expire = False
        expire_cid = None
        op_id = None
        cid = None
        with self.cond:
            ch = self.pending_challenge
            if ch is None:
                if challenge_id is not None and challenge_id in self.challenge_history:
                    raise self._challenge_history_error_locked(challenge_id)
                raise DaemonError("CHALLENGE_NOT_FOUND", "未找到活动的双因素认证挑战", False, {})
            if challenge_id is not None and challenge_id != ch["challenge_id"]:
                if challenge_id in self.challenge_history:
                    raise self._challenge_history_error_locked(challenge_id)
                raise DaemonError("CHALLENGE_NOT_FOUND", "未找到指定的双因素认证挑战", False, {})
            if self._now() >= ch["expires_at"]:
                need_expire = True
                expire_cid = ch["challenge_id"]
            elif ch.get("kind") != "sms":
                raise DaemonError(
                    "INVALID_ARGUMENT",
                    "当前双因素认证挑战不是短信验证码类型",
                    False,
                    {"kind": ch.get("kind")},
                )
            elif ch.get("verifying"):
                raise DaemonError(
                    "CONFLICT_OPERATION_IN_PROGRESS",
                    "正在验证验证码，请稍后",
                    True,
                    {"operation_id": ch.get("operation_id")},
                )
            else:
                cid = ch["challenge_id"]
                op_id = ch["operation_id"]

        if need_expire:
            self._expire_now(expire_cid)
            raise DaemonError("CHALLENGE_EXPIRED", "双因素认证挑战已过期", False, {"challenge_id": expire_cid})

        sdk = self.sdk
        if sdk is None:
            raise DaemonError("SDK_ERROR", "SDK 未加载", False)

        rc = -1
        need_expire = False
        with self.sdk_lock:
            with self.cond:
                ch = self.pending_challenge
                if ch is None or ch.get("challenge_id") != cid:
                    err = self._challenge_history_error_locked(cid)
                    raise err
                if self._now() >= ch["expires_at"]:
                    need_expire = True
            if not need_expire:
                try:
                    rc = int(sdk.sms_request())
                except Exception as exc:
                    logger.error("SMSCodeRequest 异常: %s", type(exc).__name__)
                    rc = -1

        if need_expire:
            self._expire_now(cid)
            raise DaemonError("CHALLENGE_EXPIRED", "双因素认证挑战已过期", False, {"challenge_id": cid})

        if rc != 0:
            info = self._safe_error_info()
            msg = f"发送短信验证码失败 (code={rc})"
            if info:
                msg = f"{msg}: {info}"
            with self.cond:
                ch = self.pending_challenge
                if ch is not None and ch.get("challenge_id") == cid:
                    ch["sms_requested"] = False
                    self._event_locked(
                        "warning",
                        "sms_request_failed",
                        "发送短信验证码失败",
                        link_id=None,
                        operation_id=op_id,
                    )
                    self._touch_locked()
            raise DaemonError("SDK_ERROR", msg, True, {"sdk_rc": rc})

        with self.cond:
            ch = self.pending_challenge
            if ch is None or ch.get("challenge_id") != cid:
                raise self._challenge_history_error_locked(cid)
            ch["sms_requested"] = True
            self._event_locked(
                "info",
                "sms_requested",
                "已请求发送短信验证码",
                link_id=None,
                operation_id=op_id,
            )
            self._touch_locked()
            ch_view = self._challenge_view_locked(ch)
        return {"requested": True, "challenge": ch_view, "session": self._build_session()}

    def _handle_submit_2fa(self, params: dict) -> dict:
        _check_allowed(params, {"challenge_id", "code", "wait_seconds", "idempotency_key"})
        challenge_id = _validate_token(_require(params, "challenge_id"), "challenge_id")
        code = _validate_code(_require(params, "code"))
        wait_seconds = _opt_int(params, "wait_seconds", 0, 0, 20)
        idem_key = _validate_idempotency_key(params.get("idempotency_key"))

        need_expire = False
        replay = None
        op_id = None
        with self.cond:
            ch = self.pending_challenge
            if ch is None or ch.get("challenge_id") != challenge_id:
                hist = self.challenge_history.get(challenge_id)
                if (
                    hist is not None
                    and hist.get("status") == "used"
                    and idem_key is not None
                    and hist.get("used_by_key") == idem_key
                ):
                    old_op = self._find_op_locked(hist.get("operation_id"))
                    if old_op is not None:
                        replay = copy.deepcopy(self._op_public(old_op))
                if replay is None:
                    if ch is None:
                        raise self._challenge_history_error_locked(challenge_id)
                    # A different challenge is pending: report unknown/history for requested id.
                    if challenge_id in self.challenge_history:
                        raise self._challenge_history_error_locked(challenge_id)
                    raise DaemonError(
                        "CHALLENGE_NOT_FOUND",
                        "未找到指定的双因素认证挑战",
                        False,
                        {"challenge_id": challenge_id},
                    )
            else:
                if self._now() >= ch["expires_at"]:
                    need_expire = True
                elif ch.get("kind") == "qaxid":
                    raise DaemonError(
                        "INVALID_ARGUMENT",
                        "奇安信 ID 验证不支持通过代码提交",
                        False,
                        {"kind": "qaxid"},
                    )
                elif ch.get("verifying"):
                    raise DaemonError(
                        "CONFLICT_OPERATION_IN_PROGRESS",
                        "正在验证验证码，请稍后",
                        True,
                        {"operation_id": ch.get("operation_id")},
                    )
                elif int(ch.get("attempts_remaining", 0)) <= 0:
                    raise DaemonError(
                        "TOO_MANY_ATTEMPTS",
                        "双因素认证尝试次数过多",
                        False,
                        {"attempts_remaining": 0, "challenge_id": challenge_id},
                    )
                else:
                    op = self._find_op_locked(ch["operation_id"])
                    if op is None or op.get("state") not in ("running", "awaiting_input"):
                        raise DaemonError(
                            "CHALLENGE_ALREADY_USED",
                            "双因素认证挑战已被使用或取消",
                            False,
                            {"challenge_id": challenge_id},
                        )
                    op_id = op["operation_id"]
                    ch["verifying"] = True
                    op["state"] = "running"
                    op["step"] = "awaiting_2fa"
                    op["updated_at"] = self._iso()
                    op["error"] = None
                    self.active_op = op
                    if idem_key is not None:
                        self.op_idem_key[op_id] = idem_key
                        ch["used_by_key"] = idem_key
                    self.verify_results.pop(challenge_id, None)
                    self._event_locked(
                        "info",
                        "2fa_submitted",
                        "已提交双因素验证码",
                        link_id=op.get("link_id"),
                        operation_id=op_id,
                    )
                    self._touch_locked()

        if need_expire:
            self._expire_now(challenge_id)
            raise DaemonError("CHALLENGE_EXPIRED", "双因素认证挑战已过期", False, {"challenge_id": challenge_id})

        if replay is not None:
            return {"operation": replay, "session": self._build_session()}

        start_mono = time.monotonic()
        overall_deadline = start_mono + float(wait_seconds)
        worker = threading.Thread(
            target=self._run_submit2fa,
            args=(op_id, challenge_id, code),
            daemon=True,
            name=f"secgate-2fa-{op_id}",
        )
        worker.start()

        # Give fast SDK verification a brief chance even with wait_seconds=0 so
        # wrong-code errors are returned deterministically.
        verify_deadline = start_mono + (float(wait_seconds) if wait_seconds > 0 else 1.0)
        verdict = None
        with self.cond:
            while True:
                vr = self.verify_results.get(challenge_id)
                if vr is not None and vr.get("op_id") == op_id:
                    verdict = copy.deepcopy(vr)
                    break
                op = self._find_op_locked(op_id)
                if op is None or op.get("state") in TERMINAL_OP_STATES:
                    break
                remaining = verify_deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.cond.wait(timeout=min(remaining, 0.5))

            # If verification has not finished yet, optionally wait until overall deadline
            # for a verification error/success to show up.
            if verdict is None and wait_seconds > 0:
                while True:
                    vr = self.verify_results.get(challenge_id)
                    if vr is not None and vr.get("op_id") == op_id:
                        verdict = copy.deepcopy(vr)
                        break
                    op = self._find_op_locked(op_id)
                    if op is None or op.get("state") in TERMINAL_OP_STATES:
                        break
                    remaining = overall_deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self.cond.wait(timeout=min(remaining, 0.5))

            if verdict is not None and verdict.get("error"):
                err = verdict["error"]
                raise DaemonError(
                    err.get("code", "SDK_ERROR"),
                    err.get("message", "2FA 验证失败"),
                    bool(err.get("retryable", False)),
                    err.get("details") or {},
                )

            if verdict is not None and wait_seconds > 0:
                while True:
                    op = self._find_op_locked(op_id)
                    if op is None or op.get("state") in TERMINAL_OP_STATES:
                        break
                    remaining = overall_deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self.cond.wait(timeout=min(remaining, 0.5))
            elif verdict is not None and not verdict.get("error"):
                # Brief grace so a fast tunnel completes deterministically even
                # when the caller left wait_seconds at 0.
                grace_deadline = time.monotonic() + 0.25
                while True:
                    op = self._find_op_locked(op_id)
                    if op is None or op.get("state") in TERMINAL_OP_STATES:
                        break
                    remaining = grace_deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self.cond.wait(timeout=min(remaining, 0.1))

            op = self._find_op_locked(op_id)
            op_public = copy.deepcopy(self._op_public(op)) if op else None
        return {"operation": op_public, "session": self._build_session()}

    def _handle_wait_operation(self, params: dict) -> dict:
        _check_allowed(params, {"operation_id", "timeout_seconds"})
        operation_id = _validate_token(_require(params, "operation_id"), "operation_id")
        timeout_seconds = _opt_int(params, "timeout_seconds", 30, 0, 50)
        deadline = time.monotonic() + float(timeout_seconds)
        timed_out = False
        with self.cond:
            op = self._find_op_locked(operation_id)
            if op is None:
                raise DaemonError(
                    "OPERATION_NOT_FOUND",
                    f"操作不存在: {operation_id}",
                    False,
                    {"operation_id": operation_id},
                )
            initial_state = self.state
            while True:
                op = self._find_op_locked(operation_id)
                if op is None:
                    raise DaemonError(
                        "OPERATION_NOT_FOUND",
                        f"操作不存在: {operation_id}",
                        False,
                        {"operation_id": operation_id},
                    )
                if op.get("state") in TERMINAL_OP_STATES:
                    timed_out = False
                    break
                if self.state != initial_state:
                    timed_out = False
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                self.cond.wait(timeout=min(remaining, 0.5))
            op_public = copy.deepcopy(self._op_public(op))
        return {"operation": op_public, "timed_out": timed_out}

    def _handlers(self) -> dict:
        return {
            "vpn.get_status": self._handle_get_status,
            "vpn.list_links": self._handle_list_links,
            "vpn.create_link": self._handle_create_link,
            "vpn.delete_link": self._handle_delete_link,
            "vpn.connect": self._handle_connect,
            "vpn.disconnect": self._handle_disconnect,
            "vpn.submit_2fa": self._handle_submit_2fa,
            "vpn.request_sms_code": self._handle_request_sms_code,
            "vpn.wait_operation": self._handle_wait_operation,
        }

    # -- RPC dispatch ------------------------------------------------------
    def dispatch(self, req: dict) -> dict:
        include_id = isinstance(req, dict) and "id" in req
        req_id = req.get("id") if include_id else None
        try:
            if not isinstance(req, dict):
                raise DaemonError("INVALID_ARGUMENT", "请求必须是 JSON 对象", False)
            method = req.get("method")
            if not isinstance(method, str) or not method or len(method) > 128:
                raise DaemonError("INVALID_ARGUMENT", "缺少有效的 method", False, {"field": "method"})
            if any(ord(c) < 0x21 or ord(c) == 0x7F for c in method):
                raise DaemonError("INVALID_ARGUMENT", "method 含非法字符", False, {"field": "method"})
            params = req.get("params", {})
            if params is None:
                params = {}
            if not isinstance(params, dict):
                raise DaemonError("INVALID_ARGUMENT", "params 必须是 JSON 对象", False, {"field": "params"})
            handler = self._handlers().get(method)
            if handler is None:
                raise DaemonError("INVALID_ARGUMENT", f"未知方法: {method}", False, {"method": method})
            result = handler(params)
            resp = {"ok": True, "result": result}
        except DaemonError as exc:
            resp = {"ok": False, "error": exc.to_error()}
        except Exception:
            logger.exception("处理 RPC 请求时发生未预期异常")
            resp = {"ok": False, "error": make_error("INTERNAL", "内部错误", False)}
        if include_id:
            resp = {"id": req_id, **resp}
        return resp

    # -- lifecycle ---------------------------------------------------------
    def _prepare_socket_path(self) -> None:
        parent = os.path.dirname(self.socket_path) or "."
        if not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700, exist_ok=True)
            if parent == self.control_dir:
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass
        if os.path.lexists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except FileNotFoundError:
                pass

    def start(self) -> None:
        with self.cond:
            if self._started:
                return
            self._started = True
            self._stopped = False
            self._shutting_down = False
            self._shutdown.clear()
            self._stop_sweeper.clear()

        if self.sdk is not None:
            try:
                with self.sdk_lock:
                    init_rc = self.sdk.init()
                logger.info("SDK init 返回 %s", init_rc)
            except Exception as exc:
                logger.warning("SDK init 失败: %s", type(exc).__name__)
            self._refresh_sdk_cache()

        try:
            self._prepare_socket_path()
            server = ThreadingUnixServer(self.socket_path, RpcRequestHandler)
            server.daemon_ctrl = self
            try:
                os.chmod(self.socket_path, 0o600)
            except OSError:
                pass
            self._server = server
            self._server_thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.2},
                daemon=True,
                name="secgate-rpc",
            )
            self._server_thread.start()
            self._sweeper_thread = threading.Thread(
                target=self._sweep_loop,
                daemon=True,
                name="secgate-sweeper",
            )
            self._sweeper_thread.start()
            with self.cond:
                if not os.path.exists(self.links_path) or not os.path.exists(self.secrets_path):
                    self._save_links_locked()
                self._persist_state_locked()
        except Exception:
            self._release_instance_lock()
            raise

    def stop(self) -> None:
        with self.cond:
            if self._stopped:
                return
            self._stopped = True
            self._shutting_down = True
            need_logout = (
                self.state != "disconnected"
                or self.active_op is not None
                or self.pending_challenge is not None
                or self.active_link_id is not None
            )
        self._shutdown.set()
        self._stop_sweeper.set()

        server = self._server
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        if self._server_thread is not None:
            self._server_thread.join(timeout=2.0)
        if self._sweeper_thread is not None:
            self._sweeper_thread.join(timeout=1.0)

        if need_logout:
            self._best_effort_logout(timeout=2.0)

        with self.cond:
            if self.active_op is not None and self.active_op.get("state") not in TERMINAL_OP_STATES:
                self.active_op["state"] = "cancelled"
                self.active_op["updated_at"] = self._iso()
                self.active_op["error"] = None
            self.active_op = None
            self.active_link_id = None
            self.pending_challenge = None
            self._set_state_locked("disconnected")
            try:
                self._persist_state_locked()
            except Exception:
                pass

        try:
            if os.path.lexists(self.socket_path):
                os.unlink(self.socket_path)
        except OSError:
            pass
        self._release_instance_lock()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        daemon = SecgateDaemon()
    except DaemonLockError as exc:
        logger.error("secgated 已有一个实例在运行: %s", exc)
        return 1
    except Exception as exc:
        logger.error("初始化 secgated 失败: %s", type(exc).__name__)
        return 1

    stop_event = threading.Event()

    def _handle_signal(signum, _frame):
        logger.info("收到信号 %s，准备优雅退出", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        daemon.start()
    except Exception as exc:
        logger.error("启动 secgated 失败: %s", type(exc).__name__)
        try:
            daemon.stop()
        except Exception:
            pass
        return 1

    logger.info(
        "secgated 已启动 pid=%s socket=%s sdk_loaded=%s",
        os.getpid(),
        daemon.socket_path,
        daemon.sdk is not None,
    )
    try:
        while not stop_event.wait(0.5):
            pass
    finally:
        try:
            daemon.stop()
        except Exception:
            logger.exception("停止 secgated 时出错")
    logger.info("secgated 已退出")
    return 0


if __name__ == "__main__":
    sys.exit(main())

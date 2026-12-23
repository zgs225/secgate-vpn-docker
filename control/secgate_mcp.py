#!/usr/bin/env python3
"""SecGate VPN MCP stdio server (host side, Python 3 stdlib only).

Architecture:
    MCP client --(newline-delimited JSON-RPC 2.0 over stdio)--> secgate_mcp.py
        --> `docker exec -i <container> /usr/local/bin/secgate-ctl rpc`
        --> secgated (Unix socket) --> vendor SDK / tun0

stdout carries ONLY protocol messages; every diagnostic goes to stderr.
Backend request/response payloads are never logged, so passwords and 2FA
codes cannot leak through this server's logs.

Backend environment / CLI options (CLI wins):
    SECGATE_CONTAINER  --container   default: secgate-gui
    SECGATE_DOCKER     --docker      default: docker
    SECGATE_CTL_PATH   --ctl-path    default: /usr/local/bin/secgate-ctl
    SECGATE_SSH_HOST   --ssh-host    optional: run `docker exec` over ssh
    SECGATE_SOCKET     --socket      optional: talk directly to control.sock
    SECGATE_MCP_TIMEOUT / --timeout  backend timeout seconds, default 55
    SECGATE_MCP_LOG                  stderr log level, default INFO
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time

SERVER_NAME = "secgate-vpn"
SERVER_VERSION = "0.1.0"
DEFAULT_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = (
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
    "2026-07-28",
)
DEFAULT_TIMEOUT = 55.0
MAX_REQUEST_BYTES = 1024 * 1024
MAX_SOCKET_RESPONSE_BYTES = 4 * 1024 * 1024

LOG = logging.getLogger("secgate-mcp")

_CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SSH_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:\[\]-]{0,254}$")
_EXECUTABLE_RE = re.compile(r"^[A-Za-z0-9_./+-]{1,255}$")
_CTL_PATH_RE = re.compile(r"^[A-Za-z0-9_./+-]{1,255}$")

# Defensive redaction for backend error `details` (top level + one nested level).
_SECRET_DETAIL_KEYS = frozenset(
    {"password", "passwd", "pwd", "secret", "otp", "token", "sms_code", "verify_code"}
)


class ControlUnavailable(Exception):
    """Backend command failed / timed out / returned malformed JSON."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class BackendError(Exception):
    """Backend answered with a well-formed ok=false envelope."""

    def __init__(self, error):
        super().__init__(error.get("code", "INTERNAL"))
        self.error = error


class JsonRpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------------------
# Configuration validation
# ---------------------------------------------------------------------------


def _validate_container(value):
    if not isinstance(value, str) or not _CONTAINER_RE.match(value):
        raise ValueError("invalid container name")
    return value


def _validate_executable(value):
    if (
        not isinstance(value, str)
        or not _EXECUTABLE_RE.match(value)
        or value.startswith("-")
    ):
        raise ValueError("invalid docker executable path")
    return value


def _validate_ctl_path(value):
    if (
        not isinstance(value, str)
        or not _CTL_PATH_RE.match(value)
        or value.startswith("-")
    ):
        raise ValueError("invalid secgate-ctl path")
    return value


def _validate_ssh_host(value):
    if not isinstance(value, str) or not _SSH_HOST_RE.match(value):
        raise ValueError("invalid ssh host")
    return value


def _validate_socket_path(value):
    if not isinstance(value, str) or not value.startswith("/"):
        raise ValueError("socket path must be absolute")
    if len(value) > 100:
        raise ValueError("socket path too long")
    for char in value:
        if char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F:
            raise ValueError("invalid socket path")
    return value


# ---------------------------------------------------------------------------
# Backend transport
# ---------------------------------------------------------------------------


def _sanitize_details(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower() in _SECRET_DETAIL_KEYS:
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = _sanitize_details(item)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_details(item) for item in value]
    return value


def _normalize_error(error):
    if not isinstance(error, dict):
        return {
            "code": "INTERNAL",
            "message": "backend returned a malformed error",
            "retryable": False,
            "details": {},
        }
    code = error.get("code")
    message = error.get("message")
    details = error.get("details")
    return {
        "code": code if isinstance(code, str) and code else "INTERNAL",
        "message": message if isinstance(message, str) else "",
        "retryable": bool(error.get("retryable", False)),
        "details": _sanitize_details(details) if isinstance(details, dict) else {},
    }


def _parse_backend_payload(raw):
    """Parse exactly one backend response object from raw bytes/str."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ControlUnavailable("backend returned non-UTF-8 output")
    else:
        text = raw
    text = text.strip()
    if not text:
        raise ControlUnavailable("backend returned an empty response")

    payload = None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        # Tolerate a stray banner line before the JSON response.
        lines = [line for line in text.splitlines() if line.strip()]
        if lines:
            try:
                payload = json.loads(lines[-1])
            except json.JSONDecodeError:
                raise ControlUnavailable("backend returned malformed JSON")

    if not isinstance(payload, dict) or "ok" not in payload:
        raise ControlUnavailable("backend returned an unexpected response")

    if payload.get("ok") is True:
        result = payload.get("result", {})
        return result if isinstance(result, dict) else {"result": result}
    if payload.get("ok") is False:
        raise BackendError(_normalize_error(payload.get("error")))
    raise ControlUnavailable("backend returned a non-boolean ok field")


class Backend:
    def __init__(
        self,
        *,
        container="secgate-gui",
        docker="docker",
        ctl_path="/usr/local/bin/secgate-ctl",
        ssh_host=None,
        socket_path=None,
        timeout=DEFAULT_TIMEOUT,
    ):
        self.container = container
        self.docker = docker
        self.ctl_path = ctl_path
        self.ssh_host = ssh_host
        self.socket_path = socket_path
        self.timeout = timeout

    def describe(self):
        if self.socket_path:
            return "unix:%s" % self.socket_path
        base = "%s exec -i %s %s rpc" % (self.docker, self.container, self.ctl_path)
        if self.ssh_host:
            return "ssh %s %s" % (self.ssh_host, base)
        return base

    def command(self):
        base = [
            self.docker,
            "exec",
            "-i",
            self.container,
            self.ctl_path,
            "rpc",
        ]
        if self.ssh_host:
            return ["ssh", self.ssh_host] + base
        return base

    def call(self, method, params):
        payload = (
            json.dumps(
                {"method": method, "params": params},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        if self.socket_path:
            raw = self._call_socket(payload)
        else:
            raw = self._call_subprocess(payload)
        return _parse_backend_payload(raw)

    def _call_subprocess(self, payload):
        command = self.command()
        try:
            completed = subprocess.run(
                command,
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout,
                close_fds=True,
            )
        except FileNotFoundError:
            raise ControlUnavailable("backend executable not found")
        except subprocess.TimeoutExpired:
            raise ControlUnavailable(
                "backend timed out after %.1fs" % self.timeout
            )
        except OSError:
            raise ControlUnavailable("backend could not be started")
        if completed.returncode != 0:
            # Deliberately exclude stderr: it is not needed by the client and
            # could contain backend-internal detail.
            raise ControlUnavailable(
                "backend exited with code %d" % completed.returncode
            )
        return completed.stdout

    def _call_socket(self, payload):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
            sock.sendall(payload)
            chunks = []
            total = 0
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_SOCKET_RESPONSE_BYTES:
                    raise ControlUnavailable("control socket response too large")
                if b"\n" in chunk:
                    break
            return b"".join(chunks)
        except socket.timeout:
            raise ControlUnavailable(
                "control socket timed out after %.1fs" % self.timeout
            )
        except (FileNotFoundError, ConnectionRefusedError):
            raise ControlUnavailable("control socket not available")
        except OSError:
            raise ControlUnavailable("control socket error")
        finally:
            sock.close()


# ---------------------------------------------------------------------------
# Tool catalogue (spec section 7)
# ---------------------------------------------------------------------------


def _object_schema(properties, required=()):
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


def _string(description, **kwargs):
    schema = {"type": "string", "description": description}
    schema.update(kwargs)
    return schema


def _integer(description, minimum=None, maximum=None, default=None):
    schema = {"type": "integer", "description": description}
    if minimum is not None:
        schema["minimum"] = minimum
    if maximum is not None:
        schema["maximum"] = maximum
    if default is not None:
        schema["default"] = default
    return schema


def _boolean(description, default=None):
    schema = {"type": "boolean", "description": description}
    if default is not None:
        schema["default"] = default
    return schema


_TOOLS = [
    {
        "name": "vpn_get_status",
        "description": (
            "读取 SecGate VPN 当前状态：连接状态、隧道、活跃链路、待处理 2FA 挑战、"
            "客户端信息。Read current VPN session/tunnel/link state."
        ),
        "inputSchema": _object_schema(
            {
                "include_routes": _boolean(
                    "是否包含完整路由表 Include full route list", default=False
                ),
                "include_events": _integer(
                    "返回最近 N 条事件（0..100）Include last N events",
                    minimum=0,
                    maximum=100,
                    default=0,
                ),
            }
        ),
    },
    {
        "name": "vpn_list_links",
        "description": (
            "列出已保存的链路/配置，永远不含密码。"
            "List saved links; passwords are never returned."
        ),
        "inputSchema": _object_schema({}),
    },
    {
        "name": "vpn_create_link",
        "description": (
            "创建已保存的 VPN 链路。注意：password 会作为工具参数进入模型上下文"
            "与 transcript；无法接受时请改用容器内 secgate-ctl CLI 从 stdin 配置。"
            "Create a saved link. The password is passed as a tool argument and may "
            "appear in the model transcript."
        ),
        "inputSchema": _object_schema(
            {
                "id": _string(
                    "链路 ID，缺省自动生成 link-<8hex> Optional link id",
                    pattern="^[a-z0-9][a-z0-9_-]{0,31}$",
                ),
                "name": _string(
                    "显示名称 Display name", maxLength=64
                ),
                "host": _string(
                    "网关地址（域名/IP，不含协议）Gateway host",
                    minLength=1,
                    maxLength=253,
                    pattern="^[A-Za-z0-9._:-]{1,253}$",
                ),
                "port": _integer(
                    "网关端口 Gateway port",
                    minimum=1,
                    maximum=65535,
                    default=443,
                ),
                "edition": {
                    "type": "string",
                    "description": "版本类型 Edition",
                    "enum": ["domestic", "international"],
                    "default": "domestic",
                },
                "username": _string(
                    "登录用户名 Username", minLength=1, maxLength=128
                ),
                "password": _string(
                    "登录密码（会进入 transcript）Password", maxLength=256
                ),
                "idempotency_key": _string(
                    "幂等键 Idempotency key", maxLength=128
                ),
            },
            required=("host", "username"),
        ),
    },
    {
        "name": "vpn_delete_link",
        "description": (
            "删除已保存链路；force=true 时若正在连接会先断开。"
            "Delete a saved link; force disconnects it first."
        ),
        "inputSchema": _object_schema(
            {
                "link_id": _string("链路 ID Link id", minLength=1, maxLength=64),
                "force": _boolean("连接中时强制断开 Force disconnect", default=False),
                "idempotency_key": _string("幂等键 Idempotency key", maxLength=128),
            },
            required=("link_id",),
        ),
    },
    {
        "name": "vpn_connect_link",
        "description": (
            "连接指定链路（后台操作，可能进入 awaiting_2fa）。"
            "Connect a link; may return a pending 2FA challenge."
        ),
        "inputSchema": _object_schema(
            {
                "link_id": _string("链路 ID Link id", minLength=1, maxLength=64),
                "wait_seconds": _integer(
                    "等待进度秒数 0..20 Seconds to wait",
                    minimum=0,
                    maximum=20,
                    default=0,
                ),
                "idempotency_key": _string("幂等键 Idempotency key", maxLength=128),
            },
            required=("link_id",),
        ),
    },
    {
        "name": "vpn_disconnect_link",
        "description": (
            "断开当前连接（幂等）；会取消未完成的连接/2FA 操作。"
            "Disconnect (idempotent); cancels pending connect/2FA operations."
        ),
        "inputSchema": _object_schema(
            {
                "link_id": _string("期望的活跃链路 ID Optional link id", minLength=1, maxLength=64),
                "wait_seconds": _integer(
                    "等待进度秒数 0..20 Seconds to wait",
                    minimum=0,
                    maximum=20,
                    default=0,
                ),
                "idempotency_key": _string("幂等键 Idempotency key", maxLength=128),
            }
        ),
    },
    {
        "name": "vpn_submit_2fa",
        "description": (
            "提交短信/OTP 验证码（单次使用）。注意：code 会进入模型上下文与 transcript；"
            "敏感环境请改用 secgate-ctl --code-stdin。"
            "Submit a one-time SMS/OTP code. The code may appear in the model transcript."
        ),
        "inputSchema": _object_schema(
            {
                "challenge_id": _string(
                    "挑战 ID Challenge id", minLength=1, maxLength=64
                ),
                "code": _string(
                    "验证码 One-time code", minLength=1, maxLength=64
                ),
                "wait_seconds": _integer(
                    "等待进度秒数 0..20 Seconds to wait",
                    minimum=0,
                    maximum=20,
                    default=0,
                ),
                "idempotency_key": _string("幂等键 Idempotency key", maxLength=128),
            },
            required=("challenge_id", "code"),
        ),
    },
    {
        "name": "vpn_request_sms_code",
        "description": (
            "请求重发当前 SMS 挑战的短信验证码。"
            "Request another SMS code for the active SMS challenge."
        ),
        "inputSchema": _object_schema(
            {
                "challenge_id": _string(
                    "挑战 ID（可省略）Challenge id", minLength=1, maxLength=64
                )
            }
        ),
    },
    {
        "name": "vpn_wait_operation",
        "description": (
            "等待后台操作到达终态或状态变化，最长 50 秒。"
            "Wait for a background operation, up to 50 seconds."
        ),
        "inputSchema": _object_schema(
            {
                "operation_id": _string(
                    "操作 ID Operation id", minLength=1, maxLength=64
                ),
                "timeout_seconds": _integer(
                    "等待秒数 0..50 Seconds to wait",
                    minimum=0,
                    maximum=50,
                    default=30,
                ),
            },
            required=("operation_id",),
        ),
    },
]

TOOL_BY_NAME = {tool["name"]: tool for tool in _TOOLS}

_TOOL_METHODS = {
    "vpn_get_status": "vpn.get_status",
    "vpn_list_links": "vpn.list_links",
    "vpn_create_link": "vpn.create_link",
    "vpn_delete_link": "vpn.delete_link",
    "vpn_connect_link": "vpn.connect",
    "vpn_disconnect_link": "vpn.disconnect",
    "vpn_submit_2fa": "vpn.submit_2fa",
    "vpn_request_sms_code": "vpn.request_sms_code",
    "vpn_wait_operation": "vpn.wait_operation",
}

_RESOURCES = [
    {
        "uri": "secgate://status",
        "name": "secgate-status",
        "description": "SecGate VPN 当前状态 Current VPN session status",
        "mimeType": "application/json",
    },
    {
        "uri": "secgate://links",
        "name": "secgate-links",
        "description": "已保存链路列表 Saved links (no passwords)",
        "mimeType": "application/json",
    },
]

_RESOURCE_METHODS = {
    "secgate://status": ("vpn.get_status", {}),
    "secgate://links": ("vpn.list_links", {}),
}


# ---------------------------------------------------------------------------
# Argument validation (messages never echo values, so secrets stay out of logs)
# ---------------------------------------------------------------------------


def _validate_value(name, value, schema):
    expected = schema.get("type")
    if expected == "string":
        if not isinstance(value, str):
            return "参数 %s 必须是字符串" % name
        minimum = schema.get("minLength")
        maximum = schema.get("maxLength")
        if minimum is not None and len(value) < minimum:
            return "参数 %s 过短" % name
        if maximum is not None and len(value) > maximum:
            return "参数 %s 过长" % name
        pattern = schema.get("pattern")
        if pattern and not re.match(pattern, value):
            return "参数 %s 格式不合法" % name
    elif expected == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return "参数 %s 必须是整数" % name
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if minimum is not None and value < minimum:
            return "参数 %s 小于最小值" % name
        if maximum is not None and value > maximum:
            return "参数 %s 大于最大值" % name
    elif expected == "boolean":
        if not isinstance(value, bool):
            return "参数 %s 必须是布尔值" % name
    enum = schema.get("enum")
    if enum is not None and value not in enum:
        return "参数 %s 不在允许取值内" % name
    return None


def validate_arguments(tool_name, arguments):
    """Return (clean_args, error_message); error_message is None on success."""
    if not isinstance(arguments, dict):
        return None, "arguments 必须是 JSON 对象"
    schema = TOOL_BY_NAME[tool_name]["inputSchema"]
    properties = schema["properties"]
    for required in schema.get("required", []):
        if required not in arguments:
            return None, "缺少必填参数: %s" % required
    if schema.get("additionalProperties") is False:
        for key in arguments:
            if key not in properties:
                return None, "未知参数: %s" % key
    for key, value in arguments.items():
        message = _validate_value(key, value, properties[key])
        if message:
            return None, message
    return dict(arguments), None


# ---------------------------------------------------------------------------
# MCP server
# ---------------------------------------------------------------------------


def _make_error(code, message, retryable=False, details=None):
    return {
        "code": code,
        "message": message,
        "retryable": retryable,
        "details": details if isinstance(details, dict) else {},
    }


class McpServer:
    def __init__(self, backend):
        self.backend = backend
        self.initialized = False

    # -- JSON-RPC envelope helpers -----------------------------------------

    @staticmethod
    def _rpc_error(msg_id, code, message):
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": code, "message": message},
        }

    @staticmethod
    def _rpc_result(msg_id, result):
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _tool_error(envelope):
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        {"error": envelope}, ensure_ascii=False
                    ),
                }
            ],
            "structuredContent": {"error": envelope},
            "isError": True,
        }

    @staticmethod
    def _tool_success(result):
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(result, ensure_ascii=False),
                }
            ],
            "structuredContent": result,
        }

    # -- Dispatch ----------------------------------------------------------

    def handle(self, message):
        """Handle one decoded JSON-RPC message; return response dict or None."""
        if not isinstance(message, dict):
            return self._rpc_error(None, -32600, "invalid request")

        has_id = "id" in message
        msg_id = message.get("id")
        method = message.get("method")

        if not isinstance(method, str):
            if not has_id:
                return None
            return self._rpc_error(msg_id, -32600, "invalid request: missing method")

        if not has_id:
            self._handle_notification(method)
            return None

        try:
            result = self._dispatch(method, message.get("params"))
        except JsonRpcError as exc:
            LOG.warning("request method=%s error=%d", _short(method), exc.code)
            return self._rpc_error(msg_id, exc.code, exc.message)
        except Exception:
            LOG.exception("request method=%s error=INTERNAL", _short(method))
            return self._rpc_error(msg_id, -32603, "internal error")
        return self._rpc_result(msg_id, result)

    def _handle_notification(self, method):
        if method == "notifications/initialized":
            self.initialized = True
            LOG.debug("client initialized")
        else:
            LOG.debug("notification method=%s ignored", _short(method))

    def _dispatch(self, method, params):
        if method == "initialize":
            return self._initialize(params)
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": _TOOLS}
        if method == "tools/call":
            return self._tools_call(params)
        if method == "resources/list":
            return {"resources": _RESOURCES}
        if method == "resources/read":
            return self._resources_read(params)
        raise JsonRpcError(-32601, "method not found: %s" % _short(method, 64))

    def _initialize(self, params):
        requested = None
        if isinstance(params, dict):
            requested = params.get("protocolVersion")
        version = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else DEFAULT_PROTOCOL_VERSION
        )
        return {
            "protocolVersion": version,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
            },
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }

    def _tools_call(self, params):
        if not isinstance(params, dict):
            raise JsonRpcError(-32602, "tools/call params must be an object")
        name = params.get("name")
        if not isinstance(name, str) or name not in TOOL_BY_NAME:
            raise JsonRpcError(-32602, "unknown tool: %s" % _short(name))

        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        clean, problem = validate_arguments(name, arguments)
        if problem:
            LOG.warning("tools/call name=%s code=INVALID_ARGUMENT", name)
            return self._tool_error(_make_error("INVALID_ARGUMENT", problem))

        method = _TOOL_METHODS[name]
        started = time.monotonic()
        try:
            result = self.backend.call(method, clean)
        except BackendError as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            LOG.warning(
                "tools/call name=%s ok=false code=%s duration_ms=%d",
                name,
                exc.error.get("code", "INTERNAL"),
                elapsed,
            )
            return self._tool_error(exc.error)
        except ControlUnavailable as exc:
            elapsed = int((time.monotonic() - started) * 1000)
            LOG.warning(
                "tools/call name=%s ok=false code=CONTROL_UNAVAILABLE duration_ms=%d",
                name,
                elapsed,
            )
            return self._tool_error(
                _make_error(
                    "CONTROL_UNAVAILABLE",
                    "控制平面不可用: %s" % exc.reason,
                    retryable=True,
                )
            )

        elapsed = int((time.monotonic() - started) * 1000)
        LOG.info("tools/call name=%s ok=true duration_ms=%d", name, elapsed)
        return self._tool_success(result)

    def _resources_read(self, params):
        uri = params.get("uri") if isinstance(params, dict) else None
        if not isinstance(uri, str) or uri not in _RESOURCE_METHODS:
            raise JsonRpcError(-32602, "unknown resource uri")
        method, call_params = _RESOURCE_METHODS[uri]
        started = time.monotonic()
        try:
            result = self.backend.call(method, dict(call_params))
        except BackendError as exc:
            LOG.warning("resources/read uri=%s ok=false code=%s", uri, exc.error["code"])
            raise JsonRpcError(
                -32000,
                "%s: %s" % (exc.error["code"], exc.error["message"]),
            )
        except ControlUnavailable as exc:
            LOG.warning("resources/read uri=%s code=CONTROL_UNAVAILABLE", uri)
            raise JsonRpcError(-32000, "CONTROL_UNAVAILABLE: %s" % exc.reason)
        elapsed = int((time.monotonic() - started) * 1000)
        LOG.info("resources/read uri=%s ok=true duration_ms=%d", uri, elapsed)
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(result, ensure_ascii=False),
                }
            ]
        }


def _short(value, limit=48):
    """Bounded rendering for logs/error messages (never used for secrets)."""
    if not isinstance(value, str):
        return repr(value)[:limit]
    return value[:limit]


# ---------------------------------------------------------------------------
# stdio loop
# ---------------------------------------------------------------------------


def _write_message(stream, message):
    data = (
        json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    stream.write(data)
    stream.flush()


def serve(server, stdin, stdout):
    while True:
        try:
            raw = stdin.readline(MAX_REQUEST_BYTES + 1)
        except (KeyboardInterrupt, OSError):
            return 0
        if not raw:
            return 0
        if len(raw) > MAX_REQUEST_BYTES and not raw.endswith(b"\n"):
            _write_message(stdout, server._rpc_error(None, -32600, "request too large"))
            continue
        text = raw.decode("utf-8", "replace").strip()
        if not text:
            continue
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            LOG.debug("dropping invalid JSON request")
            _write_message(stdout, server._rpc_error(None, -32700, "parse error"))
            continue

        response = server.handle(message)
        if response is not None:
            try:
                _write_message(stdout, response)
            except (BrokenPipeError, OSError):
                return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="secgate_mcp.py",
        description="SecGate VPN MCP stdio server (stdlib only)",
    )
    parser.add_argument(
        "--container",
        default=os.environ.get("SECGATE_CONTAINER", "secgate-gui"),
        help="container name (env SECGATE_CONTAINER)",
    )
    parser.add_argument(
        "--docker",
        default=os.environ.get("SECGATE_DOCKER", "docker"),
        help="docker executable (env SECGATE_DOCKER)",
    )
    parser.add_argument(
        "--ctl-path",
        default=os.environ.get("SECGATE_CTL_PATH", "/usr/local/bin/secgate-ctl"),
        help="secgate-ctl path inside container (env SECGATE_CTL_PATH)",
    )
    parser.add_argument(
        "--ssh-host",
        default=os.environ.get("SECGATE_SSH_HOST") or None,
        help="run docker exec over ssh (env SECGATE_SSH_HOST)",
    )
    parser.add_argument(
        "--socket",
        default=os.environ.get("SECGATE_SOCKET") or None,
        help="talk directly to control.sock instead of docker exec (env SECGATE_SOCKET)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(os.environ.get("SECGATE_MCP_TIMEOUT", DEFAULT_TIMEOUT)),
        help="backend timeout in seconds (default 55)",
    )
    return parser


def _build_backend(args):
    if not (0.5 <= args.timeout <= 600):
        raise ValueError("timeout out of range (0.5..600)")
    if args.socket:
        _validate_socket_path(args.socket)
        return Backend(socket_path=args.socket, timeout=args.timeout)

    _validate_container(args.container)
    _validate_executable(args.docker)
    _validate_ctl_path(args.ctl_path)
    if args.ssh_host:
        _validate_ssh_host(args.ssh_host)
    return Backend(
        container=args.container,
        docker=args.docker,
        ctl_path=args.ctl_path,
        ssh_host=args.ssh_host,
        timeout=args.timeout,
    )


def main(argv=None):
    logging.basicConfig(
        stream=sys.stderr,
        level=os.environ.get("SECGATE_MCP_LOG", "INFO").upper(),
        format="secgate-mcp %(levelname)s %(message)s",
    )
    args = _build_parser().parse_args(argv)
    try:
        backend = _build_backend(args)
    except ValueError as exc:
        LOG.error("invalid configuration: %s", exc)
        return 2

    LOG.info("starting %s %s (backend: %s)", SERVER_NAME, SERVER_VERSION, backend.describe())
    server = McpServer(backend)
    try:
        return serve(server, sys.stdin.buffer, sys.stdout.buffer)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())

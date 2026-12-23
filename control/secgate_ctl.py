#!/usr/bin/env python3
"""Command line / JSON RPC client for secgated (stdlib only).

All subcommands print exactly one compact JSON response line on stdout:
  {"ok": true, "result": ...}
  {"ok": false, "error": {"code": ..., "message": ..., "retryable": ..., "details": ...}}

`secgate-ctl rpc` reads one JSON request from stdin and writes one JSON
response line; it exits 0 for valid protocol requests even when ok=false and
exits 2 for malformed JSON / invalid protocol framing / CLI usage errors.

Passwords and 2FA codes can be supplied via stdin or environment variables
instead of argv to keep them out of the process list / shell history:
  --password-stdin | --password-env [VAR]  (default VAR: SECGATE_PASSWORD)
  --code-stdin     | --code-env [VAR]      (default VAR: SECGATE_CODE)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys

MAX_LINE_BYTES = 65536


class UsageError(Exception):
    pass


def _print_json(obj) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _error_obj(code: str, message: str, retryable: bool = False, details=None) -> dict:
    return {
        "code": str(code),
        "message": str(message),
        "retryable": bool(retryable),
        "details": dict(details) if details else {},
    }


def _error_envelope(code: str, message: str, retryable: bool = False, details=None, req=None) -> dict:
    resp = {"ok": False, "error": _error_obj(code, message, retryable, details)}
    if isinstance(req, dict) and "id" in req:
        resp = {"id": req["id"], **resp}
    return resp


def resolve_socket_path(arg_value=None) -> str:
    if arg_value:
        return arg_value
    env_socket = os.environ.get("SECGATE_SOCKET")
    if env_socket:
        return env_socket
    runtime = os.environ.get("SECGATE_RUNTIME_DIR") or "/opt/sslvpnclient/runtime"
    return os.path.join(runtime, "secgate", "control.sock")


def resolve_timeout(arg_value=None) -> float:
    if arg_value is not None:
        value = float(arg_value)
    else:
        raw = os.environ.get("SECGATE_CTL_TIMEOUT")
        try:
            value = float(raw) if raw else 65.0
        except ValueError:
            value = 65.0
    if value <= 0:
        value = 65.0
    return value


def send_request(socket_path: str, request: dict, timeout: float) -> dict:
    payload = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(payload) > MAX_LINE_BYTES:
        raise ValueError("请求超过 64KB 限制")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(socket_path)
        sock.sendall(payload)
        buf = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in chunk:
                idx = buf.find(b"\n")
                buf = buf[:idx]
                break
            if len(buf) > MAX_LINE_BYTES:
                raise ValueError("响应超过 64KB 限制")
        if not buf:
            raise OSError("daemon 返回空响应")
        data = json.loads(buf.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("daemon 响应不是 JSON 对象")
        return data
    finally:
        try:
            sock.close()
        except OSError:
            pass


def call_daemon(socket_path: str, request: dict, timeout: float, unavailable_is_ok_exit: bool = False):
    try:
        return send_request(socket_path, request, timeout), None
    except Exception as exc:
        resp = _error_envelope(
            "CONTROL_UNAVAILABLE",
            f"无法连接 secgated: {type(exc).__name__}",
            True,
            {},
            req=request,
        )
        return resp, exc


def _read_secret_stdin(prompt_name: str) -> str:
    data = sys.stdin.buffer.readline(MAX_LINE_BYTES + 1)
    if len(data) > MAX_LINE_BYTES:
        raise UsageError(f"{prompt_name} 输入过长")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise UsageError(f"{prompt_name} 输入不是有效 UTF-8")
    if text.endswith("\n"):
        text = text[:-1]
    if text.endswith("\r"):
        text = text[:-1]
    return text


def _read_secret_env(var_name: str, what: str) -> str:
    if not var_name:
        raise UsageError(f"缺少 {what} 环境变量名")
    if var_name not in os.environ:
        raise UsageError(f"环境变量 {var_name} 未设置")
    return os.environ[var_name]


def _resolve_secret(stdin_flag: bool, env_var, inline, default_env: str, what: str):
    if stdin_flag:
        return _read_secret_stdin(what)
    if env_var is not None:
        var = env_var or default_env
        return _read_secret_env(var, what)
    if inline is not None:
        return inline
    if default_env in os.environ:
        return os.environ[default_env]
    return None


def _add_common_net_options(subparser) -> None:
    # default=SUPPRESS prevents subparser defaults from overwriting a global
    # --socket/--timeout given before the subcommand.
    subparser.add_argument("--socket", default=argparse.SUPPRESS, help="Unix socket path (or SECGATE_SOCKET)")
    subparser.add_argument("--timeout", type=float, default=argparse.SUPPRESS, help="RPC timeout seconds")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secgate-ctl",
        description="SecGate VPN 控制面 CLI（JSON RPC over Unix socket）",
    )
    parser.add_argument("--socket", default=None, help="Unix socket path (or SECGATE_SOCKET)")
    parser.add_argument("--timeout", type=float, default=None, help="RPC timeout seconds (default 65)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="查看 VPN 状态")
    _add_common_net_options(p_status)
    p_status.add_argument("--include-routes", action="store_true", help="包含 SDK 路由列表")
    p_status.add_argument("--include-events", type=int, default=0, help="包含最近 N 条事件 (最多 1000)")

    p_links = sub.add_parser("links", help="列出保存的链路")
    _add_common_net_options(p_links)

    p_create = sub.add_parser("create-link", help="创建保存的链路")
    _add_common_net_options(p_create)
    p_create.add_argument("--id", dest="link_id", default=None)
    p_create.add_argument("--name", default=None)
    p_create.add_argument("--host", required=True)
    p_create.add_argument("--port", type=int, default=None)
    p_create.add_argument("--edition", choices=["domestic", "international"], default=None)
    p_create.add_argument("--username", required=True)
    p_create.add_argument("--password", default=None, help="密码（不推荐，会出现在 argv）")
    p_create.add_argument("--password-stdin", action="store_true", help="从 stdin 读取一行密码")
    p_create.add_argument(
        "--password-env",
        nargs="?",
        const="SECGATE_PASSWORD",
        default=None,
        metavar="VAR",
        help="从环境变量读取密码（默认 SECGATE_PASSWORD）",
    )
    p_create.add_argument("--idempotency-key", default=None)

    p_delete = sub.add_parser("delete-link", help="删除保存的链路")
    _add_common_net_options(p_delete)
    p_delete.add_argument("link_id")
    p_delete.add_argument("--force", action="store_true")
    p_delete.add_argument("--idempotency-key", default=None)

    p_connect = sub.add_parser("connect", help="连接指定链路")
    _add_common_net_options(p_connect)
    p_connect.add_argument("link_id")
    p_connect.add_argument("--wait-seconds", type=int, default=0)
    p_connect.add_argument("--idempotency-key", default=None)

    p_disconnect = sub.add_parser("disconnect", help="断开当前连接")
    _add_common_net_options(p_disconnect)
    p_disconnect.add_argument("link_id", nargs="?", default=None)
    p_disconnect.add_argument("--wait-seconds", type=int, default=0)
    p_disconnect.add_argument("--idempotency-key", default=None)

    p_2fa = sub.add_parser("submit-2fa", help="提交短信/OTP 验证码")
    _add_common_net_options(p_2fa)
    p_2fa.add_argument("challenge_id")
    p_2fa.add_argument("--code", default=None, help="验证码（不推荐，会出现在 argv）")
    p_2fa.add_argument("--code-stdin", action="store_true", help="从 stdin 读取一行验证码")
    p_2fa.add_argument(
        "--code-env",
        nargs="?",
        const="SECGATE_CODE",
        default=None,
        metavar="VAR",
        help="从环境变量读取验证码（默认 SECGATE_CODE）",
    )
    p_2fa.add_argument("--wait-seconds", type=int, default=0)
    p_2fa.add_argument("--idempotency-key", default=None)

    p_sms = sub.add_parser("request-sms", help="请求重发短信验证码")
    _add_common_net_options(p_sms)
    p_sms.add_argument("--challenge-id", default=None)

    p_wait = sub.add_parser("wait-operation", help="等待操作完成")
    _add_common_net_options(p_wait)
    p_wait.add_argument("operation_id")
    p_wait.add_argument("--timeout-seconds", type=int, default=30)

    p_rpc = sub.add_parser("rpc", help="从 stdin 读取一个 JSON 请求并输出一行 JSON 响应")
    _add_common_net_options(p_rpc)

    return parser


def _build_request(args) -> dict:
    cmd = args.command
    if cmd == "status":
        params = {
            "include_routes": bool(args.include_routes),
            "include_events": int(args.include_events),
        }
        return {"method": "vpn.get_status", "params": params}
    if cmd == "links":
        return {"method": "vpn.list_links", "params": {}}
    if cmd == "create-link":
        params = {"host": args.host, "username": args.username}
        if args.link_id is not None:
            params["id"] = args.link_id
        elif args.name is not None and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", args.name):
            # Ergonomic CLI shortcut: allow --name office to be used directly
            # as the link id for subsequent connect/delete commands.  The RPC
            # method itself still generates link-<8hex> when id is omitted.
            params["id"] = args.name
        if args.name is not None:
            params["name"] = args.name
        if args.port is not None:
            params["port"] = int(args.port)
        if args.edition is not None:
            params["edition"] = args.edition
        password = _resolve_secret(
            bool(args.password_stdin),
            args.password_env,
            args.password,
            "SECGATE_PASSWORD",
            "password",
        )
        if password is not None:
            params["password"] = password
        if args.idempotency_key is not None:
            params["idempotency_key"] = args.idempotency_key
        return {"method": "vpn.create_link", "params": params}
    if cmd == "delete-link":
        params = {"link_id": args.link_id, "force": bool(args.force)}
        if args.idempotency_key is not None:
            params["idempotency_key"] = args.idempotency_key
        return {"method": "vpn.delete_link", "params": params}
    if cmd == "connect":
        params = {"link_id": args.link_id, "wait_seconds": int(args.wait_seconds)}
        if args.idempotency_key is not None:
            params["idempotency_key"] = args.idempotency_key
        return {"method": "vpn.connect", "params": params}
    if cmd == "disconnect":
        params = {"wait_seconds": int(args.wait_seconds)}
        if args.link_id is not None:
            params["link_id"] = args.link_id
        if args.idempotency_key is not None:
            params["idempotency_key"] = args.idempotency_key
        return {"method": "vpn.disconnect", "params": params}
    if cmd == "submit-2fa":
        code = _resolve_secret(
            bool(args.code_stdin),
            args.code_env,
            args.code,
            "SECGATE_CODE",
            "code",
        )
        if code is None:
            raise UsageError("必须通过 --code、--code-stdin 或 --code-env 提供验证码")
        params = {
            "challenge_id": args.challenge_id,
            "code": code,
            "wait_seconds": int(args.wait_seconds),
        }
        if args.idempotency_key is not None:
            params["idempotency_key"] = args.idempotency_key
        return {"method": "vpn.submit_2fa", "params": params}
    if cmd == "request-sms":
        params = {}
        if args.challenge_id is not None:
            params["challenge_id"] = args.challenge_id
        return {"method": "vpn.request_sms_code", "params": params}
    if cmd == "wait-operation":
        return {
            "method": "vpn.wait_operation",
            "params": {"operation_id": args.operation_id, "timeout_seconds": int(args.timeout_seconds)},
        }
    raise UsageError(f"未知命令: {cmd}")


def _cmd_rpc(args, socket_path: str, timeout: float) -> int:
    data = sys.stdin.buffer.readline(MAX_LINE_BYTES + 1)
    if len(data) > MAX_LINE_BYTES:
        _print_json(_error_envelope("INVALID_ARGUMENT", "请求超过 64KB 限制"))
        return 2
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        _print_json(_error_envelope("INVALID_ARGUMENT", "请求不是有效 UTF-8"))
        return 2
    if not text.strip():
        _print_json(_error_envelope("INVALID_ARGUMENT", "空请求"))
        return 2
    try:
        req = json.loads(text)
    except Exception:
        _print_json(_error_envelope("INVALID_ARGUMENT", "JSON 解析失败"))
        return 2
    if not isinstance(req, dict):
        _print_json(_error_envelope("INVALID_ARGUMENT", "请求必须是 JSON 对象"))
        return 2
    method = req.get("method")
    if not isinstance(method, str) or not method.strip():
        _print_json(_error_envelope("INVALID_ARGUMENT", "缺少有效的 method", req=req))
        return 2
    if "params" in req and req["params"] is not None and not isinstance(req["params"], dict):
        _print_json(_error_envelope("INVALID_ARGUMENT", "params 必须是 JSON 对象", req=req))
        return 2
    forward = dict(req)
    if forward.get("params") is None:
        forward["params"] = {}
    try:
        resp = send_request(socket_path, forward, timeout)
    except Exception as exc:
        resp = _error_envelope(
            "CONTROL_UNAVAILABLE",
            f"无法连接 secgated: {type(exc).__name__}",
            True,
            {},
            req=req,
        )
    if not isinstance(resp, dict) or "ok" not in resp:
        resp = _error_envelope(
            "CONTROL_UNAVAILABLE",
            "daemon 返回无效响应",
            True,
            {},
            req=req,
        )
    _print_json(resp)
    # Valid protocol request: exit 0 even when ok=false.
    return 0


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    socket_path = resolve_socket_path(getattr(args, "socket", None))
    timeout = resolve_timeout(getattr(args, "timeout", None))

    if args.command == "rpc":
        return _cmd_rpc(args, socket_path, timeout)

    try:
        request = _build_request(args)
    except UsageError as exc:
        _print_json(_error_envelope("INVALID_ARGUMENT", str(exc)))
        return 2
    except ValueError as exc:
        _print_json(_error_envelope("INVALID_ARGUMENT", str(exc)))
        return 2

    resp, _ = call_daemon(socket_path, request, timeout)
    _print_json(resp)
    return 0 if resp.get("ok") is True else 1


if __name__ == "__main__":
    sys.exit(main())

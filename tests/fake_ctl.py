#!/usr/bin/env python3
"""Executable fake `secgate-ctl` backend used by tests/test_mcp.py.

Usage:
    fake_ctl.py rpc

Reads ONE JSON request line from stdin:  {"method": "...", "params": {...}}
Writes ONE JSON response line to stdout:
    {"ok": true,  "result": {...}}
    {"ok": false, "error": {"code": "...", "message": "...", "retryable": false, "details": {}}}
Exit codes: 0 for any valid protocol request (even ok=false), 2 for malformed
input / wrong usage.

State lives in the JSON file named by $FAKE_CTL_STATE_FILE (defaults to a fresh
in-memory default per invocation when unset), so separate invocations behave
statefully. Behaviour is switched through the state's "mode" field:
    "ok" (default) - stateful canned responses
    "error"        - always answer with state["error"] as ok=false
    "malformed"    - print broken JSON, exit 0
    "fail"         - write to stderr, exit 3
    "hang"         - sleep state["hang_seconds"] seconds, then answer normally

Security: password and 2FA code values are never stored or echoed; links only
record has_password, and submit_2fa only records remaining attempts.
"""

import json
import os
import sys
import time

EXIT_PROTOCOL = 0
EXIT_USAGE = 2
MAX_REQUEST_BYTES = 65536


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def default_state():
    return {
        "mode": "ok",
        "state": "disconnected",
        "since": now_iso(),
        "active_link_id": None,
        "pending_challenge": None,
        "challenge_attempts": 3,
        "expected_code": "123456",
        "sms_requested": False,
        "links": {},
        "operations": {},
        "last_operation": None,
        "last_error": None,
        "events": [],
        "hang_seconds": 5,
        "error": {
            "code": "FAKE_ERROR",
            "message": "fake backend failure",
            "retryable": False,
            "details": {},
        },
    }


def state_path():
    return os.environ.get("FAKE_CTL_STATE_FILE")


def load_state():
    state = default_state()
    path = state_path()
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            data = None
        if isinstance(data, dict):
            state.update(data)
    return state


def save_state(state):
    path = state_path()
    if not path:
        return
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def ok(result):
    return {"ok": True, "result": result}


def err(code, message, retryable=False, details=None):
    return {
        "ok": False,
        "error": {
            "code": code,
            "message": message,
            "retryable": bool(retryable),
            "details": details if isinstance(details, dict) else {},
        },
    }


def link_summary(state, link):
    return {
        "id": link["id"],
        "name": link.get("name") or link["id"],
        "host": link["host"],
        "port": link["port"],
        "edition": link["edition"],
        "username": link["username"],
        "has_password": bool(link.get("has_password")),
        "created_at": link["created_at"],
        "updated_at": link["updated_at"],
        "active": state.get("active_link_id") == link["id"]
        and state.get("state") == "connected",
    }


def make_session(state):
    connected = state.get("state") == "connected"
    return {
        "state": state.get("state", "disconnected"),
        "since": state.get("since", now_iso()),
        "active_link_id": state.get("active_link_id"),
        "active_operation": None,
        "pending_challenge": state.get("pending_challenge"),
        "tunnel": {
            "tun_present": connected,
            "tun_name": "tun0",
            "virtual_ip": "10.9.0.2" if connected else "",
            "local_addr": "10.9.0.2" if connected else "",
            "mask": "255.255.255.0" if connected else "",
            "dns": "10.9.0.1" if connected else "",
            "routes_count": 2 if connected else 0,
            "routes": [],
            "send_bytes": "1024" if connected else "0",
            "recv_bytes": "2048" if connected else "0",
            "duration": "00:00:05" if connected else "",
            "status_callback": "ONLINE" if connected else None,
        },
        "client": {
            "daemon_running": True,
            "sdk_loaded": True,
            "sdk_version": "fake-1.0",
            "daemon_pid": os.getpid(),
            "gui_running": False,
        },
        "last_error": state.get("last_error"),
        "events": [],
    }


def new_operation(state, op_type, link_id, op_state, step):
    stamp = now_iso()
    op_id = "op_fake_%d" % (int(time.time() * 1000) % 10**9)
    operation = {
        "operation_id": op_id,
        "type": op_type,
        "link_id": link_id,
        "state": op_state,
        "step": step,
        "created_at": stamp,
        "updated_at": stamp,
        "error": None,
    }
    state.setdefault("operations", {})[op_id] = operation
    state["last_operation"] = operation
    return operation


# ---------------------------------------------------------------------------
# Method handlers
# ---------------------------------------------------------------------------


def handle_get_status(state, params):
    result = make_session(state)
    include_routes = bool(params.get("include_routes", False))
    if include_routes and result["state"] == "connected":
        result["tunnel"]["routes"] = [
            {"target": "10.9.0.0", "mask": "255.255.255.0", "metric": 0}
        ]
    include_events = params.get("include_events", 0)
    if isinstance(include_events, int) and include_events > 0:
        result["events"] = list(state.get("events", []))[-include_events:]
    return ok(result)


def handle_list_links(state, params):
    links = state.get("links", {})
    summaries = []
    for link_id in sorted(links):
        summaries.append(link_summary(state, links[link_id]))
    return ok(
        {
            "links": summaries,
            "active_link_id": state.get("active_link_id"),
            "active_operation": None,
        }
    )


def handle_create_link(state, params):
    host = params.get("host")
    username = params.get("username")
    if not isinstance(host, str) or not host:
        return err("INVALID_ARGUMENT", "host is required")
    if not isinstance(username, str) or not username:
        return err("INVALID_ARGUMENT", "username is required")
    link_id = params.get("id")
    if link_id is None:
        link_id = "link-" + os.urandom(4).hex()
    if not isinstance(link_id, str) or not link_id:
        return err("INVALID_ARGUMENT", "invalid id")
    links = state.setdefault("links", {})
    if link_id in links:
        return err("LINK_EXISTS", "link already exists: %s" % link_id)
    port = params.get("port", 443)
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        return err("INVALID_ARGUMENT", "invalid port")
    edition = params.get("edition", "domestic")
    if edition not in ("domestic", "international"):
        return err("INVALID_ARGUMENT", "invalid edition")
    stamp = now_iso()
    password = params.get("password")
    links[link_id] = {
        "id": link_id,
        "name": params.get("name") or link_id,
        "host": host,
        "port": port,
        "edition": edition,
        "username": username,
        "has_password": isinstance(password, str) and len(password) > 0,
        "created_at": stamp,
        "updated_at": stamp,
    }
    return ok({"link": link_summary(state, links[link_id]), "created": True})


def handle_delete_link(state, params):
    link_id = params.get("link_id")
    links = state.get("links", {})
    if link_id not in links:
        return err("LINK_NOT_FOUND", "link not found: %s" % link_id)
    force = bool(params.get("force", False))
    is_active_link = state.get("active_link_id") == link_id
    connected = is_active_link and state.get("state") == "connected"
    pending = is_active_link and state.get("state") in ("connecting", "awaiting_2fa")
    if (connected or pending) and not force:
        return err(
            "LINK_CONNECTED",
            "link is active; pass force=true to disconnect and delete",
        )
    disconnected = False
    if connected or pending:
        state["state"] = "disconnected"
        state["active_link_id"] = None
        state["pending_challenge"] = None
        disconnected = True
    del links[link_id]
    return ok({"deleted": True, "link_id": link_id, "disconnected": disconnected})


def handle_connect(state, params):
    link_id = params.get("link_id")
    links = state.get("links", {})
    if link_id not in links:
        return err("LINK_NOT_FOUND", "link not found: %s" % link_id)
    link = links[link_id]
    if state.get("state") == "connected" and state.get("active_link_id") == link_id:
        return ok(
            {
                "already_connected": True,
                "session": make_session(state),
                "operation": state.get("last_operation"),
            }
        )
    if state.get("state") == "connected" and state.get("active_link_id"):
        return err(
            "ALREADY_CONNECTED",
            "another link is already connected",
            details={"active_link_id": state["active_link_id"]},
        )
    if not link.get("has_password"):
        return err("CREDENTIAL_MISSING", "link has no stored password")
    stamp = now_iso()
    state["state"] = "connected"
    state["active_link_id"] = link_id
    state["pending_challenge"] = None
    state["last_error"] = None
    state["since"] = stamp
    operation = new_operation(state, "connect", link_id, "succeeded", "tunnel")
    return ok({"operation": operation, "session": make_session(state)})


def handle_disconnect(state, params):
    link_id = params.get("link_id")
    current = state.get("state")
    active = state.get("active_link_id")
    if current in ("connecting", "awaiting_2fa"):
        state["state"] = "disconnected"
        state["active_link_id"] = None
        state["pending_challenge"] = None
        state["since"] = now_iso()
        operation = new_operation(state, "disconnect", active, "cancelled", "logout")
        return ok(
            {
                "disconnected": True,
                "already_disconnected": False,
                "operation": operation,
                "session": make_session(state),
            }
        )
    if current != "connected":
        return ok(
            {
                "disconnected": True,
                "already_disconnected": True,
                "session": make_session(state),
                "operation": None,
            }
        )
    if link_id is not None and active is not None and link_id != active:
        return err(
            "NOT_CONNECTED",
            "a different link is active",
            details={"active_link_id": active},
        )
    state["state"] = "disconnected"
    state["active_link_id"] = None
    state["pending_challenge"] = None
    state["since"] = now_iso()
    operation = new_operation(state, "disconnect", active, "succeeded", "logout")
    return ok(
        {
            "disconnected": True,
            "already_disconnected": False,
            "operation": operation,
            "session": make_session(state),
        }
    )


def handle_submit_2fa(state, params):
    challenge = state.get("pending_challenge")
    if not challenge:
        return err("CHALLENGE_NOT_FOUND", "no pending challenge")
    if params.get("challenge_id") != challenge.get("challenge_id"):
        return err("CHALLENGE_NOT_FOUND", "unknown challenge id")
    code = params.get("code")
    if not isinstance(code, str) or not code:
        return err("INVALID_ARGUMENT", "code is required")
    if code == state.get("expected_code", "123456"):
        state["pending_challenge"] = None
        state["challenge_attempts"] = 3
        state["state"] = "connected"
        state["last_error"] = None
        state["since"] = now_iso()
        operation = new_operation(
            state, "connect", state.get("active_link_id"), "succeeded", "tunnel"
        )
        return ok({"operation": operation, "session": make_session(state)})

    attempts = int(state.get("challenge_attempts", 3)) - 1
    if attempts <= 0:
        state["pending_challenge"] = None
        state["challenge_attempts"] = 3
        state["state"] = "disconnected"
        state["active_link_id"] = None
        state["last_error"] = {
            "code": "TOO_MANY_ATTEMPTS",
            "message": "too many invalid codes",
            "retryable": False,
            "details": {},
        }
        return err("TOO_MANY_ATTEMPTS", "too many invalid codes")
    state["challenge_attempts"] = attempts
    if isinstance(challenge, dict):
        challenge["attempts_remaining"] = attempts
    return err(
        "INVALID_2FA_CODE",
        "invalid code",
        details={"attempts_remaining": attempts},
    )


def handle_request_sms_code(state, params):
    challenge = state.get("pending_challenge")
    if not challenge:
        return err("CHALLENGE_NOT_FOUND", "no pending challenge")
    if challenge.get("kind") != "sms":
        return err("INVALID_ARGUMENT", "active challenge is not SMS")
    challenge["sms_requested"] = True
    state["sms_requested"] = True
    return ok(
        {"requested": True, "challenge": challenge, "session": make_session(state)}
    )


def handle_wait_operation(state, params):
    operation_id = params.get("operation_id")
    operation = state.get("operations", {}).get(operation_id)
    if not operation:
        return err("OPERATION_NOT_FOUND", "operation not found: %s" % operation_id)
    return ok({"operation": operation, "timed_out": False})


HANDLERS = {
    "vpn.get_status": handle_get_status,
    "vpn.list_links": handle_list_links,
    "vpn.create_link": handle_create_link,
    "vpn.delete_link": handle_delete_link,
    "vpn.connect": handle_connect,
    "vpn.disconnect": handle_disconnect,
    "vpn.submit_2fa": handle_submit_2fa,
    "vpn.request_sms_code": handle_request_sms_code,
    "vpn.wait_operation": handle_wait_operation,
}


def handle_request(state, request):
    method = request.get("method")
    params = request.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return err("INVALID_ARGUMENT", "params must be an object")
    handler = HANDLERS.get(method)
    if handler is None:
        return err("INTERNAL", "unknown method: %s" % str(method)[:64])
    return handler(state, params)


def emit(response):
    sys.stdout.write(
        json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
    )
    sys.stdout.flush()


def main(argv):
    if len(argv) != 2 or argv[1] != "rpc":
        sys.stderr.write("usage: fake_ctl.py rpc\n")
        return EXIT_USAGE

    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        sys.stderr.write("request too large\n")
        return EXIT_USAGE
    try:
        text = raw.decode("utf-8").strip()
        if not text:
            raise ValueError("empty request")
        request = json.loads(text)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        sys.stderr.write("malformed JSON request\n")
        return EXIT_USAGE
    if not isinstance(request, dict) or not isinstance(request.get("method"), str):
        sys.stderr.write("request must be an object with a string method\n")
        return EXIT_USAGE

    state = load_state()
    mode = state.get("mode", "ok")

    if mode == "malformed":
        sys.stdout.write("{not-valid-json\n")
        sys.stdout.flush()
        return EXIT_PROTOCOL
    if mode == "fail":
        sys.stderr.write("fake backend failure\n")
        return 3
    if mode == "hang":
        try:
            time.sleep(float(state.get("hang_seconds", 5)))
        except (TypeError, ValueError):
            time.sleep(5)
    if mode == "error":
        error = state.get("error")
        if not isinstance(error, dict):
            error = {"code": "FAKE_ERROR", "message": "fake backend failure"}
        response = {
            "ok": False,
            "error": {
                "code": str(error.get("code") or "FAKE_ERROR"),
                "message": str(error.get("message") or ""),
                "retryable": bool(error.get("retryable", False)),
                "details": error.get("details")
                if isinstance(error.get("details"), dict)
                else {},
            },
        }
        emit(response)
        return EXIT_PROTOCOL

    response = handle_request(state, request)
    save_state(state)
    emit(response)
    return EXIT_PROTOCOL


if __name__ == "__main__":
    sys.exit(main(sys.argv))

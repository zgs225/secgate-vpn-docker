#!/usr/bin/env python3
"""Unit tests for control/secgate_mcp.py.

Uses only the Python standard library: no Docker daemon and no `mcp` package.
The MCP server is launched as a subprocess with `--docker` pointing at a tiny
python shim that records argv and execs tests/fake_ctl.py `rpc` (stateful fake
backend). One test also exercises the direct Unix-socket backend.
"""

import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MCP_SCRIPT = os.path.join(REPO_ROOT, "control", "secgate_mcp.py")
FAKE_CTL = os.path.join(REPO_ROOT, "tests", "fake_ctl.py")

DOCKER_SHIM = """#!/usr/bin/env python3
import json
import os
import sys

argv = sys.argv[1:]
log = os.environ.get("FAKE_DOCKER_ARGV_LOG")
if log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(argv) + "\\n")
try:
    index = argv.index("rpc")
except ValueError:
    sys.stderr.write("fake docker: missing rpc\\n")
    raise SystemExit(2)
ctl = os.environ["FAKE_CTL_SCRIPT"]
os.execv(sys.executable, [sys.executable, ctl] + argv[index:])
"""

EXPECTED_TOOLS = [
    "vpn_get_status",
    "vpn_list_links",
    "vpn_create_link",
    "vpn_delete_link",
    "vpn_connect_link",
    "vpn_disconnect_link",
    "vpn_submit_2fa",
    "vpn_request_sms_code",
    "vpn_wait_operation",
]


def default_state(**overrides):
    state = {
        "mode": "ok",
        "state": "disconnected",
        "active_link_id": None,
        "pending_challenge": None,
        "challenge_attempts": 3,
        "expected_code": "123456",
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
    state.update(overrides)
    return state


def make_link(link_id="link-1", has_password=True):
    return {
        "id": link_id,
        "name": "office",
        "host": "vpn.example.com",
        "port": 443,
        "edition": "domestic",
        "username": "alice",
        "has_password": has_password,
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:00:00Z",
    }


def make_challenge():
    return {
        "challenge_id": "chg_deadbeef",
        "kind": "sms",
        "prompt": "输入短信验证码",
        "phone_hint": "+86****1234",
        "expires_at": "2026-01-01T00:02:00Z",
        "attempts_remaining": 3,
        "sms_requested": False,
    }


class McpProcess:
    """Runs control/secgate_mcp.py over pipes and speaks JSON-RPC to it."""

    def __init__(self, state=None, extra_args=(), env_extra=None, docker=None):
        self.tmpdir = tempfile.mkdtemp(prefix="secgate-mcp-test-")
        self.state_path = os.path.join(self.tmpdir, "fake_state.json")
        self.argv_log = os.path.join(self.tmpdir, "docker_argv.log")
        self.write_state(state if state is not None else default_state())

        shim = os.path.join(self.tmpdir, "docker-shim")
        with open(shim, "w", encoding="utf-8") as handle:
            handle.write(DOCKER_SHIM)
        os.chmod(shim, 0o755)

        env = dict(os.environ)
        env.update(
            {
                "FAKE_CTL_SCRIPT": FAKE_CTL,
                "FAKE_CTL_STATE_FILE": self.state_path,
                "FAKE_DOCKER_ARGV_LOG": self.argv_log,
                "PYTHONUNBUFFERED": "1",
            }
        )
        if env_extra:
            env.update(env_extra)

        command = [
            sys.executable,
            MCP_SCRIPT,
            "--docker",
            docker if docker is not None else shim,
            "--container",
            "secgate-test",
            "--ctl-path",
            "/usr/local/bin/secgate-ctl",
            "--timeout",
            "5",
        ] + list(extra_args)
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env=env,
        )
        self._out_buf = b""
        self._next_id = 1
        self.transcript = []
        self.remaining = b""
        self.stderr = b""
        self._stopped = False

    def write_state(self, state):
        with open(self.state_path, "w", encoding="utf-8") as handle:
            json.dump(state, handle, ensure_ascii=False)

    def send_raw(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send(self, message):
        self.send_raw(json.dumps(message, ensure_ascii=False) + "\n")

    def notify(self, method, params=None):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)

    def request(self, method, params=None, timeout=10.0):
        request_id = self._next_id
        self._next_id += 1
        message = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        line = self._read_line(timeout)
        self.transcript.append(line)
        response = json.loads(line)
        assert response.get("jsonrpc") == "2.0", response
        assert response.get("id") == request_id, (request_id, response)
        return response

    def _read_line(self, timeout):
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout
        while b"\n" not in self._out_buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("no response line within %.1fs" % timeout)
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise TimeoutError("no response line within %.1fs" % timeout)
            chunk = os.read(fd, 65536)
            if not chunk:
                raise EOFError("server closed stdout, buffered=%r" % self._out_buf)
            self._out_buf += chunk
        line, _, self._out_buf = self._out_buf.partition(b"\n")
        return line.decode("utf-8")

    def assert_silent(self, timeout=0.4):
        fd = self.proc.stdout.fileno()
        ready, _, _ = select.select([fd], [], [], timeout)
        if ready:
            extra = os.read(fd, 65536)
            raise AssertionError(
                "unexpected server output: %r" % (self._out_buf + extra)
            )

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        try:
            self.stderr = self.proc.stderr.read() or b""
        except OSError:
            self.stderr = b""
        try:
            tail = self.proc.stdout.read() or b""
        except OSError:
            tail = b""
        self.remaining = self._out_buf + tail
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                stream.close()
            except OSError:
                pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)


class FakeUnixControlSocket(threading.Thread):
    """Minimal control.sock stand-in for exercising the --socket backend."""

    def __init__(self, path, responder):
        super().__init__(daemon=True)
        self.path = path
        self.responder = responder
        self.requests = []
        self._stop_event = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(path)
        self._sock.listen(8)
        self._sock.settimeout(0.2)

    def run(self):
        while not self._stop_event.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2)
                data = b""
                while b"\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                text = data.decode("utf-8", "replace").strip()
                if not text:
                    continue
                try:
                    request = json.loads(text)
                except json.JSONDecodeError:
                    response = {
                        "ok": False,
                        "error": {
                            "code": "INVALID_ARGUMENT",
                            "message": "bad json",
                            "retryable": False,
                            "details": {},
                        },
                    }
                else:
                    self.requests.append(request)
                    response = self.responder(request)
                conn.sendall(
                    (json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8")
                )

    def close(self):
        self._stop_event.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self.join(timeout=2)


class McpTestCase(unittest.TestCase):
    def start_server(self, **kwargs):
        server = McpProcess(**kwargs)
        self.addCleanup(server.stop)
        return server

    def tool_call(self, server, name, arguments=None):
        params = {"name": name}
        if arguments is not None:
            params["arguments"] = arguments
        return server.request("tools/call", params)

    # -- protocol basics ---------------------------------------------------

    def test_initialize_protocol_version_echo_and_fallback(self):
        server = self.start_server()
        response = server.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "unittest", "version": "1.0"},
            },
        )
        result = response["result"]
        self.assertEqual(result["protocolVersion"], "2025-06-18")
        self.assertEqual(
            result["serverInfo"], {"name": "secgate-vpn", "version": "0.1.0"}
        )
        self.assertEqual(
            result["capabilities"],
            {
                "tools": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
            },
        )

        fallback = server.request("initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(fallback["result"]["protocolVersion"], "2025-11-25")

        missing = server.request("initialize", {})
        self.assertEqual(missing["result"]["protocolVersion"], "2025-11-25")

    def test_ping_and_stdout_only_protocol_json(self):
        server = self.start_server()
        server.request("initialize", {"protocolVersion": "2025-11-25"})
        server.notify("notifications/initialized")
        self.assertEqual(server.request("ping", {})["result"], {})
        server.request("tools/list", {})
        server.request("tools/call", {"name": "vpn_get_status", "arguments": {}})
        expected_responses = 4

        server.stop()
        lines = list(server.transcript)
        tail = [
            line
            for line in server.remaining.decode("utf-8").splitlines()
            if line.strip()
        ]
        # No unsolicited/extra bytes on stdout.
        self.assertEqual(tail, [])
        self.assertEqual(len(lines), expected_responses)
        for line in lines:
            parsed = json.loads(line)
            self.assertIsInstance(parsed, dict)
            self.assertEqual(parsed["jsonrpc"], "2.0")
            self.assertIn("id", parsed)
            self.assertTrue("result" in parsed or "error" in parsed)
        stderr_text = server.stderr.decode("utf-8", "replace")
        self.assertNotIn('"jsonrpc"', stderr_text)
        self.assertIn("secgate-mcp", stderr_text)

    def test_unknown_method_returns_32601(self):
        server = self.start_server()
        response = server.request("nonexistent/method", {})
        self.assertEqual(response["error"]["code"], -32601)
        self.assertNotIn("result", response)

    def test_unknown_tool_returns_32602(self):
        server = self.start_server()
        response = self.tool_call(server, "vpn_does_not_exist", {})
        self.assertEqual(response["error"]["code"], -32602)

    def test_notifications_never_get_a_response(self):
        server = self.start_server()
        server.notify("notifications/initialized")
        server.assert_silent(0.3)
        server.notify("notifications/cancelled", {"requestId": 1})
        server.assert_silent(0.3)
        server.notify("unknown/notification", {"password": "never-logged"})
        server.assert_silent(0.3)
        self.assertEqual(server.request("ping", {})["result"], {})

    def test_invalid_json_returns_32700_and_server_continues(self):
        server = self.start_server()
        server.send_raw('{"jsonrpc": "2.0",\n')
        line = server._read_line(5.0)
        parsed = json.loads(line)
        self.assertEqual(parsed["error"]["code"], -32700)
        self.assertIsNone(parsed["id"])
        self.assertEqual(parsed["jsonrpc"], "2.0")
        self.assertEqual(server.request("ping", {})["result"], {})

    # -- tools -------------------------------------------------------------

    def test_tools_list_has_nine_tools_and_key_schema_constraints(self):
        server = self.start_server()
        tools = server.request("tools/list", {})["result"]["tools"]
        self.assertEqual(len(tools), 9)
        self.assertEqual([tool["name"] for tool in tools], EXPECTED_TOOLS)
        by_name = {tool["name"]: tool for tool in tools}

        for name, tool in by_name.items():
            schema = tool["inputSchema"]
            self.assertEqual(schema["type"], "object", name)
            self.assertIs(schema["additionalProperties"], False, name)
            self.assertIsInstance(schema["properties"], dict, name)
            self.assertIsInstance(schema.get("required"), list, name)
            self.assertTrue(tool["description"])

        status = by_name["vpn_get_status"]["inputSchema"]
        self.assertEqual(status["properties"]["include_routes"]["type"], "boolean")
        self.assertEqual(status["properties"]["include_events"]["type"], "integer")
        self.assertEqual(status["properties"]["include_events"]["minimum"], 0)
        self.assertEqual(status["properties"]["include_events"]["maximum"], 100)
        self.assertEqual(status["required"], [])

        self.assertEqual(by_name["vpn_list_links"]["inputSchema"]["properties"], {})
        self.assertEqual(by_name["vpn_list_links"]["inputSchema"]["required"], [])

        create = by_name["vpn_create_link"]["inputSchema"]
        self.assertEqual(sorted(create["required"]), ["host", "username"])
        create_props = create["properties"]
        self.assertEqual(sorted(create_props), [
            "edition", "host", "id", "idempotency_key", "name", "password", "port", "username",
        ])
        self.assertEqual(create_props["edition"]["enum"], ["domestic", "international"])
        self.assertEqual(create_props["port"]["minimum"], 1)
        self.assertEqual(create_props["port"]["maximum"], 65535)
        self.assertEqual(create_props["id"]["pattern"], "^[a-z0-9][a-z0-9_-]{0,31}$")
        self.assertEqual(create_props["host"]["maxLength"], 253)
        # Descriptions warn that secrets may enter the transcript.
        self.assertIn("transcript", by_name["vpn_create_link"]["description"])
        self.assertIn("transcript", by_name["vpn_submit_2fa"]["description"])

        delete = by_name["vpn_delete_link"]["inputSchema"]
        self.assertEqual(delete["required"], ["link_id"])
        self.assertEqual(delete["properties"]["force"]["type"], "boolean")

        connect = by_name["vpn_connect_link"]["inputSchema"]
        self.assertEqual(connect["required"], ["link_id"])
        self.assertEqual(connect["properties"]["wait_seconds"]["minimum"], 0)
        self.assertEqual(connect["properties"]["wait_seconds"]["maximum"], 20)

        disconnect = by_name["vpn_disconnect_link"]["inputSchema"]
        self.assertEqual(disconnect["required"], [])
        self.assertEqual(disconnect["properties"]["wait_seconds"]["maximum"], 20)

        submit = by_name["vpn_submit_2fa"]["inputSchema"]
        self.assertEqual(sorted(submit["required"]), ["challenge_id", "code"])
        self.assertEqual(submit["properties"]["wait_seconds"]["maximum"], 20)

        sms = by_name["vpn_request_sms_code"]["inputSchema"]
        self.assertEqual(sms["required"], [])
        self.assertIn("challenge_id", sms["properties"])

        wait = by_name["vpn_wait_operation"]["inputSchema"]
        self.assertEqual(wait["required"], ["operation_id"])
        self.assertEqual(wait["properties"]["timeout_seconds"]["minimum"], 0)
        self.assertEqual(wait["properties"]["timeout_seconds"]["maximum"], 50)
        self.assertEqual(wait["properties"]["timeout_seconds"]["default"], 30)

    def test_tools_call_full_link_lifecycle(self):
        server = self.start_server()

        created = self.tool_call(
            server,
            "vpn_create_link",
            {
                "name": "office",
                "host": "vpn.example.com",
                "username": "alice",
                "password": "not-returned-password",
            },
        )["result"]
        self.assertNotIn("isError", created)
        structured = created["structuredContent"]
        self.assertEqual(
            json.loads(created["content"][0]["text"]), structured
        )
        self.assertEqual(created["content"][0]["type"], "text")
        link = structured["link"]
        link_id = link["id"]
        self.assertRegex(link_id, r"^link-[0-9a-f]{8}$")
        self.assertTrue(link["has_password"])
        self.assertNotIn("password", link)
        self.assertNotIn("not-returned-password", created["content"][0]["text"])

        listed = self.tool_call(server, "vpn_list_links", {})["result"]
        self.assertNotIn("isError", listed)
        links = listed["structuredContent"]["links"]
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["id"], link_id)
        self.assertEqual(links[0]["host"], "vpn.example.com")
        self.assertTrue(links[0]["has_password"])

        connected = self.tool_call(
            server, "vpn_connect_link", {"link_id": link_id, "wait_seconds": 5}
        )["result"]
        self.assertNotIn("isError", connected)
        self.assertEqual(
            connected["structuredContent"]["session"]["state"], "connected"
        )
        self.assertEqual(
            connected["structuredContent"]["operation"]["state"], "succeeded"
        )

        status = self.tool_call(
            server, "vpn_get_status", {"include_routes": True, "include_events": 5}
        )["result"]["structuredContent"]
        self.assertEqual(status["state"], "connected")
        self.assertEqual(status["active_link_id"], link_id)
        self.assertTrue(status["tunnel"]["tun_present"])
        self.assertEqual(len(status["tunnel"]["routes"]), 1)
        self.assertEqual(status["events"], [])

        disconnect = self.tool_call(
            server, "vpn_disconnect_link", {"link_id": link_id}
        )["result"]
        self.assertNotIn("isError", disconnect)
        self.assertFalse(disconnect["structuredContent"]["already_disconnected"])
        self.assertEqual(
            disconnect["structuredContent"]["session"]["state"], "disconnected"
        )

        again = self.tool_call(server, "vpn_disconnect_link", {})["result"]
        self.assertTrue(again["structuredContent"]["already_disconnected"])

        # Reconnect, then verify delete requires force while connected.
        self.assertNotIn(
            "isError",
            self.tool_call(server, "vpn_connect_link", {"link_id": link_id})["result"],
        )
        refused = self.tool_call(
            server, "vpn_delete_link", {"link_id": link_id}
        )["result"]
        self.assertTrue(refused["isError"])
        self.assertEqual(refused["structuredContent"]["error"]["code"], "LINK_CONNECTED")

        deleted = self.tool_call(
            server, "vpn_delete_link", {"link_id": link_id, "force": True}
        )["result"]
        self.assertNotIn("isError", deleted)
        self.assertTrue(deleted["structuredContent"]["deleted"])
        self.assertTrue(deleted["structuredContent"]["disconnected"])

        final_status = self.tool_call(server, "vpn_get_status", {})["result"]
        self.assertEqual(
            final_status["structuredContent"]["state"], "disconnected"
        )
        self.assertEqual(
            self.tool_call(server, "vpn_list_links", {})["result"][
                "structuredContent"
            ]["links"],
            [],
        )

    def test_tools_call_backend_error_is_iserror_with_structured_error(self):
        server = self.start_server()
        result = self.tool_call(
            server, "vpn_delete_link", {"link_id": "link-missing"}
        )["result"]
        self.assertIs(result["isError"], True)
        error = result["structuredContent"]["error"]
        self.assertEqual(error["code"], "LINK_NOT_FOUND")
        self.assertEqual(
            set(error), {"code", "message", "retryable", "details"}
        )
        self.assertEqual(
            json.loads(result["content"][0]["text"]), {"error": error}
        )
        self.assertEqual(result["content"][0]["type"], "text")

    def test_tools_call_invalid_arguments_return_invalid_argument_iserror(self):
        server = self.start_server()
        cases = [
            ("vpn_create_link", {}),  # missing required host/username
            (
                "vpn_create_link",
                {"host": "vpn.example.com", "username": "alice", "port": 0},
            ),
            (
                "vpn_create_link",
                {"host": "bad host", "username": "alice"},
            ),
            (
                "vpn_create_link",
                {"host": "vpn.example.com", "username": "alice", "oops": 1},
            ),
            (
                "vpn_connect_link",
                {"link_id": "link-1", "wait_seconds": 21},
            ),
            ("vpn_submit_2fa", {"challenge_id": "chg_1"}),
            (
                "vpn_create_link",
                {
                    "host": "vpn.example.com",
                    "username": "alice",
                    "port": True,
                },
            ),
        ]
        for name, arguments in cases:
            with self.subTest(name=name, arguments=arguments):
                response = self.tool_call(server, name, arguments)
                self.assertNotIn("error", response)  # JSON-RPC level ok
                result = response["result"]
                self.assertTrue(result["isError"])
                self.assertEqual(
                    result["structuredContent"]["error"]["code"],
                    "INVALID_ARGUMENT",
                )

        # Non-object `arguments` also yields an INVALID_ARGUMENT isError result.
        response = server.request(
            "tools/call", {"name": "vpn_list_links", "arguments": [1, 2]}
        )
        self.assertTrue(response["result"]["isError"])
        self.assertEqual(
            response["result"]["structuredContent"]["error"]["code"],
            "INVALID_ARGUMENT",
        )

        # Errors must not echo the provided values (here: a password-like arg).
        secret = "Value-In-Invalid-Args-123"
        response = self.tool_call(
            server,
            "vpn_create_link",
            {"host": "vpn.example.com", "username": "alice", "name": secret, "oops": 1},
        )
        self.assertNotIn(secret, json.dumps(response))

    def test_tools_call_submit_2fa_flow_and_wait_operation(self):
        state = default_state(
            state="awaiting_2fa",
            active_link_id="link-1",
            pending_challenge=make_challenge(),
            links={"link-1": make_link()},
            challenge_attempts=3,
        )
        server = self.start_server(state=state)

        sms = self.tool_call(
            server, "vpn_request_sms_code", {"challenge_id": "chg_deadbeef"}
        )["result"]
        self.assertNotIn("isError", sms)
        self.assertTrue(sms["structuredContent"]["requested"])
        self.assertEqual(
            sms["structuredContent"]["challenge"]["challenge_id"], "chg_deadbeef"
        )

        wrong = self.tool_call(
            server,
            "vpn_submit_2fa",
            {"challenge_id": "chg_deadbeef", "code": "000000"},
        )["result"]
        self.assertTrue(wrong["isError"])
        error = wrong["structuredContent"]["error"]
        self.assertEqual(error["code"], "INVALID_2FA_CODE")
        self.assertEqual(error["details"]["attempts_remaining"], 2)

        right = self.tool_call(
            server,
            "vpn_submit_2fa",
            {"challenge_id": "chg_deadbeef", "code": "123456"},
        )["result"]
        self.assertNotIn("isError", right)
        session = right["structuredContent"]["session"]
        self.assertEqual(session["state"], "connected")
        operation_id = right["structuredContent"]["operation"]["operation_id"]

        waited = self.tool_call(
            server,
            "vpn_wait_operation",
            {"operation_id": operation_id, "timeout_seconds": 10},
        )["result"]
        self.assertNotIn("isError", waited)
        self.assertEqual(
            waited["structuredContent"]["operation"]["operation_id"], operation_id
        )
        self.assertFalse(waited["structuredContent"]["timed_out"])

        missing = self.tool_call(
            server, "vpn_wait_operation", {"operation_id": "op_unknown"}
        )["result"]
        self.assertTrue(missing["isError"])
        self.assertEqual(
            missing["structuredContent"]["error"]["code"], "OPERATION_NOT_FOUND"
        )

    # -- resources ---------------------------------------------------------

    def test_resources_list_and_read(self):
        server = self.start_server()
        resources = server.request("resources/list", {})["result"]["resources"]
        self.assertEqual(
            [resource["uri"] for resource in resources],
            ["secgate://status", "secgate://links"],
        )
        for resource in resources:
            self.assertEqual(resource["mimeType"], "application/json")
            self.assertTrue(resource["name"])

        status = server.request(
            "resources/read", {"uri": "secgate://status"}
        )["result"]["contents"]
        self.assertEqual(len(status), 1)
        self.assertEqual(status[0]["uri"], "secgate://status")
        self.assertEqual(status[0]["mimeType"], "application/json")
        status_payload = json.loads(status[0]["text"])
        self.assertEqual(status_payload["state"], "disconnected")

        links = server.request(
            "resources/read", {"uri": "secgate://links"}
        )["result"]["contents"][0]
        self.assertEqual(links["uri"], "secgate://links")
        self.assertEqual(json.loads(links["text"])["links"], [])

        unknown = server.request("resources/read", {"uri": "secgate://unknown"})
        self.assertEqual(unknown["error"]["code"], -32602)

    # -- backend failure modes --------------------------------------------

    def test_backend_failures_map_to_control_unavailable(self):
        server = self.start_server()

        # Non-zero backend exit -> CONTROL_UNAVAILABLE.
        server.write_state(default_state(mode="fail"))
        result = self.tool_call(server, "vpn_get_status", {})["result"]
        self.assertTrue(result["isError"])
        error = result["structuredContent"]["error"]
        self.assertEqual(error["code"], "CONTROL_UNAVAILABLE")
        self.assertTrue(error["retryable"])
        self.assertEqual(
            json.loads(result["content"][0]["text"]), {"error": error}
        )

        # Malformed backend stdout -> CONTROL_UNAVAILABLE.
        server.write_state(default_state(mode="malformed"))
        result = self.tool_call(server, "vpn_list_links", {})["result"]
        self.assertEqual(
            result["structuredContent"]["error"]["code"], "CONTROL_UNAVAILABLE"
        )

        # Well-formed ok=false passes through as isError with its own code.
        server.write_state(default_state(mode="error"))
        result = self.tool_call(server, "vpn_list_links", {})["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(
            result["structuredContent"]["error"]["code"], "FAKE_ERROR"
        )

        # Server recovers once the backend works again.
        server.write_state(default_state())
        result = self.tool_call(server, "vpn_list_links", {})["result"]
        self.assertNotIn("isError", result)

    def test_missing_docker_executable_maps_to_control_unavailable(self):
        server = self.start_server(docker="/nonexistent/secgate-docker-binary")
        result = self.tool_call(server, "vpn_get_status", {})["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(
            result["structuredContent"]["error"]["code"], "CONTROL_UNAVAILABLE"
        )

    def test_backend_timeout_maps_to_control_unavailable(self):
        server = self.start_server(extra_args=["--timeout", "0.5"])
        server.write_state(default_state(mode="hang", hang_seconds=5))
        started = time.monotonic()
        result = self.tool_call(server, "vpn_get_status", {})["result"]
        elapsed = time.monotonic() - started
        self.assertTrue(result["isError"])
        self.assertEqual(
            result["structuredContent"]["error"]["code"], "CONTROL_UNAVAILABLE"
        )
        self.assertGreaterEqual(elapsed, 0.3)
        self.assertLess(elapsed, 4.0)

        # Server stays usable after a timeout.
        server.write_state(default_state())
        self.assertNotIn(
            "isError", self.tool_call(server, "vpn_get_status", {})["result"]
        )

    # -- transports / command construction --------------------------------

    def test_docker_command_argv_shape(self):
        server = self.start_server()
        server.request("tools/call", {"name": "vpn_get_status", "arguments": {}})
        with open(server.argv_log, "r", encoding="utf-8") as handle:
            invocations = [json.loads(line) for line in handle if line.strip()]
        self.assertEqual(len(invocations), 1)
        self.assertEqual(
            invocations[0],
            ["exec", "-i", "secgate-test", "/usr/local/bin/secgate-ctl", "rpc"],
        )

    def test_socket_backend_success_and_error(self):
        sockdir = tempfile.mkdtemp(prefix="secgate-mcp-sock-")
        self.addCleanup(shutil.rmtree, sockdir, True)
        path = os.path.join(sockdir, "control.sock")

        def responder(request):
            if request["method"] == "vpn.list_links":
                return {
                    "ok": False,
                    "error": {
                        "code": "LINK_NOT_FOUND",
                        "message": "nope",
                        "retryable": False,
                        "details": {},
                    },
                }
            return {"ok": True, "result": {"state": "connected", "active_link_id": "link-abc"}}

        backend = FakeUnixControlSocket(path, responder)
        self.addCleanup(backend.close)
        backend.start()

        server = self.start_server(extra_args=["--socket", path])
        result = self.tool_call(
            server, "vpn_get_status", {"include_routes": True}
        )["result"]
        self.assertNotIn("isError", result)
        self.assertEqual(result["structuredContent"]["state"], "connected")
        self.assertEqual(
            backend.requests[0],
            {"method": "vpn.get_status", "params": {"include_routes": True}},
        )

        error_result = self.tool_call(server, "vpn_list_links", {})["result"]
        self.assertTrue(error_result["isError"])
        self.assertEqual(
            error_result["structuredContent"]["error"]["code"], "LINK_NOT_FOUND"
        )

        missing_path = os.path.join(sockdir, "missing.sock")
        missing = self.start_server(extra_args=["--socket", missing_path])
        failed = self.tool_call(missing, "vpn_get_status", {})["result"]
        self.assertEqual(
            failed["structuredContent"]["error"]["code"], "CONTROL_UNAVAILABLE"
        )

    # -- secrets / config --------------------------------------------------

    def test_secrets_never_appear_in_stderr_stdout_or_state(self):
        password = "Sup3r-Secret-Passw0rd!"
        code = "A1B2C3"
        server = self.start_server()

        create = self.tool_call(
            server,
            "vpn_create_link",
            {
                "id": "link-sec",
                "host": "vpn.example.com",
                "username": "alice",
                "password": password,
            },
        )["result"]
        self.assertNotIn("isError", create)
        self.assertNotIn("password", create["structuredContent"]["link"])

        self.tool_call(server, "vpn_list_links", {})
        self.tool_call(server, "vpn_get_status", {})
        submit = self.tool_call(
            server,
            "vpn_submit_2fa",
            {"challenge_id": "chg_00000000", "code": code},
        )["result"]
        self.assertTrue(submit["isError"])
        server.notify("notifications/initialized")

        with open(server.state_path, "r", encoding="utf-8") as handle:
            state_text = handle.read()
        self.assertNotIn(password, state_text)
        self.assertNotIn(code, state_text)

        server.stop()
        stderr_text = server.stderr.decode("utf-8", "replace")
        stdout_text = "\n".join(server.transcript) + server.remaining.decode(
            "utf-8", "replace"
        )
        self.assertIn("secgate-mcp", stderr_text)  # logging actually happened
        self.assertNotIn(password, stderr_text)
        self.assertNotIn(code, stderr_text)
        self.assertNotIn(password, stdout_text)
        self.assertNotIn(code, stdout_text)

    def test_invalid_backend_configuration_exits_2_without_stdout(self):
        bad_cases = [
            ["--container", "bad name; rm -rf /"],
            ["--container", "-leading-dash"],
            ["--ctl-path", "/usr/local/bin/secgate-ctl;id"],
            ["--ctl-path", "/usr/local/bin/secgate ctl"],
            ["--ssh-host", "host with space"],
            ["--docker", "/bin/sh -c"],
            ["--socket", "relative.sock"],
        ]
        for args in bad_cases:
            with self.subTest(args=args):
                completed = subprocess.run(
                    [sys.executable, MCP_SCRIPT] + args,
                    input=b"",
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=10,
                )
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertEqual(completed.stdout, b"")


if __name__ == "__main__":
    unittest.main()

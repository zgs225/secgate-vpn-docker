#!/usr/bin/env python3
"""Unit tests for secgate control plane core (stdlib unittest only)."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from control import secgate_sdk  # noqa: E402
from control.secgated import DaemonLockError, SecgateDaemon  # noqa: E402
from tests.fake_sdk import FakeSdk  # noqa: E402

CTL_PATH = os.path.join(REPO_ROOT, "control", "secgate_ctl.py")


def read_text(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


class DaemonTestBase(unittest.TestCase):
    ttl = 120
    max_attempts = 3

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="secgate-core-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.fake = FakeSdk()
        self.sock = os.path.join(self.tmp, "secgate", "control.sock")
        self.daemon = SecgateDaemon(
            runtime_dir=self.tmp,
            socket_path=self.sock,
            sdk_factory=lambda: self.fake,
            ttl=self.ttl,
            max_attempts=self.max_attempts,
            tunnel_wait_seconds=0.05,
            tun_gone_wait_seconds=0.05,
            sweep_interval=0.05,
        )
        self.daemon.start()
        self.addCleanup(self._stop_daemon)

    def _stop_daemon(self):
        try:
            self.daemon.stop()
        except Exception:
            pass

    def rpc(self, method, params=None):
        return self.daemon.dispatch({"method": method, "params": params if params is not None else {}})

    def ok(self, method, params=None):
        resp = self.rpc(method, params)
        self.assertIs(resp.get("ok"), True, f"expected ok, got {resp}")
        return resp["result"]

    def err(self, method, params=None):
        resp = self.rpc(method, params)
        self.assertIs(resp.get("ok"), False, f"expected error, got {resp}")
        return resp["error"]

    def make_link(self, link_id="office", password="S3cretPass!42", **overrides):
        params = {
            "id": link_id,
            "name": "Office VPN",
            "host": "vpn.example.com",
            "port": 443,
            "edition": "domestic",
            "username": "alice",
        }
        if password is not None:
            params["password"] = password
        params.update(overrides)
        return self.ok("vpn.create_link", params)


class LinkCrudValidationTests(DaemonTestBase):
    def test_initial_status_and_tunnel_shape(self):
        status = self.ok("vpn.get_status", {"include_routes": False, "include_events": 10})
        self.assertEqual(status["state"], "disconnected")
        self.assertIsNone(status["active_link_id"])
        self.assertIsNone(status["active_operation"])
        self.assertIsNone(status["pending_challenge"])
        self.assertIsNone(status["last_error"])
        self.assertTrue(status["since"].endswith("Z"))
        tunnel = status["tunnel"]
        self.assertEqual(tunnel["tun_name"], "tun0")
        self.assertFalse(tunnel["tun_present"])
        self.assertNotIn("routes", tunnel)
        self.assertIsNone(tunnel["status_callback"])
        self.assertTrue(status["client"]["daemon_running"])
        self.assertTrue(status["client"]["sdk_loaded"])
        self.assertEqual(status["client"]["sdk_version"], "fake-1.0")
        self.assertEqual(status["client"]["daemon_pid"], os.getpid())
        self.assertIn("events", status)

        with_routes = self.ok("vpn.get_status", {"include_routes": True})
        self.assertEqual(len(with_routes["tunnel"]["routes"]), 2)
        self.assertEqual(with_routes["tunnel"]["routes_count"], 2)
        self.assertEqual(with_routes["tunnel"]["routes"][0]["target"], "10.0.0.0")
        self.assertEqual(with_routes["tunnel"]["routes"][0]["metric"], 1)
        no_events = self.ok("vpn.get_status", {})
        self.assertNotIn("events", no_events)
        self.assertNotIn("routes", no_events["tunnel"])

    def test_create_list_delete_permissions_and_redaction(self):
        secret = "S3cretPass!42"
        result = self.ok(
            "vpn.create_link",
            {
                "host": "vpn.example.com",
                "username": "alice",
                "password": secret,
                "edition": "international",
            },
        )
        link = result["link"]
        self.assertTrue(result["created"])
        self.assertRegex(link["id"], r"^link-[0-9a-f]{8}$")
        self.assertTrue(link["has_password"])
        self.assertFalse(link["active"])
        self.assertEqual(link["edition"], "international")
        self.assertNotIn("password", link)
        self.assertNotIn(secret, json.dumps(result))

        listed = self.ok("vpn.list_links", {})
        self.assertEqual(len(listed["links"]), 1)
        self.assertEqual(listed["links"][0]["id"], link["id"])
        self.assertNotIn(secret, json.dumps(listed))

        status = self.ok("vpn.get_status", {"include_events": 20})
        self.assertNotIn(secret, json.dumps(status))
        for ev in status["events"]:
            self.assertNotIn(secret, json.dumps(ev))

        # File permissions and secret placement.
        ctrl_dir = os.path.join(self.tmp, "secgate")
        self.assertEqual(stat.S_IMODE(os.stat(ctrl_dir).st_mode), 0o700)
        for name in ("links.json", "secrets.json", "state.json"):
            path = os.path.join(ctrl_dir, name)
            self.assertTrue(os.path.exists(path), path)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600, path)
        self.assertEqual(stat.S_IMODE(os.stat(self.sock).st_mode), 0o600)

        links_text = read_text(os.path.join(ctrl_dir, "links.json"))
        secrets_text = read_text(os.path.join(ctrl_dir, "secrets.json"))
        state_text = read_text(os.path.join(ctrl_dir, "state.json"))
        self.assertNotIn(secret, links_text)
        self.assertNotIn(secret, state_text)
        self.assertIn(secret, secrets_text)
        self.assertNotIn("password", json.loads(links_text))

        # Delete with idempotency replay.
        deleted = self.ok(
            "vpn.delete_link", {"link_id": link["id"], "idempotency_key": "del-1"}
        )
        self.assertEqual(deleted, {"deleted": True, "link_id": link["id"], "disconnected": False})
        replay = self.ok(
            "vpn.delete_link", {"link_id": link["id"], "idempotency_key": "del-1"}
        )
        self.assertEqual(replay, deleted)
        self.err("vpn.delete_link", {"link_id": link["id"]})
        self.assertEqual(json.loads(read_text(os.path.join(ctrl_dir, "secrets.json"))), {})
        self.assertEqual(self.ok("vpn.list_links", {})["links"], [])

    def test_create_duplicate_idempotency_and_validation(self):
        base = {
            "id": "idem-link",
            "name": "Idem",
            "host": "vpn.example.com",
            "port": 8443,
            "edition": "domestic",
            "username": "alice",
            "password": "pw",
        }
        first = self.ok("vpn.create_link", {**base, "idempotency_key": "create-1"})
        second = self.ok("vpn.create_link", {**base, "idempotency_key": "create-1"})
        self.assertEqual(first, second)
        self.assertIs(self.err("vpn.create_link", base)["code"], "LINK_EXISTS")
        self.assertIs(
            self.err("vpn.create_link", {**base, "host": "other.example.com", "idempotency_key": "create-1"})["code"],
            "INVALID_ARGUMENT",
        )
        self.assertIs(
            self.err("vpn.create_link", {**base, "idempotency_key": "create-1", "force": True})["code"],
            "INVALID_ARGUMENT",
        )
        auto_params = {
            "host": "auto.example.com",
            "username": "carol",
            "password": "auto-pw",
            "idempotency_key": "auto-create-1",
        }
        auto_first = self.ok("vpn.create_link", auto_params)
        auto_second = self.ok("vpn.create_link", auto_params)
        self.assertEqual(auto_first, auto_second)
        self.assertRegex(auto_first["link"]["id"], r"^link-[0-9a-f]{8}$")

        bad_cases = [
            {"host": "", "username": "u"},
            {"host": "-bad", "username": "u"},
            {"host": "bad host", "username": "u"},
            {"host": "bad;host", "username": "u"},
            {"host": "a" * 254, "username": "u"},
            {"host": "h", "username": ""},
            {"host": "h", "username": "u\n"},
            {"host": "h", "username": "u" * 129},
            {"host": "h", "username": "u", "port": 0},
            {"host": "h", "username": "u", "port": 65536},
            {"host": "h", "username": "u", "port": True},
            {"host": "h", "username": "u", "edition": "global"},
            {"host": "h", "username": "u", "id": "Bad_ID"},
            {"host": "h", "username": "u", "id": "-bad"},
            {"host": "h", "username": "u", "id": "a" * 33},
            {"host": "h", "username": "u", "password": "x" * 257},
            {"host": "h", "username": "u", "password": "bad\npassword"},
            {"host": "h", "username": "u", "password": 123},
            {"host": "h", "username": "u", "name": "bad\nname"},
            {"host": "h", "username": "u", "unknown": 1},
            {"username": "u"},
            {"host": "h"},
        ]
        for params in bad_cases:
            with self.subTest(params=params):
                self.assertIs(self.err("vpn.create_link", params)["code"], "INVALID_ARGUMENT")

        # Missing / wrong-typed params envelope.
        self.assertIs(self.rpc("vpn.get_status", {"include_routes": "yes"})["error"]["code"], "INVALID_ARGUMENT")
        self.assertIs(self.rpc("vpn.get_status", {"include_events": -1})["error"]["code"], "INVALID_ARGUMENT")
        bad_req = self.daemon.dispatch({"method": "vpn.list_links", "params": []})
        self.assertIs(bad_req["ok"], False)
        self.assertIs(bad_req["error"]["code"], "INVALID_ARGUMENT")
        bad_method = self.daemon.dispatch({"method": "vpn.missing", "params": {}})
        self.assertIs(bad_method["ok"], False)
        self.assertIs(bad_method["error"]["code"], "INVALID_ARGUMENT")

    def test_single_instance_lock(self):
        with self.assertRaises(DaemonLockError):
            SecgateDaemon(
                runtime_dir=self.tmp,
                socket_path=self.sock,
                sdk_factory=lambda: FakeSdk(),
            )


class ConnectDisconnectTests(DaemonTestBase):
    def test_connect_success_disconnect_idempotent_conflicts(self):
        self.make_link("office", password="pw-office")
        self.make_link("other", password="pw-other", host="other.example.com")

        connected = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        op = connected["operation"]
        self.assertEqual(op["type"], "connect")
        self.assertEqual(op["link_id"], "office")
        self.assertEqual(op["state"], "succeeded")
        self.assertEqual(op["step"], "tunnel")
        session = connected["session"]
        self.assertEqual(session["state"], "connected")
        self.assertEqual(session["active_link_id"], "office")
        self.assertIsNone(session["pending_challenge"])
        self.assertIsNone(session["last_error"])
        tunnel = session["tunnel"]
        self.assertEqual(tunnel["virtual_ip"], "10.88.0.5")
        self.assertEqual(tunnel["local_addr"], "10.88.0.2")
        self.assertEqual(tunnel["mask"], "255.255.255.0")
        self.assertEqual(tunnel["dns"], "10.88.0.1")
        self.assertEqual(tunnel["send_bytes"], "1234")
        self.assertEqual(tunnel["recv_bytes"], "5678")
        self.assertEqual(tunnel["duration"], "42s")
        self.assertEqual(tunnel["status_callback"], "ONLINE")
        self.assertEqual(tunnel["routes_count"], 2)
        self.assertEqual(self.fake.connect_calls, [{"host": "vpn.example.com", "port": 443}])
        self.assertEqual(self.fake.set_link_values["edition"], "domestic")
        self.assertEqual(self.fake.set_link_values["password"], "pw-office")
        self.assertEqual(self.fake.start_tunnel_count, 1)
        self.assertEqual(self.fake.sms_request_count, 0)

        listed = self.ok("vpn.list_links", {})
        by_id = {l["id"]: l for l in listed["links"]}
        self.assertTrue(by_id["office"]["active"])
        self.assertFalse(by_id["other"]["active"])
        self.assertEqual(listed["active_link_id"], "office")

        # Same link again -> already_connected (no new SDK connect).
        again = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        self.assertTrue(again["already_connected"])
        self.assertEqual(again["operation"]["operation_id"], op["operation_id"])
        self.assertEqual(len(self.fake.connect_calls), 1)

        # Different link -> ALREADY_CONNECTED with details.
        diff_err = self.err("vpn.connect", {"link_id": "other", "wait_seconds": 5})
        self.assertEqual(diff_err["code"], "ALREADY_CONNECTED")
        self.assertEqual(diff_err["details"]["active_link_id"], "office")

        # Disconnect with mismatched link_id -> NOT_CONNECTED.
        bad_disc = self.err("vpn.disconnect", {"link_id": "other", "wait_seconds": 5})
        self.assertEqual(bad_disc["code"], "NOT_CONNECTED")
        self.assertEqual(bad_disc["details"]["active_link_id"], "office")

        disconnected = self.ok("vpn.disconnect", {"wait_seconds": 5})
        self.assertTrue(disconnected["disconnected"])
        self.assertFalse(disconnected["already_disconnected"])
        self.assertEqual(disconnected["operation"]["type"], "disconnect")
        self.assertEqual(disconnected["operation"]["state"], "succeeded")
        self.assertEqual(disconnected["session"]["state"], "disconnected")
        self.assertIsNone(disconnected["session"]["active_link_id"])
        self.assertIsNone(disconnected["session"]["pending_challenge"])
        self.assertGreaterEqual(self.fake.logout_count, 1)

        again_disc = self.ok("vpn.disconnect", {"wait_seconds": 5})
        self.assertTrue(again_disc["disconnected"])
        self.assertTrue(again_disc["already_disconnected"])
        self.assertIsNone(again_disc["operation"])
        self.assertEqual(again_disc["session"]["state"], "disconnected")

        # link_id with no active link is still idempotent success.
        noop = self.ok("vpn.disconnect", {"link_id": "other", "wait_seconds": 5})
        self.assertTrue(noop["already_disconnected"])

        # Missing password / missing link errors.
        self.make_link("nopw", password=None)
        self.assertIs(self.err("vpn.connect", {"link_id": "nopw"})["code"], "CREDENTIAL_MISSING")
        self.assertIs(self.err("vpn.connect", {"link_id": "ghost"})["code"], "LINK_NOT_FOUND")

        # Connect a different link when disconnected works, with events.
        self.fake.login_rc = 0
        second = self.ok("vpn.connect", {"link_id": "other", "wait_seconds": 5})
        self.assertEqual(second["session"]["active_link_id"], "other")
        status = self.ok("vpn.get_status", {"include_events": 5})
        self.assertLessEqual(len(status["events"]), 5)
        self.assertTrue(status["events"])
        self.assertTrue(all(set(ev) >= {"ts", "level", "event", "link_id", "operation_id", "message"} for ev in status["events"]))
        self.assertEqual(self.ok("vpn.disconnect", {"link_id": "other"})["session"]["state"], "disconnected")

    def test_connect_failure_cleanup_and_delete_rules(self):
        self.fake.login_rc = 1
        self.fake.error_info_text = "bad password"
        self.make_link("office")
        connected = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        self.assertEqual(connected["operation"]["state"], "failed")
        self.assertEqual(connected["operation"]["error"]["code"], "AUTH_FAILED")
        self.assertEqual(connected["session"]["state"], "disconnected")
        self.assertIsNone(connected["session"]["active_link_id"])
        self.assertEqual(connected["session"]["last_error"]["code"], "AUTH_FAILED")
        self.assertGreaterEqual(self.fake.logout_count, 1)

        # Delete connected link rejected, force disconnects + deletes.
        self.fake.login_rc = 0
        self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        self.assertIs(self.err("vpn.delete_link", {"link_id": "office"})["code"], "LINK_CONNECTED")
        self.assertEqual(len(self.ok("vpn.list_links", {})["links"]), 1)
        logout_before = self.fake.logout_count
        forced = self.ok("vpn.delete_link", {"link_id": "office", "force": True})
        self.assertEqual(forced, {"deleted": True, "link_id": "office", "disconnected": True})
        self.assertGreaterEqual(self.fake.logout_count, logout_before + 1)
        self.assertEqual(self.ok("vpn.list_links", {})["links"], [])
        status = self.ok("vpn.get_status", {})
        self.assertEqual(status["state"], "disconnected")
        self.assertIsNone(status["active_link_id"])
        self.assertNotIn("office", read_text(os.path.join(self.tmp, "secgate", "secrets.json")))

    def test_wait_operation_and_connect_during_active_op(self):
        self.make_link("slow", password="pw")
        self.make_link("other", password="pw2")
        self.fake.connect_delay = 0.25
        started = self.ok("vpn.connect", {"link_id": "slow", "wait_seconds": 0})
        self.assertIn(started["operation"]["state"], ("running", "succeeded"))
        op_id = started["operation"]["operation_id"]

        # Same link while active returns existing operation, no conflict.
        dup = self.ok("vpn.connect", {"link_id": "slow", "wait_seconds": 0})
        self.assertEqual(dup["operation"]["operation_id"], op_id)

        # Different link while active -> conflict.
        conflict = self.err("vpn.connect", {"link_id": "other", "wait_seconds": 0})
        self.assertEqual(conflict["code"], "CONFLICT_OPERATION_IN_PROGRESS")

        waited = self.ok("vpn.wait_operation", {"operation_id": op_id, "timeout_seconds": 5})
        self.assertFalse(waited["timed_out"])
        self.assertEqual(waited["operation"]["state"], "succeeded")
        self.assertEqual(self.ok("vpn.get_status", {})["state"], "connected")

        self.assertIs(self.err("vpn.wait_operation", {"operation_id": "op_missing", "timeout_seconds": 1})["code"], "OPERATION_NOT_FOUND")
        self.assertIs(self.err("vpn.wait_operation", {"operation_id": op_id, "timeout_seconds": 51})["code"], "INVALID_ARGUMENT")
        self.assertIs(self.err("vpn.wait_operation", {"operation_id": op_id, "timeout_seconds": True})["code"], "INVALID_ARGUMENT")
        self.ok("vpn.disconnect", {})
        self.fake.connect_delay = 0.0

    def test_delete_while_connect_operation_active(self):
        self.fake.connect_delay = 0.25
        self.make_link("slow", password="pw")
        started = self.ok("vpn.connect", {"link_id": "slow", "wait_seconds": 0})
        self.assertIn(started["operation"]["state"], ("running", "awaiting_input"))
        conflict = self.err("vpn.delete_link", {"link_id": "slow"})
        self.assertEqual(conflict["code"], "CONFLICT_OPERATION_IN_PROGRESS")
        forced = self.ok("vpn.delete_link", {"link_id": "slow", "force": True})
        self.assertEqual(forced, {"deleted": True, "link_id": "slow", "disconnected": True})
        # Give worker a moment to observe cancellation; it must not log in / connect.
        time.sleep(0.35)
        status = self.ok("vpn.get_status", {})
        self.assertEqual(status["state"], "disconnected")
        self.assertIsNone(status["active_link_id"])
        self.assertEqual(self.fake.login_calls, [])
        self.assertEqual(self.fake.start_tunnel_count, 0)
        self.fake.connect_delay = 0.0


class TwoFactorTests(DaemonTestBase):
    def test_sms_2fa_wrong_code_retry_success_and_errors(self):
        self.fake.login_rc = 6
        self.fake.sms_verify_results = [1, 0]
        self.make_link("office", password="pw-office")
        code1 = "987654"
        code2 = "135790"

        connected = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        op = connected["operation"]
        self.assertEqual(op["state"], "awaiting_input")
        self.assertEqual(op["step"], "awaiting_2fa")
        session = connected["session"]
        self.assertEqual(session["state"], "awaiting_2fa")
        self.assertEqual(session["active_link_id"], "office")
        challenge = session["pending_challenge"]
        self.assertEqual(challenge["kind"], "sms")
        self.assertEqual(challenge["attempts_remaining"], 3)
        self.assertTrue(challenge["sms_requested"])
        self.assertEqual(challenge["phone_hint"], "+86 138****0000")
        self.assertTrue(challenge["expires_at"].endswith("Z"))
        self.assertEqual(self.fake.sms_request_count, 1)

        cid = challenge["challenge_id"]
        wrong = self.err("vpn.submit_2fa", {"challenge_id": cid, "code": code1, "wait_seconds": 5})
        self.assertEqual(wrong["code"], "INVALID_2FA_CODE")
        self.assertEqual(wrong["details"]["attempts_remaining"], 2)
        self.assertEqual(self.fake.sms_verify_calls, 1)
        after_wrong = self.ok("vpn.get_status", {})
        self.assertEqual(after_wrong["state"], "awaiting_2fa")
        self.assertEqual(after_wrong["pending_challenge"]["attempts_remaining"], 2)
        self.assertEqual(after_wrong["active_operation"]["state"], "awaiting_input")
        self.assertEqual(after_wrong["last_error"]["code"], "INVALID_2FA_CODE")

        # No code or password leaked to events/state files.
        state_text = read_text(os.path.join(self.tmp, "secgate", "state.json"))
        self.assertNotIn(code1, state_text)
        self.assertNotIn(code2, state_text)
        self.assertNotIn("pw-office", state_text)
        self.assertNotIn(code1, json.dumps(after_wrong))

        sms = self.ok("vpn.request_sms_code", {"challenge_id": cid})
        self.assertTrue(sms["requested"])
        self.assertEqual(sms["challenge"]["challenge_id"], cid)
        self.assertTrue(sms["challenge"]["sms_requested"])
        self.assertEqual(self.fake.sms_request_count, 2)
        self.assertIs(
            self.err("vpn.request_sms_code", {"challenge_id": "chg_deadbeef"})["code"],
            "CHALLENGE_NOT_FOUND",
        )

        done = self.ok("vpn.submit_2fa", {"challenge_id": cid, "code": code2, "wait_seconds": 5})
        self.assertEqual(done["operation"]["state"], "succeeded")
        self.assertEqual(done["session"]["state"], "connected")
        self.assertEqual(done["session"]["active_link_id"], "office")
        self.assertIsNone(done["session"]["pending_challenge"])
        self.assertIsNone(done["session"]["last_error"])
        self.assertEqual(self.fake.start_tunnel_count, 1)
        self.assertEqual(self.fake.otp_verify_calls, 0)
        self.assertNotIn(code2, json.dumps(done))

        reuse = self.err("vpn.submit_2fa", {"challenge_id": cid, "code": code2, "wait_seconds": 1})
        self.assertEqual(reuse["code"], "CHALLENGE_ALREADY_USED")
        self.assertIs(
            self.err("vpn.request_sms_code", {"challenge_id": cid})["code"],
            "CHALLENGE_ALREADY_USED",
        )
        self.assertIs(
            self.err("vpn.submit_2fa", {"challenge_id": "chg_00000000", "code": "123456"})["code"],
            "CHALLENGE_NOT_FOUND",
        )
        self.ok("vpn.disconnect", {})

    def test_sms_2fa_attempts_exhausted(self):
        self.fake.login_rc = 6
        self.fake.sms_verify_rc = 1
        self.make_link("office", password="pw")
        res = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        cid = res["session"]["pending_challenge"]["challenge_id"]

        for idx, expected_remaining in enumerate((2, 1)):
            err = self.err(
                "vpn.submit_2fa", {"challenge_id": cid, "code": "000000", "wait_seconds": 5}
            )
            self.assertEqual(err["code"], "INVALID_2FA_CODE")
            self.assertEqual(err["details"]["attempts_remaining"], expected_remaining)

        final = self.err("vpn.submit_2fa", {"challenge_id": cid, "code": "000000", "wait_seconds": 5})
        self.assertEqual(final["code"], "TOO_MANY_ATTEMPTS")
        self.assertEqual(final["details"]["attempts_remaining"], 0)
        status = self.ok("vpn.get_status", {})
        self.assertEqual(status["state"], "disconnected")
        self.assertIsNone(status["active_link_id"])
        self.assertIsNone(status["pending_challenge"])
        self.assertEqual(status["last_error"]["code"], "TOO_MANY_ATTEMPTS")
        op = status["active_operation"]
        self.assertIsNone(op)
        # Operation history still contains the failed connect operation.
        ops = self.daemon._state_snapshot_locked()["operations"]
        self.assertEqual(ops[-1]["state"], "failed")
        self.assertEqual(ops[-1]["error"]["code"], "TOO_MANY_ATTEMPTS")
        self.assertGreaterEqual(self.fake.logout_count, 1)
        self.assertEqual(self.fake.start_tunnel_count, 0)
        again = self.err("vpn.submit_2fa", {"challenge_id": cid, "code": "000000"})
        self.assertEqual(again["code"], "TOO_MANY_ATTEMPTS")

    def test_otp_flow_and_qaxid_unsupported(self):
        self.fake.login_rc = 8
        self.fake.otp_verify_results = [1, 0]
        self.make_link("otp-link", password="pw")
        res = self.ok("vpn.connect", {"link_id": "otp-link", "wait_seconds": 5})
        ch = res["session"]["pending_challenge"]
        self.assertEqual(ch["kind"], "otp")
        self.assertFalse(ch["sms_requested"])
        cid = ch["challenge_id"]
        wrong = self.err("vpn.submit_2fa", {"challenge_id": cid, "code": "111111", "wait_seconds": 5})
        self.assertEqual(wrong["code"], "INVALID_2FA_CODE")
        self.assertEqual(wrong["details"]["attempts_remaining"], 2)
        ok = self.ok("vpn.submit_2fa", {"challenge_id": cid, "code": "222222", "wait_seconds": 5})
        self.assertEqual(ok["session"]["state"], "connected")
        self.assertEqual(self.fake.otp_verify_calls, 2)
        self.assertEqual(self.fake.sms_verify_calls, 0)
        self.ok("vpn.disconnect", {})

        self.fake.login_rc = 9
        self.fake.otp_verify_rc = 0
        res2 = self.ok("vpn.connect", {"link_id": "otp-link", "wait_seconds": 5})
        ch2 = res2["session"]["pending_challenge"]
        self.assertEqual(ch2["kind"], "qaxid")
        self.assertIn("奇安信", ch2["prompt"])
        bad = self.err("vpn.submit_2fa", {"challenge_id": ch2["challenge_id"], "code": "123456"})
        self.assertEqual(bad["code"], "INVALID_ARGUMENT")
        bad_sms = self.err("vpn.request_sms_code", {"challenge_id": ch2["challenge_id"]})
        self.assertEqual(bad_sms["code"], "INVALID_ARGUMENT")
        disc = self.ok("vpn.disconnect", {})
        self.assertEqual(disc["session"]["state"], "disconnected")
        old = self.err("vpn.submit_2fa", {"challenge_id": ch2["challenge_id"], "code": "123456"})
        self.assertEqual(old["code"], "CHALLENGE_ALREADY_USED")

    def test_challenge_expiry_direct_and_sweeper(self):
        now = [1000.0]
        fake = FakeSdk()
        fake.login_rc = 6
        tmp = tempfile.mkdtemp(prefix="secgate-expiry-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        sock = os.path.join(tmp, "secgate", "control.sock")
        daemon = SecgateDaemon(
            runtime_dir=tmp,
            socket_path=sock,
            sdk_factory=lambda: fake,
            ttl=10,
            max_attempts=3,
            clock=lambda: now[0],
            tunnel_wait_seconds=0.01,
            tun_gone_wait_seconds=0.01,
            sweep_interval=0.05,
        )
        daemon.start()
        self.addCleanup(daemon.stop)

        def rpc(method, params=None):
            return daemon.dispatch({"method": method, "params": params or {}})

        created = rpc(
            "vpn.create_link",
            {"id": "exp", "host": "h.example.com", "username": "u", "password": "pw"},
        )
        self.assertTrue(created["ok"])
        res = rpc("vpn.connect", {"link_id": "exp", "wait_seconds": 5})
        self.assertTrue(res["ok"])
        cid = res["result"]["session"]["pending_challenge"]["challenge_id"]
        self.assertEqual(res["result"]["session"]["state"], "awaiting_2fa")

        now[0] += 11.0
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if rpc("vpn.get_status", {})["result"]["state"] == "disconnected":
                break
            time.sleep(0.05)
        status = rpc("vpn.get_status", {})["result"]
        self.assertEqual(status["state"], "disconnected")
        self.assertIsNone(status["pending_challenge"])
        self.assertEqual(status["last_error"]["code"], "CHALLENGE_EXPIRED")
        self.assertGreaterEqual(fake.logout_count, 1)
        ops = daemon._state_snapshot_locked()["operations"]
        self.assertEqual(ops[-1]["state"], "failed")
        self.assertEqual(ops[-1]["error"]["code"], "CHALLENGE_EXPIRED")
        expired = rpc("vpn.submit_2fa", {"challenge_id": cid, "code": "123456"})
        self.assertFalse(expired["ok"])
        self.assertEqual(expired["error"]["code"], "CHALLENGE_EXPIRED")

        # Direct expiry check on submit (sweeper disabled by large interval).
        now2 = [2000.0]
        fake2 = FakeSdk()
        fake2.login_rc = 6
        tmp2 = tempfile.mkdtemp(prefix="secgate-expiry2-")
        self.addCleanup(shutil.rmtree, tmp2, ignore_errors=True)
        daemon2 = SecgateDaemon(
            runtime_dir=tmp2,
            socket_path=os.path.join(tmp2, "secgate", "control.sock"),
            sdk_factory=lambda: fake2,
            ttl=10,
            max_attempts=3,
            clock=lambda: now2[0],
            tunnel_wait_seconds=0.01,
            tun_gone_wait_seconds=0.01,
            sweep_interval=60.0,
        )
        daemon2.start()
        self.addCleanup(daemon2.stop)
        self.assertTrue(
            daemon2.dispatch(
                {
                    "method": "vpn.create_link",
                    "params": {"id": "exp2", "host": "h", "username": "u", "password": "pw"},
                }
            )["ok"]
        )
        r2 = daemon2.dispatch({"method": "vpn.connect", "params": {"link_id": "exp2", "wait_seconds": 5}})
        cid2 = r2["result"]["session"]["pending_challenge"]["challenge_id"]
        now2[0] += 11.0
        expired2 = daemon2.dispatch(
            {"method": "vpn.submit_2fa", "params": {"challenge_id": cid2, "code": "123456"}}
        )
        self.assertFalse(expired2["ok"])
        self.assertEqual(expired2["error"]["code"], "CHALLENGE_EXPIRED")
        status2 = daemon2.dispatch({"method": "vpn.get_status", "params": {}})["result"]
        self.assertEqual(status2["state"], "disconnected")
        self.assertEqual(status2["last_error"]["code"], "CHALLENGE_EXPIRED")


class GatewayMappingTests(DaemonTestBase):
    def test_connect_timeout_and_gateway_mapping(self):
        self.fake.connect_rc = 9
        self.make_link("office")
        res = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        self.assertEqual(res["operation"]["state"], "failed")
        self.assertEqual(res["operation"]["error"]["code"], "GATEWAY_UNREACHABLE")
        self.assertTrue(res["operation"]["error"]["retryable"])
        self.assertEqual(res["session"]["state"], "disconnected")
        self.assertEqual(res["session"]["last_error"]["code"], "GATEWAY_UNREACHABLE")
        self.assertIsNone(res["session"]["active_link_id"])
        self.assertEqual(self.fake.start_tunnel_count, 0)

        self.fake.connect_rc = 1
        self.fake.error_info_text = "connection refused"
        res2 = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        self.assertEqual(res2["operation"]["error"]["code"], "GATEWAY_UNREACHABLE")
        self.assertTrue(res2["operation"]["error"]["retryable"])
        self.assertIn("connection refused", res2["operation"]["error"]["message"])

        self.fake.connect_rc = 0
        self.fake.login_rc = 1
        res3 = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        self.assertEqual(res3["operation"]["error"]["code"], "AUTH_FAILED")
        self.assertFalse(res3["operation"]["error"]["retryable"])
        self.assertGreaterEqual(self.fake.logout_count, 1)

        self.fake.login_rc = 0
        self.fake.start_tunnel_rc = 2
        logout_before = self.fake.logout_count
        res4 = self.ok("vpn.connect", {"link_id": "office", "wait_seconds": 5})
        self.assertEqual(res4["operation"]["error"]["code"], "TUNNEL_FAILED")
        self.assertGreaterEqual(self.fake.logout_count, logout_before + 1)
        self.assertEqual(self.ok("vpn.get_status", {})["state"], "disconnected")
        self.assertEqual(self.ok("vpn.get_status", {})["last_error"]["code"], "TUNNEL_FAILED")

    def test_cert_first_use_trusted_and_retried(self):
        self.fake.connect_rcs = [7, 0]
        self.fake.login_rc = 0
        self.make_link("cert")
        res = self.ok("vpn.connect", {"link_id": "cert", "wait_seconds": 5})
        self.assertEqual(res["operation"]["state"], "succeeded")
        self.assertEqual(res["session"]["state"], "connected")
        self.assertEqual(len(self.fake.connect_calls), 2)
        self.assertEqual(len(self.fake.add_cert_calls), 1)
        self.assertEqual(self.fake.add_cert_calls[0]["host"], "vpn.example.test")
        self.assertEqual(self.fake.add_cert_calls[0]["fingerprint"], self.fake.cert_info["fingerprint"])
        self.assertEqual(self.ok("vpn.get_status", {})["state"], "connected")

    def test_cert_first_use_can_be_disabled(self):
        self.fake.connect_rcs = [7, 0]
        self.daemon.trust_cert_first = False
        self.make_link("cert2")
        res = self.ok("vpn.connect", {"link_id": "cert2", "wait_seconds": 5})
        self.assertEqual(res["operation"]["state"], "failed")
        self.assertEqual(res["operation"]["error"]["code"], "SDK_ERROR")
        self.assertEqual(self.fake.add_cert_calls, [])
        self.assertEqual(res["session"]["state"], "disconnected")

    def test_sdk_error_mapping_helpers(self):
        self.assertEqual(secgate_sdk.map_connect_rc(9), ("GATEWAY_UNREACHABLE", "连接网关超时", True))
        self.assertEqual(secgate_sdk.map_connect_rc(8)[0], "GATEWAY_UNREACHABLE")
        self.assertFalse(secgate_sdk.map_connect_rc(8)[2])
        self.assertEqual(secgate_sdk.map_login_rc(3)[0], "AUTH_FAILED")
        self.assertEqual(secgate_sdk.map_tunnel_rc(2)[0], "TUNNEL_FAILED")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SECGATE_GMMODE_DOMESTIC", None)
            os.environ.pop("SECGATE_GMMODE_INTERNATIONAL", None)
            self.assertEqual(secgate_sdk.gm_mode_for_edition("domestic"), 0)
            self.assertEqual(secgate_sdk.gm_mode_for_edition("international"), 1)
        with mock.patch.dict(
            os.environ,
            {"SECGATE_GMMODE_DOMESTIC": "7", "SECGATE_GMMODE_INTERNATIONAL": "9"},
        ):
            self.assertEqual(secgate_sdk.gm_mode_for_edition("domestic"), 7)
            self.assertEqual(secgate_sdk.gm_mode_for_edition("international"), 9)
        with self.assertRaises(RuntimeError):
            secgate_sdk.SecgateSdk("/nonexistent/libsslvpnsdk.so")


class CliRpcTests(DaemonTestBase):
    def run_ctl(self, args, stdin_text=None, env_extra=None, timeout=15):
        env = os.environ.copy()
        env["SECGATE_SOCKET"] = self.sock
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, CTL_PATH, *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )

    def parse_single_line(self, stdout):
        lines = [ln for ln in stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1, f"expected one stdout line, got {stdout!r}")
        return json.loads(lines[0])

    def test_cli_rpc_end_to_end(self):
        proc = self.run_ctl(
            ["rpc"],
            stdin_text=json.dumps({"method": "vpn.get_status", "params": {}}) + "\n",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resp = self.parse_single_line(proc.stdout)
        self.assertTrue(resp["ok"])
        self.assertNotIn("id", resp)
        self.assertEqual(resp["result"]["state"], "disconnected")

        proc = self.run_ctl(
            ["rpc"],
            stdin_text=json.dumps({"id": 7, "method": "vpn.list_links", "params": {}}) + "\n",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resp = self.parse_single_line(proc.stdout)
        self.assertEqual(resp["id"], 7)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["result"]["links"], [])

        proc = self.run_ctl(
            ["rpc"],
            stdin_text=json.dumps({"method": "vpn.nope", "params": {}}) + "\n",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resp = self.parse_single_line(proc.stdout)
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"]["code"], "INVALID_ARGUMENT")

        proc = self.run_ctl(["rpc"], stdin_text="{not json\n")
        self.assertEqual(proc.returncode, 2)
        resp = self.parse_single_line(proc.stdout)
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"]["code"], "INVALID_ARGUMENT")

        proc = self.run_ctl(["rpc"], stdin_text=json.dumps({"params": {}}) + "\n")
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(self.parse_single_line(proc.stdout)["ok"])

        proc = self.run_ctl(
            ["rpc"],
            stdin_text=json.dumps({"method": "vpn.get_status", "params": []}) + "\n",
        )
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(self.parse_single_line(proc.stdout)["ok"])

        proc = self.run_ctl(["rpc"], stdin_text=json.dumps({"method": "vpn.get_status"}) + "\n")
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(self.parse_single_line(proc.stdout)["ok"])

        # rpc when daemon is unavailable is a valid protocol request -> exit 0.
        env = os.environ.copy()
        env["SECGATE_SOCKET"] = os.path.join(self.tmp, "missing.sock")
        proc = subprocess.run(
            [sys.executable, CTL_PATH, "rpc"],
            input=json.dumps({"method": "vpn.get_status", "params": {}}) + "\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0)
        resp = self.parse_single_line(proc.stdout)
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"]["code"], "CONTROL_UNAVAILABLE")

        proc = subprocess.run(
            [sys.executable, CTL_PATH, "status"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(self.parse_single_line(proc.stdout)["error"]["code"], "CONTROL_UNAVAILABLE")


    def test_cli_auto_env_fallback_and_submit_without_wait(self):
        secret = "AutoEnvPass!9"
        proc = self.run_ctl(
            ["create-link", "--id", "auto1", "--host", "h", "--username", "u"],
            env_extra={"SECGATE_PASSWORD": secret},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resp = self.parse_single_line(proc.stdout)
        self.assertTrue(resp["ok"])
        self.assertTrue(resp["result"]["link"]["has_password"])
        self.assertNotIn(secret, proc.stdout)

        self.fake.login_rc = 6
        proc = self.run_ctl(["connect", "auto1", "--wait-seconds", "5"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cid = self.parse_single_line(proc.stdout)["result"]["session"]["pending_challenge"]["challenge_id"]
        code = "654321"
        proc = self.run_ctl(
            ["submit-2fa", cid],
            env_extra={"SECGATE_CODE": code},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resp = self.parse_single_line(proc.stdout)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["result"]["session"]["state"], "connected")
        self.assertNotIn(code, proc.stdout)
        self.run_ctl(["disconnect", "--wait-seconds", "5"])

    def test_daemon_sigterm_graceful_exit(self):
        tmp = tempfile.mkdtemp(prefix="secgate-sigterm-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        sock = os.path.join(tmp, "secgate", "control.sock")
        env = os.environ.copy()
        env["SECGATE_RUNTIME_DIR"] = tmp
        env["SECGATE_SOCKET"] = sock
        env["SECGATE_SDK_SO"] = "/nonexistent/libsslvpnsdk.so"
        proc = subprocess.Popen(
            [sys.executable, os.path.join(REPO_ROOT, "control", "secgated.py")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not os.path.exists(sock):
                if proc.poll() is not None:
                    self.fail(f"secgated exited early: {proc.stderr.read()}")
                time.sleep(0.05)
            self.assertTrue(os.path.exists(sock), "socket did not appear")
            status = subprocess.run(
                [sys.executable, CTL_PATH, "rpc"],
                input=json.dumps({"method": "vpn.get_status", "params": {}}) + "\n",
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            resp = json.loads(status.stdout.strip())
            self.assertTrue(resp["ok"])
            self.assertFalse(resp["result"]["client"]["sdk_loaded"])
            proc.terminate()
            rc = proc.wait(timeout=8)
            self.assertEqual(rc, 0)
            self.assertFalse(os.path.exists(sock))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()

    def test_cli_secret_stdin_env_and_2fa(self):
        secret = "CliPass!123"
        proc = self.run_ctl(
            [
                "create-link",
                "--id",
                "cli1",
                "--host",
                "vpn.example.com",
                "--username",
                "alice",
                "--password-stdin",
            ],
            stdin_text=secret + "\n",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        resp = self.parse_single_line(proc.stdout)
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["result"]["link"]["id"], "cli1")
        self.assertTrue(resp["result"]["link"]["has_password"])
        self.assertNotIn(secret, proc.stdout)
        self.assertEqual(self.daemon.secrets["cli1"], secret)

        env_secret = "EnvPass!456"
        proc = self.run_ctl(
            [
                "create-link",
                "--id",
                "cli2",
                "--host",
                "h2.example.com",
                "--username",
                "bob",
                "--password-env",
            ],
            env_extra={"SECGATE_PASSWORD": env_secret},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(self.parse_single_line(proc.stdout)["ok"])
        self.assertEqual(self.daemon.secrets["cli2"], env_secret)

        proc = self.run_ctl(
            ["create-link", "--host", "h", "--username", "u", "--password-env", "MISSING_ENV_VAR_XYZ"]
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(self.parse_single_line(proc.stdout)["error"]["code"], "INVALID_ARGUMENT")

        proc = self.run_ctl(
            ["create-link", "--name", "office", "--host", "vpn.example.com", "--username", "alice", "--password", "x"]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        office_link = self.parse_single_line(proc.stdout)["result"]["link"]
        self.assertEqual(office_link["id"], "office")
        self.assertEqual(office_link["name"], "office")

        proc = self.run_ctl(["links"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        links_out = self.parse_single_line(proc.stdout)
        self.assertEqual(len(links_out["result"]["links"]), 3)
        self.assertNotIn(secret, proc.stdout)
        self.assertNotIn(env_secret, proc.stdout)

        # Connect via CLI, then submit 2FA with --code-stdin.
        self.fake.login_rc = 6
        proc = self.run_ctl(["connect", "cli1", "--wait-seconds", "5"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        connect_resp = self.parse_single_line(proc.stdout)
        self.assertTrue(connect_resp["ok"])
        cid = connect_resp["result"]["session"]["pending_challenge"]["challenge_id"]

        code = "246810"
        proc = self.run_ctl(
            ["submit-2fa", cid, "--code-stdin", "--wait-seconds", "5"],
            stdin_text=code + "\n",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        submit_resp = self.parse_single_line(proc.stdout)
        self.assertTrue(submit_resp["ok"])
        self.assertEqual(submit_resp["result"]["session"]["state"], "connected")
        self.assertNotIn(code, proc.stdout)
        state_text = read_text(os.path.join(self.tmp, "secgate", "state.json"))
        self.assertNotIn(code, state_text)

        proc = self.run_ctl(["disconnect", "--wait-seconds", "5"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(self.parse_single_line(proc.stdout)["result"]["already_disconnected"] is False)

        proc = self.run_ctl(["status", "--include-routes", "--include-events", "3"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        st = self.parse_single_line(proc.stdout)
        self.assertTrue(st["ok"])
        self.assertIn("routes", st["result"]["tunnel"])

        # Socket wire framing: multiple requests and malformed line.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect(self.sock)
            sock.sendall(b"{bad json\n")
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            bad = json.loads(data.decode("utf-8"))
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["error"]["code"], "INVALID_ARGUMENT")
            sock.sendall(json.dumps({"id": "x", "method": "vpn.get_status", "params": {}}).encode() + b"\n")
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            good = json.loads(data.decode("utf-8"))
            self.assertEqual(good["id"], "x")
            self.assertTrue(good["ok"])
        finally:
            sock.close()


if __name__ == "__main__":
    unittest.main()

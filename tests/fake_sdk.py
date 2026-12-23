#!/usr/bin/env python3
"""Injectable fake SDK backend for secgated unit tests (stdlib only)."""

from __future__ import annotations

import threading
import time


class FakeSdk:
    def __init__(self):
        self._lock = threading.RLock()
        self._status_listener = None
        self._callback_status = None

        # Behaviour knobs (tests may set these before calling the daemon).
        self.init_rc = 1
        self.connect_rc = 0
        self.connect_rcs = []
        self.login_rc = 0
        self.sms_request_rc = 0
        self.sms_verify_rc = 0
        self.otp_verify_rc = 0
        self.start_tunnel_rc = 0
        self.logout_rc = 1
        self.connect_delay = 0.0
        self.login_delay = 0.0
        self.action_delay = 0.0
        self.tunnel_online = True
        self.error_info_text = ""
        self.phone_number = "+86 138****0000"
        self.opt_secret_key = "FAKE-OTP-SECRET"
        self.sms_verify_results = []
        self.otp_verify_results = []
        self.cert_info = {
            "host": "vpn.example.test",
            "port": 443,
            "issuer": "CA",
            "subject": "Cert",
            "fingerprint": "FAKEFINGERPRINT0123456789ABCDEF",
        }
        self.add_cert_rc = True
        self.add_cert_calls = []
        self.current_cert_calls = 0

        self.virtual_addr_text = "10.88.0.5"
        self.local_addr_text = "10.88.0.2"
        self.mask_text = "255.255.255.0"
        self.dns_text = "10.88.0.1"
        self.send_bytes_text = "1234"
        self.recv_bytes_text = "5678"
        self.duration_text = "42s"
        self.sdk_version_text = "fake-1.0"
        self.route_count_value = None
        self.routes_list = [
            {"target": "10.0.0.0", "mask": "255.0.0.0", "metric": 1},
            {"target": "192.168.0.0", "mask": "255.255.0.0", "metric": 2},
        ]

        # Observability for tests.
        self.set_link_values = None
        self.set_link_calls = []
        self.connect_calls = []
        self.login_calls = []
        self.sms_request_count = 0
        self.sms_verify_calls = 0
        self.otp_verify_calls = 0
        self.start_tunnel_count = 0
        self.logout_count = 0
        self.init_count = 0
        self.uninit_count = 0
        self.last_otp_secret = None
        self.status_callback_calls = []

    # -- status listener ---------------------------------------------------
    def set_status_listener(self, listener):
        with self._lock:
            self._status_listener = listener

    def trigger_status(self, status):
        with self._lock:
            self._callback_status = int(status)
            listener = self._status_listener
        if listener is not None:
            listener(int(status))

    emit_status = trigger_status

    def status_callback(self):
        with self._lock:
            return self._callback_status

    # -- lifecycle ---------------------------------------------------------
    def init(self):
        with self._lock:
            self.init_count += 1
            return self.init_rc

    def uninit(self):
        with self._lock:
            self.uninit_count += 1
            return 1

    # -- link / auth -------------------------------------------------------
    def set_link(self, host, port, edition, username, password):
        with self._lock:
            self.set_link_values = {
                "host": host,
                "port": int(port),
                "edition": edition,
                "username": username,
                # Kept only on the fake object for assertions; never logged.
                "password": password,
            }
            self.set_link_calls.append(
                {"host": host, "port": int(port), "edition": edition, "username": username}
            )
        return None

    def connect(self, host, port):
        if self.connect_delay:
            time.sleep(self.connect_delay)
        with self._lock:
            self.connect_calls.append({"host": host, "port": int(port)})
            if self.connect_rcs:
                return int(self.connect_rcs.pop(0))
            return int(self.connect_rc)

    def current_session_cert_info(self):
        with self._lock:
            self.current_cert_calls += 1
            return dict(self.cert_info) if self.cert_info else None

    def add_cert_info(self, host, port, issuer, subject, fingerprint):
        with self._lock:
            self.add_cert_calls.append(
                {
                    "host": host,
                    "port": str(port),
                    "issuer": issuer,
                    "subject": subject,
                    "fingerprint": fingerprint,
                }
            )
            return bool(self.add_cert_rc)

    def login(self, username, password):
        if self.login_delay:
            time.sleep(self.login_delay)
        with self._lock:
            self.login_calls.append({"username": username})
            return int(self.login_rc)

    def sms_request(self):
        if self.action_delay:
            time.sleep(self.action_delay)
        with self._lock:
            self.sms_request_count += 1
            return int(self.sms_request_rc)

    def _next_verify_rc(self, results, default):
        if results:
            return int(results.pop(0))
        return int(default)

    def sms_verify(self, code):
        if self.action_delay:
            time.sleep(self.action_delay)
        with self._lock:
            self.sms_verify_calls += 1
            return self._next_verify_rc(self.sms_verify_results, self.sms_verify_rc)

    def otp_verify(self, code):
        if self.action_delay:
            time.sleep(self.action_delay)
        with self._lock:
            self.otp_verify_calls += 1
            return self._next_verify_rc(self.otp_verify_results, self.otp_verify_rc)

    def sms_phone(self):
        return self.phone_number

    def opt_secret(self):
        with self._lock:
            self.last_otp_secret = self.opt_secret_key
            return self.opt_secret_key

    def start_tunnel(self):
        if self.action_delay:
            time.sleep(self.action_delay)
        with self._lock:
            self.start_tunnel_count += 1
            rc = int(self.start_tunnel_rc)
            if rc == 0 and self.tunnel_online:
                self._callback_status = 0  # ONLINE
                listener = self._status_listener
            else:
                listener = None
        if listener is not None:
            listener(0)
        return rc

    def logout(self):
        with self._lock:
            self.logout_count += 1
            if self._callback_status == 0:
                self._callback_status = 1  # OFFLINE without async notify
            return int(self.logout_rc)

    def error_info(self):
        with self._lock:
            return self.error_info_text

    # -- getters -----------------------------------------------------------
    def virtual_addr(self):
        return self.virtual_addr_text

    def local_addr(self):
        return self.local_addr_text

    def mask(self):
        return self.mask_text

    def dns(self):
        return self.dns_text

    def route_count(self):
        with self._lock:
            if self.route_count_value is not None:
                return int(self.route_count_value)
            return len(self.routes_list)

    def routes(self):
        with self._lock:
            return [dict(r) for r in self.routes_list]

    def send_bytes(self):
        return self.send_bytes_text

    def recv_bytes(self):
        return self.recv_bytes_text

    def duration(self):
        return self.duration_text

    def sdk_version(self):
        return self.sdk_version_text

    def next_auth(self):
        return 0

    def second_login_auth(self):
        return 0

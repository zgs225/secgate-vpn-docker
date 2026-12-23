#!/usr/bin/env python3
"""ctypes wrapper for the vendor SecGate SDK (libsslvpnsdk.so).

Only the C factory ``CreateSecAccessObj`` is exported as C; the returned
object is a ``SecAccessProtocolSdk`` whose methods are called through their
mangled C++ symbols.  Every mangled member function takes the object pointer
implicitly as its first argument.

This module has no side effects at import time and never logs credentials.
"""

from __future__ import annotations

import ctypes
import os
import threading
from typing import Callable, List, Optional

DEFAULT_SDK_SO = "/opt/sslvpnclient/files/bin/libsslvpnsdk.so"


# ---------------------------------------------------------------------------
# SDK enums (values verified against the vendor headers / binary behaviour)
# ---------------------------------------------------------------------------

class StatusCodeConnect:
    OK = 0
    ERROR = 1
    FORCE_UPDATE = 2
    PROMPT_UPDATE = 3
    CERT_EXPIRED = 4
    CERT_NOTACTIVED = 5
    CERT_PARSE_ERROR = 6
    CERT_FIRST = 7
    ADDRESS_PARSEERROR = 8
    TIMEOUT = 9


class StatusCodeLogin:
    OK = 0
    ERROR = 1
    PWD_EMPTY = 2
    PASSWORD_EXPIRED_CANCHANGE = 3
    PASSWORD_EXPIRED_CANNOTCHANGE = 4
    PASSWORD_FIRSTLOGIN = 5
    SMS_VERIFY = 6
    PASSWORD_WEAK = 7
    OPT_Verify = 8
    QAXID_Verify = 9


class StatusCodeSMSRequest:
    OK = 0
    ERROR = 1


class StatusCodeSMSVerify:
    OK = 0
    ERROR = 1


class StatusCodeOPTKEYVerify:
    OK = 0
    ERROR = 1


class StatusCodeStartTunnel:
    OK = 0
    ERROR = 1
    REQUEST_NETCONFIG_ERROR = 2
    REQUEST_CHANGE_CIPHER_ERROR = 3
    REQUEST_RESPORT_SENSOR_ERROR = 4
    REQUEST_GET_ACL_ERROR = 5


class StatusCodeLogout:
    OK = 0
    NOLOGIN = 1
    ERROR = 2
    REQUEST_ERROR = 3
    DEL_SERVER_CFG_ERROR = 4


class SslVpnStatus:
    ONLINE = 0
    OFFLINE = 1
    FRESHACL = 2


class SecondLoginNextAuth:
    NONE = 0
    QUERY = 1
    CERT_VERIFY = 2
    USER_NAME = 3
    USER_ID = 4
    SMS = 5
    OPT = 6
    QAX_ID = 7


class NextAuth:
    NONE = 0
    USERNAME = 1
    ERROR = 2


# GMMode mapping.  The defaults are the documented vendor mapping
# (domestic -> 0, international -> 1).  They can be overridden with env vars
# during real-gateway testing without touching code.
GM_MODE_DOMESTIC = 0
GM_MODE_INTERNATIONAL = 1


class GMMode:
    DOMESTIC = GM_MODE_DOMESTIC
    INTERNATIONAL = GM_MODE_INTERNATIONAL


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw, 10)
    except (TypeError, ValueError):
        return default


def gm_mode_for_edition(edition: str) -> int:
    if edition == "international":
        return _env_int("SECGATE_GMMODE_INTERNATIONAL", GM_MODE_INTERNATIONAL)
    return _env_int("SECGATE_GMMODE_DOMESTIC", GM_MODE_DOMESTIC)


# ---------------------------------------------------------------------------
# Error mapping.  Returned tuples are (code, message, retryable).
# ---------------------------------------------------------------------------

def map_connect_rc(rc: int) -> tuple[str, str, bool]:
    """Map StatusCodeConnect to a control-plane error triple.

    Mapping notes:
      * TIMEOUT -> GATEWAY_UNREACHABLE (retryable)
      * generic ERROR -> GATEWAY_UNREACHABLE (retryable)
      * ADDRESS_PARSEERROR -> GATEWAY_UNREACHABLE (non-retryable, bad address)
      * certificate / update codes -> SDK_ERROR (non-retryable)
    """
    rc = int(rc)
    if rc == StatusCodeConnect.TIMEOUT:
        return ("GATEWAY_UNREACHABLE", "连接网关超时", True)
    if rc == StatusCodeConnect.ADDRESS_PARSEERROR:
        return ("GATEWAY_UNREACHABLE", "网关地址解析失败", False)
    if rc == StatusCodeConnect.ERROR:
        return ("GATEWAY_UNREACHABLE", "无法连接网关", True)
    if rc == StatusCodeConnect.FORCE_UPDATE:
        return ("SDK_ERROR", "客户端需要强制更新", False)
    if rc == StatusCodeConnect.PROMPT_UPDATE:
        return ("SDK_ERROR", "客户端需要更新", False)
    if rc == StatusCodeConnect.CERT_EXPIRED:
        return ("SDK_ERROR", "客户端证书已过期", False)
    if rc == StatusCodeConnect.CERT_NOTACTIVED:
        return ("SDK_ERROR", "客户端证书未激活", False)
    if rc == StatusCodeConnect.CERT_PARSE_ERROR:
        return ("SDK_ERROR", "客户端证书解析失败", False)
    if rc == StatusCodeConnect.CERT_FIRST:
        return ("SDK_ERROR", "客户端证书首次使用未初始化", False)
    return ("SDK_ERROR", f"连接网关失败 (code={rc})", False)


def map_login_rc(rc: int) -> tuple[str, str, bool]:
    """Map StatusCodeLogin (non-challenge codes) to an error triple."""
    rc = int(rc)
    if rc == StatusCodeLogin.PWD_EMPTY:
        return ("AUTH_FAILED", "密码为空", False)
    if rc == StatusCodeLogin.PASSWORD_EXPIRED_CANCHANGE:
        return ("AUTH_FAILED", "密码已过期，需要修改", False)
    if rc == StatusCodeLogin.PASSWORD_EXPIRED_CANNOTCHANGE:
        return ("AUTH_FAILED", "密码已过期且无法修改", False)
    if rc == StatusCodeLogin.PASSWORD_FIRSTLOGIN:
        return ("AUTH_FAILED", "首次登录需要修改密码", False)
    if rc == StatusCodeLogin.PASSWORD_WEAK:
        return ("AUTH_FAILED", "密码强度不足", False)
    if rc == StatusCodeLogin.ERROR:
        return ("AUTH_FAILED", "登录认证失败", False)
    return ("AUTH_FAILED", f"登录认证失败 (code={rc})", False)


def map_tunnel_rc(rc: int) -> tuple[str, str, bool]:
    rc = int(rc)
    if rc == StatusCodeStartTunnel.REQUEST_NETCONFIG_ERROR:
        return ("TUNNEL_FAILED", "隧道网络配置失败", True)
    if rc == StatusCodeStartTunnel.REQUEST_CHANGE_CIPHER_ERROR:
        return ("TUNNEL_FAILED", "隧道算法协商失败", False)
    if rc == StatusCodeStartTunnel.REQUEST_RESPORT_SENSOR_ERROR:
        return ("TUNNEL_FAILED", "隧道端口探测失败", True)
    if rc == StatusCodeStartTunnel.REQUEST_GET_ACL_ERROR:
        return ("TUNNEL_FAILED", "隧道 ACL 获取失败", True)
    return ("TUNNEL_FAILED", f"启动隧道失败 (code={rc})", False)


def status_name(status: Optional[int]) -> Optional[str]:
    if status is None:
        return None
    return {
        SslVpnStatus.ONLINE: "ONLINE",
        SslVpnStatus.OFFLINE: "OFFLINE",
        SslVpnStatus.FRESHACL: "FRESHACL",
    }.get(int(status), f"UNKNOWN_{status}")


# ---------------------------------------------------------------------------
# Mangled symbol table
# ---------------------------------------------------------------------------

_M = "SecAccessProtocolSdk"

SYMBOLS = {
    "Init": f"_ZN20{_M}4InitEv",
    "Uninit": f"_ZN20{_M}6UninitEv",
    "Connect": f"_ZN20{_M}7ConnectEPKci",
    "Login": f"_ZN20{_M}5LoginEPKcS1_",
    "SMSCodeRequest": f"_ZN20{_M}14SMSCodeRequestEv",
    "SMSCodeVerify": f"_ZN20{_M}13SMSCodeVerifyEPKc",
    "VerifyOPTCode": f"_ZN20{_M}13VerifyOPTCodeEPKc",
    "SMSGetPhoneNumber": f"_ZN20{_M}17SMSGetPhoneNumberEv",
    "GetOPTSecretKey": f"_ZN20{_M}15GetOPTSecretKeyEv",
    "StartTunnel": f"_ZN20{_M}11StartTunnelEv",
    "Logout": f"_ZN20{_M}6LogoutEv",
    "GetErrorInfo": f"_ZN20{_M}12GetErrorInfoEv",
    "SetServerAddr": f"_ZN20{_M}13SetServerAddrEPKc",
    "SetServerPort": f"_ZN20{_M}13SetServerPortEi",
    "SetAccount": f"_ZN20{_M}10SetAccountEPKc",
    "SetPwd": f"_ZN20{_M}6SetPwdEPKc",
    "SetGMMode": f"_ZN20{_M}9SetGMModeEi",
    "SetRememberPwdMode": f"_ZN20{_M}18SetRememberPwdModeEb",
    "SetSSLvpnStatusNotifyFunc": f"_ZN20{_M}25SetSSLvpnStatusNotifyFuncEPFv12SSLVPNSTATUSE",
    "GetVirtualAddr": f"_ZN20{_M}14GetVirtualAddrEv",
    "GetLocalAddr": f"_ZN20{_M}12GetLocalAddrEv",
    "GetMask": f"_ZN20{_M}7GetMaskEv",
    "GetDns": f"_ZN20{_M}6GetDnsEv",
    "GetRouteInfoNums": f"_ZN20{_M}16GetRouteInfoNumsEv",
    "GetRouteInfo": f"_ZN20{_M}12GetRouteInfoEjPPKcS2_Pj",
    "GetSendBytes": f"_ZN20{_M}12GetSendBytesEv",
    "GetRecvBytes": f"_ZN20{_M}12GetRecvBytesEv",
    "GetRunTunDuration": f"_ZN20{_M}17GetRunTunDurationEv",
    "GetSDKVersion": f"_ZN20{_M}13GetSDKVersionEv",
    "GetGMMode": f"_ZN20{_M}9GetGMModeEv",
    "GetPwd": f"_ZN20{_M}6GetPwdEv",
    "GetNextAuth": f"_ZN20{_M}11GetNextAuthEv",
    "GetSecondLoginNextAuth": f"_ZN20{_M}22getSecondLoginNextAuthEv",
    "GetCurrentSessionConnectCertInfo": f"_ZN20{_M}32GetCurrentSessionConnectCertInfoEPPKcPiS2_S2_S2_",
    "AddCertInfo": f"_ZN20{_M}11AddCertInfoEPKcS1_S1_S1_S1_",
}


class SecgateSdk:
    """Thin, thread-safe ctypes facade over the vendor SDK."""

    def __init__(self, sdk_path: Optional[str] = None) -> None:
        path = sdk_path or os.environ.get("SECGATE_SDK_SO") or DEFAULT_SDK_SO
        self.sdk_path = path
        self._lock = threading.RLock()
        self._last_status: Optional[int] = None
        self._status_listener: Optional[Callable[[int], None]] = None

        try:
            self._lib = ctypes.CDLL(path)
        except OSError as exc:
            raise RuntimeError(f"无法加载 SecGate SDK: {exc}") from exc

        try:
            factory = self._lib.CreateSecAccessObj
        except AttributeError as exc:
            raise RuntimeError("SDK 缺少 CreateSecAccessObj") from exc
        factory.argtypes = []
        factory.restype = ctypes.c_void_p
        obj = factory()
        if not obj:
            raise RuntimeError("CreateSecAccessObj 返回空指针")
        self._obj: int = int(obj)

        self._cb_type = ctypes.CFUNCTYPE(None, ctypes.c_int)
        # Keep a strong reference for the lifetime of the object; otherwise
        # the SDK would call a freed trampoline.
        self._status_cb = self._cb_type(self._on_status_callback)

        self._fn = {}
        missing = []
        for key, symbol in SYMBOLS.items():
            try:
                fn = getattr(self._lib, symbol)
            except AttributeError:
                missing.append(symbol)
                continue
            self._fn[key] = fn
        if missing:
            raise RuntimeError("SDK 缺少符号: " + ", ".join(missing))
        self._configure_functions()

    # -- ctypes signatures -------------------------------------------------
    def _configure_functions(self) -> None:
        void_p = ctypes.c_void_p
        c_char_p = ctypes.c_char_p
        c_int = ctypes.c_int
        c_uint = ctypes.c_uint
        c_bool = ctypes.c_bool

        spec = {
            "Init": (c_int, [void_p]),
            "Uninit": (c_int, [void_p]),
            "Connect": (c_int, [void_p, c_char_p, c_int]),
            "Login": (c_int, [void_p, c_char_p, c_char_p]),
            "SMSCodeRequest": (c_int, [void_p]),
            "SMSCodeVerify": (c_int, [void_p, c_char_p]),
            "VerifyOPTCode": (c_int, [void_p, c_char_p]),
            "SMSGetPhoneNumber": (c_char_p, [void_p]),
            "GetOPTSecretKey": (c_char_p, [void_p]),
            "StartTunnel": (c_int, [void_p]),
            "Logout": (c_int, [void_p]),
            "GetErrorInfo": (c_char_p, [void_p]),
            "SetServerAddr": (None, [void_p, c_char_p]),
            "SetServerPort": (None, [void_p, c_int]),
            "SetAccount": (None, [void_p, c_char_p]),
            "SetPwd": (None, [void_p, c_char_p]),
            "SetGMMode": (None, [void_p, c_int]),
            "SetRememberPwdMode": (None, [void_p, c_bool]),
            "SetSSLvpnStatusNotifyFunc": (None, [void_p, self._cb_type]),
            "GetVirtualAddr": (c_char_p, [void_p]),
            "GetLocalAddr": (c_char_p, [void_p]),
            "GetMask": (c_char_p, [void_p]),
            "GetDns": (c_char_p, [void_p]),
            "GetRouteInfoNums": (c_int, [void_p]),
            "GetRouteInfo": (
                c_int,
                [
                    void_p,
                    c_uint,
                    ctypes.POINTER(c_char_p),
                    ctypes.POINTER(c_char_p),
                    ctypes.POINTER(c_uint),
                ],
            ),
            "GetSendBytes": (c_char_p, [void_p]),
            "GetRecvBytes": (c_char_p, [void_p]),
            "GetRunTunDuration": (c_char_p, [void_p]),
            "GetSDKVersion": (c_char_p, [void_p]),
            "GetGMMode": (c_int, [void_p]),
            "GetPwd": (c_char_p, [void_p]),
            "GetNextAuth": (c_int, [void_p]),
            "GetSecondLoginNextAuth": (c_int, [void_p]),
            "GetCurrentSessionConnectCertInfo": (
                c_bool,
                [
                    void_p,
                    ctypes.POINTER(c_char_p),
                    ctypes.POINTER(c_int),
                    ctypes.POINTER(c_char_p),
                    ctypes.POINTER(c_char_p),
                    ctypes.POINTER(c_char_p),
                ],
            ),
            "AddCertInfo": (c_bool, [void_p, c_char_p, c_char_p, c_char_p, c_char_p, c_char_p]),
        }
        for key, (restype, argtypes) in spec.items():
            fn = self._fn[key]
            fn.restype = restype
            fn.argtypes = argtypes


    # -- callback plumbing -------------------------------------------------
    def _on_status_callback(self, status: int) -> None:
        self._last_status = int(status)
        listener = self._status_listener
        if listener is not None:
            try:
                listener(int(status))
            except Exception:
                # Never let a listener exception unwind into C++ code.
                pass

    def set_status_listener(self, listener: Optional[Callable[[int], None]]) -> None:
        self._status_listener = listener

    def status_callback(self) -> Optional[int]:
        return self._last_status

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _decode(value: Optional[bytes]) -> str:
        if value is None:
            return ""
        try:
            return value.decode("utf-8", "replace")
        except Exception:
            return ""

    def _call_int(self, key: str, *args) -> int:
        with self._lock:
            try:
                return int(self._fn[key](self._obj, *args))
            except Exception:
                return -1

    def _call_str(self, key: str) -> str:
        with self._lock:
            try:
                return self._decode(self._fn[key](self._obj))
            except Exception:
                return ""

    # -- high-level API used by the daemon ---------------------------------
    def init(self) -> int:
        rc = self._call_int("Init")
        # Register after Init so the SDK's initialization cannot drop the
        # callback; keep the CFUNCTYPE reference alive for the object lifetime.
        with self._lock:
            try:
                self._fn["SetSSLvpnStatusNotifyFunc"](self._obj, self._status_cb)
            except Exception:
                pass
        return rc

    def uninit(self) -> int:
        return self._call_int("Uninit")

    def set_link(self, host: str, port: int, edition: str, username: str, password: str) -> None:
        with self._lock:
            self._fn["SetServerAddr"](self._obj, host.encode("utf-8"))
            self._fn["SetServerPort"](self._obj, int(port))
            self._fn["SetAccount"](self._obj, username.encode("utf-8"))
            self._fn["SetPwd"](self._obj, password.encode("utf-8"))
            self._fn["SetGMMode"](self._obj, int(gm_mode_for_edition(edition)))
            # Do not let the SDK persist the password into config.xml; our
            # daemon keeps credentials in its own 0600 secrets.json.
            self._fn["SetRememberPwdMode"](self._obj, False)

    def connect(self, host: str, port: int) -> int:
        return self._call_int("Connect", host.encode("utf-8"), int(port))

    def login(self, username: str, password: str) -> int:
        return self._call_int("Login", username.encode("utf-8"), password.encode("utf-8"))

    def sms_request(self) -> int:
        return self._call_int("SMSCodeRequest")

    def sms_verify(self, code: str) -> int:
        return self._call_int("SMSCodeVerify", code.encode("utf-8"))

    def otp_verify(self, code: str) -> int:
        return self._call_int("VerifyOPTCode", code.encode("utf-8"))

    def sms_phone(self) -> str:
        return self._call_str("SMSGetPhoneNumber")

    def opt_secret(self) -> str:
        return self._call_str("GetOPTSecretKey")

    def start_tunnel(self) -> int:
        return self._call_int("StartTunnel")

    def logout(self) -> int:
        return self._call_int("Logout")

    def error_info(self) -> str:
        return self._call_str("GetErrorInfo")

    def virtual_addr(self) -> str:
        return self._call_str("GetVirtualAddr")

    def local_addr(self) -> str:
        return self._call_str("GetLocalAddr")

    def mask(self) -> str:
        return self._call_str("GetMask")

    def dns(self) -> str:
        return self._call_str("GetDns")

    def route_count(self) -> int:
        return self._call_int("GetRouteInfoNums")

    def routes(self) -> List[dict]:
        out: List[dict] = []
        with self._lock:
            try:
                count = int(self._fn["GetRouteInfoNums"](self._obj))
            except Exception:
                return out
            if count < 0 or count > 4096:
                return out
            target = ctypes.c_char_p()
            mask = ctypes.c_char_p()
            metric = ctypes.c_uint()
            get = self._fn["GetRouteInfo"]
            for index in range(count):
                target.value = None
                mask.value = None
                metric.value = 0
                try:
                    rc = int(
                        get(
                            self._obj,
                            ctypes.c_uint(index),
                            ctypes.byref(target),
                            ctypes.byref(mask),
                            ctypes.byref(metric),
                        )
                    )
                except Exception:
                    continue
                if not rc:
                    # GetRouteInfo returns bool: true = entry returned.
                    continue
                t = self._decode(target.value)
                m = self._decode(mask.value)
                if not t and not m:
                    continue
                out.append({"target": t, "mask": m, "metric": int(metric.value)})
        return out

    def send_bytes(self) -> str:
        return self._call_str("GetSendBytes")

    def recv_bytes(self) -> str:
        return self._call_str("GetRecvBytes")

    def duration(self) -> str:
        return self._call_str("GetRunTunDuration")

    def sdk_version(self) -> str:
        return self._call_str("GetSDKVersion")

    def next_auth(self) -> int:
        return self._call_int("GetNextAuth")

    def second_login_auth(self) -> int:
        return self._call_int("GetSecondLoginNextAuth")

    def gm_mode(self) -> int:
        return self._call_int("GetGMMode")

    # -- certificate first-use (TOFU) -------------------------------------
    def current_session_cert_info(self):
        """Return the certificate the gateway presented after Connect rc=7."""
        with self._lock:
            host = ctypes.c_char_p()
            port = ctypes.c_int(0)
            issuer = ctypes.c_char_p()
            subject = ctypes.c_char_p()
            fingerprint = ctypes.c_char_p()
            try:
                ok = self._fn["GetCurrentSessionConnectCertInfo"](
                    self._obj,
                    ctypes.byref(host),
                    ctypes.byref(port),
                    ctypes.byref(issuer),
                    ctypes.byref(subject),
                    ctypes.byref(fingerprint),
                )
            except Exception:
                return None
            if not ok or not fingerprint.value:
                return None
            return {
                "host": self._decode(host.value),
                "port": int(port.value),
                "issuer": self._decode(issuer.value),
                "subject": self._decode(subject.value),
                "fingerprint": self._decode(fingerprint.value),
            }

    def add_cert_info(self, host: str, port, issuer: str, subject: str, fingerprint: str) -> bool:
        with self._lock:
            try:
                return bool(
                    self._fn["AddCertInfo"](
                        self._obj,
                        str(host).encode("utf-8"),
                        str(port).encode("utf-8"),
                        str(issuer).encode("utf-8"),
                        str(subject).encode("utf-8"),
                        str(fingerprint).encode("utf-8"),
                    )
                )
            except Exception:
                return False

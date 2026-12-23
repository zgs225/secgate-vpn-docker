#!/usr/bin/env bash
# 启动 Xvfb + openbox + x11vnc + noVNC + microsocks + 控制面守护进程（secgated），
# 然后按 SECGATE_GUI 拉起 SecGate Access 图形客户端（默认 1；0 = 无头模式）。
set -uo pipefail

export DISPLAY="${DISPLAY:-:1}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/runtime-root}"
export HOME="${HOME:-/root}"
SCREEN="${SCREEN:-1280x800x24}"

# 控制面路径（与 secgated / secgate-ctl 的默认值一致，env 可覆盖）
export SECGATE_RUNTIME_DIR="${SECGATE_RUNTIME_DIR:-/opt/sslvpnclient/runtime}"
RUNTIME_DIR="$SECGATE_RUNTIME_DIR"
CONTROL_DIR="$RUNTIME_DIR/secgate"
export SECGATE_SOCKET="${SECGATE_SOCKET:-$CONTROL_DIR/control.sock}"
SECGATED_BIN="${SECGATED_BIN:-/usr/local/bin/secgated}"
GUI_BIN="${GUI_BIN:-/opt/sslvpnclient/files/bin/sslvpn}"
LOG_DIR="/opt/sslvpnclient/log"

# 1 = 原有行为（起 GUI 并崩溃自启）；0 = 不起 GUI，只跑 X/noVNC/控制接口
SECGATE_GUI="${SECGATE_GUI:-1}"

mkdir -p "$XDG_RUNTIME_DIR" "$LOG_DIR" "$CONTROL_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
chmod 700 "$CONTROL_DIR" 2>/dev/null || true

log() { echo "[entrypoint] $*"; }

PIDS=()
SHUTTING_DOWN=0
track() { PIDS+=("$1"); }

# 可选：显式指定容器 DNS（逗号分隔）。登录后网关下发的路由可能把宿主 DNS 所在网段
# 也吞进 tun0，或者宿主 DNS 返回 fake-ip（198.18.x.x）——两种情况 microsocks 拿域名
# 去解析都会挂起（表现为 SOCKS5 域名请求超时、换 IP 直连又正常）。
if [ -n "${DNS_SERVERS:-}" ]; then
    {
        for ns in ${DNS_SERVERS//,/ }; do printf 'nameserver %s\n' "$ns"; done
        printf 'options timeout:2 attempts:2\n'
    } > /etc/resolv.conf
    log "已写入容器 DNS: $(tr '\n' ' ' </etc/resolv.conf)"
fi

if [ -f /opt/sslvpnclient/.client-version ]; then
    log "客户端版本 $(cat /opt/sslvpnclient/.client-version)（$(uname -m)）"
fi

cleanup() {
    [ "$SHUTTING_DOWN" = "1" ] && return 0
    SHUTTING_DOWN=1
    trap '' TERM INT
    log "收到退出信号，清理子进程"

    # 先 TERM 已知子进程
    local pid
    for pid in "${PIDS[@]:-}"; do
        [ -n "${pid:-}" ] && kill -TERM "$pid" 2>/dev/null || true
    done
    # 名字兜底：子 shell 里的 sslvpn / sleep、退出时被 re-parent 的进程不会在 PIDS 里
    pkill -TERM -f 'files/bin/sslvpn' 2>/dev/null || true
    pkill -TERM -f 'secgated' 2>/dev/null || true
    pkill -TERM -x microsocks 2>/dev/null || true
    pkill -TERM -f 'websockify' 2>/dev/null || true
    pkill -TERM -x x11vnc 2>/dev/null || true
    pkill -TERM -x openbox 2>/dev/null || true
    pkill -TERM -x Xvfb 2>/dev/null || true

    # 最多等 3 秒（docker stop 默认 10 秒），避免卡满超时被 SIGKILL
    local i alive
    for i in $(seq 1 30); do
        alive=0
        for pid in "${PIDS[@]:-}"; do
            if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
                alive=1
            fi
        done
        [ "$alive" = "0" ] && break
        sleep 0.1
    done
    # 还活着的直接 KILL
    for pid in "${PIDS[@]:-}"; do
        [ -n "${pid:-}" ] && kill -KILL "$pid" 2>/dev/null || true
    done
    pkill -KILL -f 'files/bin/sslvpn' 2>/dev/null || true
    pkill -KILL -f 'secgated' 2>/dev/null || true
    pkill -KILL -x microsocks 2>/dev/null || true
    pkill -KILL -f 'websockify' 2>/dev/null || true
    pkill -KILL -x x11vnc 2>/dev/null || true
    pkill -KILL -x openbox 2>/dev/null || true
    pkill -KILL -x Xvfb 2>/dev/null || true
    log "清理完成"
    return 0
}
trap cleanup EXIT
trap 'cleanup; exit 0' TERM INT

# 0) 清理上次容器运行（docker restart）残留的 X 锁：/tmp 在容器可写层里会跨 restart
#    保留，Xvfb 遇到 "Server is already active for display N" 会直接退出、GUI 崩溃循环。
DISP_NUM="${DISPLAY#:}"
DISP_NUM="${DISP_NUM%%.*}"
if [ -n "$DISP_NUM" ]; then
    mkdir -p /tmp/.X11-unix
    chmod 1777 /tmp/.X11-unix 2>/dev/null || true
    if pgrep -x Xvfb >/dev/null 2>&1; then
        log "警告：已有 Xvfb 在跑，跳过 X 锁清理（$DISPLAY）"
    else
        if [ -e "/tmp/.X${DISP_NUM}-lock" ] || [ -e "/tmp/.X11-unix/X${DISP_NUM}" ]; then
            log "清理残留的 X 锁 /tmp/.X${DISP_NUM}-lock、/tmp/.X11-unix/X${DISP_NUM}"
        fi
        rm -f "/tmp/.X${DISP_NUM}-lock" "/tmp/.X11-unix/X${DISP_NUM}"
    fi
fi

# 1) X 服务器（软件 GL，Qt Quick 不依赖真实 GPU）
log "启动 Xvfb $DISPLAY ($SCREEN)"
Xvfb "$DISPLAY" -screen 0 "$SCREEN" -nolisten tcp +extension GLX +render -noreset \
    >/tmp/xvfb.log 2>&1 &
track $!
for _ in $(seq 1 50); do
    xdpyinfo -display "$DISPLAY" >/dev/null 2>&1 && break
    sleep 0.2
done
xdpyinfo -display "$DISPLAY" >/dev/null 2>&1 && log "X 就绪" || log "警告：X 未就绪"

# 2) 窗口管理器（Qt 的对话框/弹窗需要，否则二次认证窗口可能不显示）
openbox >/tmp/openbox.log 2>&1 &
track $!

# 3) VNC + WebSocket 桥接（noVNC 默认页面 /vnc.html）
x11vnc -display "$DISPLAY" -forever -shared -nopw -rfbport 5900 \
       -noxdamage -repeat -quiet -o /tmp/x11vnc.log &
track $!
log "启动 noVNC http://0.0.0.0:6080/vnc.html"
websockify --web=/usr/share/novnc 6080 127.0.0.1:5900 >/tmp/websockify.log 2>&1 &
track $!

# 4) SOCKS5 出口（登录成功后容器内流量经 tun0 进内网）
microsocks -i 0.0.0.0 -p 1080 &
track $!

# 5) 控制面守护进程（持有厂商 SDK 会话 + Unix socket，供 secgate-ctl / MCP 调用）
if [ -x "$SECGATED_BIN" ]; then
    # 上次容器被强杀留下的 stale socket（没有 secgated 进程才删）
    if [ -S "$SECGATE_SOCKET" ] && ! pgrep -f 'secgated' >/dev/null 2>&1; then
        log "清理残留 socket $SECGATE_SOCKET"
        rm -f "$SECGATE_SOCKET"
    fi
    log "启动 secgated（socket: $SECGATE_SOCKET）"
    "$SECGATED_BIN" >>"$LOG_DIR/secgated.log" 2>&1 &
    track $!
    for _ in $(seq 1 50); do
        [ -S "$SECGATE_SOCKET" ] && break
        sleep 0.1
    done
    if [ -S "$SECGATE_SOCKET" ]; then
        log "secgated 就绪（socket: $SECGATE_SOCKET）"
    else
        log "警告：secgated 未在 5 秒内创建 socket（看 $LOG_DIR/secgated.log）"
    fi
else
    log "警告：未找到 $SECGATED_BIN，控制接口不可用"
fi

# 6) 图形客户端（容器内已是 root，官方 gui_start.sh 的 pkexec 不需要）
if [ "$SECGATE_GUI" = "0" ]; then
    log "SECGATE_GUI=0：跳过图形客户端（仍运行 Xvfb/noVNC/microsocks/控制接口）"
else
    log "启动 sslvpn 图形客户端"
    (
        while true; do
            "$GUI_BIN" >>"$LOG_DIR/gui.out" 2>&1
            rc=$?
            log "sslvpn 退出 (rc=$rc)，3 秒后重启"
            sleep 3
        done
    ) &
    track $!
fi

# 主循环：等任意子进程退出或收到信号。bash 的 wait 会被 trap 打断，
# 所以 SIGTERM 能立刻进入 cleanup（旧版前台 sslvpn 循环会卡满 10 秒被 SIGKILL）。
while [ "$SHUTTING_DOWN" = "0" ]; do
    wait -n 2>/dev/null || true
    [ "$SHUTTING_DOWN" = "1" ] && break
    if [ -z "$(jobs -rp 2>/dev/null)" ]; then
        log "警告：所有子进程已退出，容器保持存活（看上面日志）"
        sleep 30
    else
        sleep 1
    fi
done

#!/usr/bin/env bash
# SecGate 控制面真实容器集成测试（验证子代理 D）。
#
# 流程：构建镜像 -> 启动临时容器（临时 runtime/log/root-home + 127.0.0.1:16080）
# -> 检查 secgated / CLI / 权限 / 密码脱敏 / 非法参数 / 连接失败 / force&幂等
# -> MCP stdio 真容器联调 -> docker restart 回归与停止耗时 -> docker port/ss 监听面
# -> scripts/smoke-image.sh。
#
# 注意：
#   - 只操作名为 secgate-it-$$ 的临时容器与临时目录，不碰 secgate-gui、6080、1080。
#   - 失败时在 EXIT trap 里打印诊断日志并清理临时容器/目录（含容器 root 创建的文件）。
#   - 按控制面规范 §4，secrets.json 以 0600 保存 link_id -> 密码映射；密码绝不出现
#     在 API / links.json / state.json / 日志 / MCP 输出中。删除链路后 secrets.json 清空。
#
# 用法： ./tests/test_integration.sh
# 可选环境变量：SECGATE_TEST_IMAGE（默认 secgate-vpn-docker:test）、
#               SECGATE_TEST_PORT（默认 16080）

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 1

IMAGE="${SECGATE_TEST_IMAGE:-secgate-vpn-docker:test}"
PORT="${SECGATE_TEST_PORT:-16080}"
NAME=""
SOCK="/opt/sslvpnclient/runtime/secgate/control.sock"
SECRET='S3cret-Pass!'

TMP_DIR=""
RUNTIME_DIR=""
LOG_DIR=""
ROOT_HOME=""
CONTAINER_REGISTERED=0

PASS=0
FAIL=0
FAILED_DESCS=()
START_TS=$(date +%s)

pass() { PASS=$((PASS + 1)); printf '  \033[32m✔\033[0m %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); FAILED_DESCS+=("$1"); printf '  \033[31m✘\033[0m %s\n' "$1"; }
section() { printf '\n== %s\n' "$*"; }

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [ "${CONTAINER_REGISTERED:-0}" = "1" ] && [ -n "${NAME:-}" ]; then
    if [ "$FAIL" -gt 0 ] && docker inspect "$NAME" >/dev/null 2>&1; then
      echo "---- 失败诊断: docker logs $NAME (tail 40) ----" >&2
      docker logs "$NAME" 2>&1 | tail -40 >&2 || true
      if [ -n "${LOG_DIR:-}" ] && [ -f "$LOG_DIR/secgated.log" ]; then
        echo "---- 失败诊断: secgated.log (tail 40) ----" >&2
        tail -40 "$LOG_DIR/secgated.log" >&2 || true
      fi
    fi
    docker rm -f "$NAME" >/dev/null 2>&1 || true
  fi
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    if ! rm -rf "$TMP_DIR" 2>/dev/null; then
      # 容器以 root 写入的 runtime/secgate(700) 与 ~/.cache 在宿主机上不可直接删除，
      # 借用一次性容器按挂载点清理内容后再由宿主机删除顶层目录。
      docker run --rm -v "$TMP_DIR:/cleanup" --entrypoint /bin/sh "$IMAGE" \
        -c 'rm -rf /cleanup/* /cleanup/.[!.]* /cleanup/..?*' >/dev/null 2>&1 || true
      rm -rf "$TMP_DIR" 2>/dev/null || true
    fi
  fi
  return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------------------------------------------------------------------------
# 通用校验辅助
# ---------------------------------------------------------------------------

json_assert() {
  local desc="$1" expr="$2" data msg
  data=$(cat)
  if msg=$(printf '%s' "$data" | python3 -c '
import json, sys
raw = sys.stdin.read()
try:
    d = json.loads(raw)
except Exception as exc:
    print("JSON 解析失败: %s" % exc)
    sys.exit(1)
try:
    ok = bool(eval(sys.argv[1], {
        "d": d, "isinstance": isinstance, "len": len, "all": all,
        "any": any, "set": set, "sorted": sorted,
    }))
except Exception as exc:
    print("表达式错误: %s" % exc)
    sys.exit(1)
if not ok:
    print("断言为假; expr=%s; data=%s" % (
        sys.argv[1], json.dumps(d, ensure_ascii=False)[:500]))
    sys.exit(1)
' "$expr" 2>&1); then
    pass "$desc"
  else
    fail "$desc — ${msg//$'\n'/ }"
  fi
}

json_get() {
  local expr="$1" data
  data=$(cat)
  printf '%s' "$data" | python3 -c '
import json, sys
try:
    d = json.loads(sys.stdin.read())
    v = eval(sys.argv[1], {"d": d})
    print("" if v is None else v)
except Exception:
    print("")
' "$expr"
}

assert_text_absent() {
  # desc needle text
  local desc="$1" needle="$2" text="$3"
  if printf '%s' "$text" | grep -Fq -e "$needle"; then
    fail "$desc（输出含敏感值）"
  else
    pass "$desc"
  fi
}

assert_file_absent() {
  # desc needle file
  local desc="$1" needle="$2" file="$3"
  if [ ! -f "$file" ]; then
    fail "$desc（文件不存在: $file）"
    return
  fi
  if grep -Fq -e "$needle" "$file"; then
    fail "$desc（文件含敏感值）"
  else
    pass "$desc"
  fi
}

check_perm() {
  # desc path expected
  local desc="$1" path="$2" want="$3" got
  got=$(docker exec "$NAME" stat -c '%a' "$path" 2>/dev/null || echo "missing")
  if [ "$got" = "$want" ]; then
    pass "$desc ($want)"
  else
    fail "$desc: 实际=$got 期望=$want ($path)"
  fi
}

wait_daemon_ready() {
  local i out
  for i in $(seq 1 120); do
    if [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || echo false)" != "true" ]; then
      return 1
    fi
    if docker exec "$NAME" test -S "$SOCK" 2>/dev/null; then
      out=$(printf '%s\n' '{"id":1,"method":"vpn.get_status","params":{}}' | \
        docker exec -i "$NAME" /usr/local/bin/secgate-ctl rpc 2>/dev/null || true)
      if printf '%s' "$out" | grep -q '"ok":true'; then
        return 0
      fi
    fi
    sleep 0.5
  done
  return 1
}

wait_gui_health() {
  local i
  for i in $(seq 1 60); do
    if docker exec "$NAME" sh -c \
      'pgrep -x Xvfb >/dev/null 2>&1 && pgrep -f "[s]ecgated" >/dev/null 2>&1 && pgrep -f "[f]iles/bin/sslvpn" >/dev/null 2>&1 && xdpyinfo -display :1 >/dev/null 2>&1' \
      2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

call_rpc() {
  local payload="$1"
  RPC_OUT="$(printf '%s\n' "$payload" | \
    docker exec -i "$NAME" /usr/local/bin/secgate-ctl rpc 2>>"$TMP_DIR/rpc.err")"
  RPC_RC=$?
}

docker_logs_to() {
  local dest="$1"
  docker logs "$NAME" >"$dest" 2>&1 || true
}

# ---------------------------------------------------------------------------
# 1. 构建镜像
# ---------------------------------------------------------------------------

section "构建镜像 $IMAGE"
if ! command -v docker >/dev/null 2>&1; then
  echo "docker 不可用" >&2
  exit 1
fi
if ! TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/secgate-it.XXXXXX"); then
  echo "无法创建临时目录" >&2
  exit 1
fi
RUNTIME_DIR="$TMP_DIR/runtime"
LOG_DIR="$TMP_DIR/log"
ROOT_HOME="$TMP_DIR/root-home"
mkdir -p "$RUNTIME_DIR" "$LOG_DIR" "$ROOT_HOME"

BUILD_LOG="$TMP_DIR/build.log"
if docker build -t "$IMAGE" . >"$BUILD_LOG" 2>&1; then
  pass "docker build 成功（$IMAGE）"
else
  fail "docker build 失败"
  tail -80 "$BUILD_LOG" | sed 's/^/    /'
  exit 1
fi

# ---------------------------------------------------------------------------
# 2. 启动临时容器并检查基础健康
# ---------------------------------------------------------------------------

section "启动临时容器 $NAME"
NAME="secgate-it-$$"

if docker inspect "$NAME" >/dev/null 2>&1; then
  fail "临时容器名已存在: $NAME（拒绝碰其他容器）"
  exit 1
fi

run_args=(
  --detach --name "$NAME" --init
  -p "127.0.0.1:$PORT:6080"
  -e SECGATE_GUI=1
  -v "$RUNTIME_DIR:/opt/sslvpnclient/runtime"
  -v "$LOG_DIR:/opt/sslvpnclient/log"
  -v "$ROOT_HOME:/root"
)
if [ -e /dev/net/tun ]; then
  run_args+=(--device /dev/net/tun --cap-add NET_ADMIN)
fi

CONTAINER_REGISTERED=1
if docker run "${run_args[@]}" "$IMAGE" >"$TMP_DIR/run.out" 2>"$TMP_DIR/run.err"; then
  pass "容器已启动 ($NAME)"
else
  fail "docker run 启动失败"
  sed 's/^/    /' "$TMP_DIR/run.err" 2>/dev/null || true
  exit 1
fi

if wait_daemon_ready; then
  pass "secgated socket 就绪且 vpn.get_status 返回 ok=true"
else
  fail "secgated socket 未在 60s 内就绪"
fi

if wait_gui_health; then
  pass "健康状态：Xvfb+display、secgated、sslvpn 均存活"
else
  fail "健康状态检查失败（Xvfb/xdpyinfo/secgated/sslvpn）"
fi
sleep 1

if docker exec "$NAME" test -x /usr/local/bin/secgate-ctl; then
  pass "secgate-ctl 存在且可执行"
else
  fail "secgate-ctl 缺失或不可执行"
fi
if docker exec "$NAME" test -x /usr/local/bin/secgated; then
  pass "secgated 存在且可执行"
else
  fail "secgated 缺失或不可执行"
fi

docker_logs_to "$TMP_DIR/docker-start.log"
if grep -qiE 'Traceback \(most recent call last\)|secgated 启动失败|启动 secgated 失败|无法加载 SecGate SDK|secgated 已有一个实例|未找到 .*secgated|secgated 未在' "$TMP_DIR/docker-start.log"; then
  fail "docker logs 存在 Python traceback / secgated 启动失败"
  grep -inE 'Traceback|secgated 启动失败|启动 secgated 失败|无法加载 SecGate SDK|secgated 已有一个实例|未找到 .*secgated|secgated 未在' "$TMP_DIR/docker-start.log" | head -8 | sed 's/^/    /'
else
  pass "docker logs 无 Python traceback / secgated 启动失败"
fi
if grep -q 'secgated 就绪' "$TMP_DIR/docker-start.log"; then
  pass "docker logs 报告 secgated 就绪"
else
  fail "docker logs 未出现 secgated 就绪"
fi
if [ -f "$LOG_DIR/secgated.log" ]; then
  if grep -qiE 'Traceback \(most recent call last\)|启动 secgated 失败|无法加载 SecGate SDK|secgated 已有一个实例' "$LOG_DIR/secgated.log"; then
    fail "secgated.log 存在 traceback / 启动失败"
  else
    pass "secgated.log 无 traceback / 启动失败"
  fi
else
  fail "secgated.log 不存在"
fi

# ---------------------------------------------------------------------------
# 3. 初始状态与权限
# ---------------------------------------------------------------------------

section "初始 vpn.get_status 与运行时权限"
call_rpc '{"id":1,"method":"vpn.get_status","params":{}}'
if [ "$RPC_RC" -eq 0 ]; then
  pass "secgate-ctl rpc 退出码 0"
else
  fail "secgate-ctl rpc 退出码 $RPC_RC"
fi
json_assert "初始 get_status: ok=true, state=disconnected, tun_present=false" \
  "d.get('ok') is True and d['result']['state'] == 'disconnected' and d['result']['tunnel']['tun_present'] is False" <<<"$RPC_OUT"
json_assert "初始 get_status: daemon_running=true, sdk_loaded=true" \
  "d['result']['client']['daemon_running'] is True and d['result']['client']['sdk_loaded'] is True and isinstance(d['result']['client'].get('sdk_version'), str)" <<<"$RPC_OUT"
assert_text_absent "初始 get_status 输出不含密码" "$SECRET" "$RPC_OUT"

check_perm "runtime/secgate 目录权限" "/opt/sslvpnclient/runtime/secgate" "700"
check_perm "control.sock 权限" "/opt/sslvpnclient/runtime/secgate/control.sock" "600"
check_perm "links.json 初始权限" "/opt/sslvpnclient/runtime/secgate/links.json" "600"
check_perm "secrets.json 初始权限" "/opt/sslvpnclient/runtime/secgate/secrets.json" "600"
check_perm "state.json 初始权限" "/opt/sslvpnclient/runtime/secgate/state.json" "600"

# ---------------------------------------------------------------------------
# 4. CLI 创建/列表/校验/删除
# ---------------------------------------------------------------------------

section "CLI 创建 / 列表 / 校验 / 删除"
CREATE_ERR="$TMP_DIR/create.err"
out=$(printf '%s\n' "$SECRET" | docker exec -i "$NAME" /usr/local/bin/secgate-ctl create-link \
  --id office --name "Office VPN" --host vpn.example.com --port 443 --username alice \
  --password-stdin 2>"$CREATE_ERR")
rc=$?
if [ "$rc" -eq 0 ]; then
  pass "create-link 退出码 0"
else
  fail "create-link 退出码 $rc（期望 0）"
fi
json_assert "create-link 返回 office 摘要且 has_password=true" \
  "d.get('ok') is True and d['result']['created'] is True and d['result']['link']['id'] == 'office' and d['result']['link']['name'] == 'Office VPN' and d['result']['link']['host'] == 'vpn.example.com' and d['result']['link']['port'] == 443 and d['result']['link']['username'] == 'alice' and d['result']['link']['has_password'] is True" <<<"$out"
json_assert "create-link 响应无 password/passwd/pwd/secret 字段" \
  "all(k not in d['result']['link'] for k in ('password','passwd','pwd','secret'))" <<<"$out"
assert_text_absent "create-link stdout 不含明文密码" "$SECRET" "$out"
assert_file_absent "create-link stderr 不含明文密码" "$SECRET" "$CREATE_ERR"

LINKS_ERR="$TMP_DIR/links.err"
out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl links 2>"$LINKS_ERR")
rc=$?
if [ "$rc" -eq 0 ]; then
  pass "links 退出码 0"
else
  fail "links 退出码 $rc（期望 0）"
fi
json_assert "links 输出包含 office、has_password=true 且无密码字段" \
  "d.get('ok') is True and len(d['result']['links']) == 1 and d['result']['links'][0]['id'] == 'office' and d['result']['links'][0]['has_password'] is True and all(k not in d['result']['links'][0] for k in ('password','passwd','pwd'))" <<<"$out"
assert_text_absent "links 输出不含明文密码" "$SECRET" "$out"
assert_file_absent "links stderr 不含明文密码" "$SECRET" "$LINKS_ERR"

if docker exec "$NAME" cat /opt/sslvpnclient/runtime/secgate/links.json >"$TMP_DIR/links.json" 2>/dev/null; then
  pass "读取 links.json 成功"
else
  fail "读取 links.json 失败"
fi
json_assert "links.json 记录 office 且无 password 字段" \
  "isinstance(d.get('links'), list) and len(d['links']) == 1 and d['links'][0].get('id') == 'office' and all(k not in d['links'][0] for k in ('password','passwd','pwd'))" <"$TMP_DIR/links.json"
assert_file_absent "links.json 不含明文密码" "$SECRET" "$TMP_DIR/links.json"

if docker exec "$NAME" cat /opt/sslvpnclient/runtime/secgate/state.json >"$TMP_DIR/state.json" 2>/dev/null; then
  pass "读取 state.json 成功"
else
  fail "读取 state.json 失败"
fi
assert_file_absent "state.json 不含明文密码" "$SECRET" "$TMP_DIR/state.json"
json_assert "state.json 状态为 disconnected 且无活动连接" \
  "d.get('state') == 'disconnected' and d.get('active_link_id') is None and isinstance(d.get('operations'), list)" <"$TMP_DIR/state.json"

if docker exec "$NAME" cat /opt/sslvpnclient/runtime/secgate/secrets.json >"$TMP_DIR/secrets.json" 2>/dev/null; then
  pass "读取 secrets.json 成功"
else
  fail "读取 secrets.json 失败"
fi
# 规范 §4：secrets.json 是 link_id -> 密码映射（0600），是密码唯一落盘位置；
# API / links.json / state.json / 日志绝不返回。这里验证它确实被写入且不再对外泄露。
if grep -Fq -e "$SECRET" "$TMP_DIR/secrets.json"; then
  pass "secrets.json 按规范保存密码映射（仅 0600 文件）"
else
  fail "secrets.json 未保存密码映射"
fi

check_perm "创建后 links.json 权限" "/opt/sslvpnclient/runtime/secgate/links.json" "600"
check_perm "创建后 secrets.json 权限" "/opt/sslvpnclient/runtime/secgate/secrets.json" "600"
check_perm "创建后 state.json 权限" "/opt/sslvpnclient/runtime/secgate/state.json" "600"

docker_logs_to "$TMP_DIR/docker-after-create.log"
assert_file_absent "docker logs 不含明文密码" "$SECRET" "$TMP_DIR/docker-after-create.log"
assert_file_absent "secgated.log 不含明文密码" "$SECRET" "$LOG_DIR/secgated.log"

expect_cli_error() {
  local desc="$1" want_code="$2"
  shift 2
  local eout erc
  eout=$(docker exec "$NAME" /usr/local/bin/secgate-ctl create-link "$@" 2>/dev/null)
  erc=$?
  if [ "$erc" -eq 1 ]; then
    pass "$desc: 退出码 1"
  else
    fail "$desc: 退出码 $erc（期望 1）"
  fi
  json_assert "$desc: error.code=$want_code" \
    "d.get('ok') is False and d.get('error',{}).get('code') == '$want_code' and isinstance(d['error'].get('message'), str)" <<<"$eout"
}

expect_cli_error "非法 id 被拒绝" INVALID_ARGUMENT \
  --id Bad_ID --host vpn.example.com --username alice
expect_cli_error "非法 host 被拒绝" INVALID_ARGUMENT \
  --id badhost --host "bad host" --username alice
expect_cli_error "非法 port 被拒绝" INVALID_ARGUMENT \
  --id badport --host vpn.example.com --port 0 --username alice

out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl links 2>/dev/null)
json_assert "非法创建请求未写入链路" \
  "d.get('ok') is True and len(d['result']['links']) == 1 and d['result']['links'][0]['id'] == 'office'" <<<"$out"

out=$(printf '%s\n' "$SECRET" | docker exec -i "$NAME" /usr/local/bin/secgate-ctl create-link \
  --id office --host vpn.example.com --username alice --password-stdin 2>/dev/null)
rc=$?
if [ "$rc" -eq 1 ]; then
  pass "重名创建退出码 1"
else
  fail "重名创建退出码 $rc（期望 1）"
fi
json_assert "重名创建返回 LINK_EXISTS" \
  "d.get('ok') is False and d.get('error',{}).get('code') == 'LINK_EXISTS'" <<<"$out"

DEL_ERR="$TMP_DIR/delete.err"
out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl delete-link office 2>"$DEL_ERR")
rc=$?
if [ "$rc" -eq 0 ]; then
  pass "delete-link office 退出码 0"
else
  fail "delete-link office 退出码 $rc（期望 0）"
fi
json_assert "delete-link 返回 deleted=true, link_id=office, disconnected=false" \
  "d.get('ok') is True and d['result'].get('deleted') is True and d['result'].get('link_id') == 'office' and d['result'].get('disconnected') is False" <<<"$out"

out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl links 2>/dev/null)
json_assert "删除后 links 为空" \
  "d.get('ok') is True and d['result']['links'] == []" <<<"$out"

docker exec "$NAME" cat /opt/sslvpnclient/runtime/secgate/secrets.json >"$TMP_DIR/secrets_after_delete.json" 2>/dev/null || true
if grep -Fq -e "$SECRET" "$TMP_DIR/secrets_after_delete.json"; then
  fail "删除链路后 secrets.json 仍残留明文密码"
else
  pass "删除链路后 secrets.json 已清除明文密码"
fi

out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl delete-link no-such-link 2>/dev/null)
rc=$?
if [ "$rc" -eq 1 ]; then
  pass "删除不存在链路退出码 1"
else
  fail "删除不存在链路退出码 $rc（期望 1）"
fi
json_assert "删除不存在链路返回 LINK_NOT_FOUND" \
  "d.get('ok') is False and d.get('error',{}).get('code') == 'LINK_NOT_FOUND'" <<<"$out"

# ---------------------------------------------------------------------------
# 5. 连接失败路径
# ---------------------------------------------------------------------------

section "连接失败路径（127.0.0.1:1）"
out=$(printf '%s\n' "$SECRET" | docker exec -i "$NAME" /usr/local/bin/secgate-ctl create-link \
  --id unreach --name "Unreachable" --host 127.0.0.1 --port 1 --username bob \
  --password-stdin 2>/dev/null)
rc=$?
if [ "$rc" -eq 0 ]; then
  pass "创建 unreach 链路成功"
else
  fail "创建 unreach 链路失败 rc=$rc"
fi
json_assert "unreach 链路 has_password=true" \
  "d.get('ok') is True and d['result']['link']['id'] == 'unreach' and d['result']['link']['has_password'] is True" <<<"$out"

call_rpc '{"id":10,"method":"vpn.get_status","params":{}}'
PID_BEFORE=$(printf '%s' "$RPC_OUT" | json_get "d['result']['client']['daemon_pid']")
if [ -n "$PID_BEFORE" ]; then
  pass "记录失败前 daemon_pid=$PID_BEFORE"
else
  fail "无法获取失败前 daemon_pid"
fi

CONN_START=$(date +%s)
timeout 60 docker exec "$NAME" /usr/local/bin/secgate-ctl connect unreach --wait-seconds 20 \
  >"$TMP_DIR/connect.out" 2>"$TMP_DIR/connect.err"
CONN_RC=$?
CONN_SECS=$(( $(date +%s) - CONN_START ))
conn_out=$(cat "$TMP_DIR/connect.out" 2>/dev/null || true)
conn_err=$(cat "$TMP_DIR/connect.err" 2>/dev/null || true)

if [ "$CONN_RC" -eq 124 ]; then
  fail "connect 在 60s 内未返回（卡死）"
else
  pass "connect 在 ${CONN_SECS}s 内返回（rc=$CONN_RC）"
  json_assert "connect 响应为合法 JSON 协议对象" \
    "isinstance(d, dict) and isinstance(d.get('ok'), bool)" <<<"$conn_out"
  CONN_OK=$(printf '%s' "$conn_out" | json_get "d.get('ok')")
  if [ "$CONN_OK" = "False" ]; then
    json_assert "connect 返回 error 响应（未崩溃/未卡死）" \
      "d.get('ok') is False and isinstance(d.get('error',{}).get('code'), str) and bool(d['error']['code']) and isinstance(d.get('error',{}).get('message'), str)" <<<"$conn_out"
  elif [ "$CONN_OK" = "True" ]; then
    OP_STATE=$(printf '%s' "$conn_out" | json_get "d['result']['operation']['state'] if isinstance(d.get('result',{}).get('operation'), dict) else ''")
    if [ "$OP_STATE" = "running" ]; then
      OP_ID=$(printf '%s' "$conn_out" | json_get "d['result']['operation']['operation_id']")
      timeout 30 docker exec "$NAME" /usr/local/bin/secgate-ctl wait-operation "$OP_ID" --timeout-seconds 20 \
        >"$TMP_DIR/wait_op.out" 2>"$TMP_DIR/wait_op.err"
      WRC=$?
      if [ "$WRC" -eq 0 ]; then
        pass "connect 后 wait-operation 已返回"
      else
        fail "wait-operation 退出码 $WRC（超时/失败）"
      fi
      wait_out=$(cat "$TMP_DIR/wait_op.out" 2>/dev/null || true)
      json_assert "wait-operation: ok=true, timed_out=false, operation.state=failed 且含 error" \
        "d.get('ok') is True and d['result'].get('timed_out') is False and d['result']['operation']['state'] == 'failed' and isinstance(d['result']['operation'].get('error'), dict) and bool(d['result']['operation']['error'].get('code'))" <<<"$wait_out"
    elif [ "$OP_STATE" = "failed" ]; then
      json_assert "connect 返回 failed 操作且 error 非空" \
        "d.get('ok') is True and d['result']['operation']['state'] == 'failed' and isinstance(d['result']['operation'].get('error'), dict) and bool(d['result']['operation']['error'].get('code'))" <<<"$conn_out"
    else
      fail "connect 返回意外 operation.state=${OP_STATE:-<none>}"
    fi
  else
    fail "connect 响应 ok 字段非法"
  fi
fi
assert_text_absent "connect 输出不含明文密码" "$SECRET" "$conn_out"
assert_text_absent "connect stderr 不含明文密码" "$SECRET" "$conn_err"

call_rpc '{"id":11,"method":"vpn.get_status","params":{}}'
json_assert "失败后 daemon 存活，状态为 disconnected/error，无活动链路" \
  "d.get('ok') is True and d['result']['state'] in ('disconnected','error') and d['result']['client']['daemon_running'] is True and d['result']['active_link_id'] is None" <<<"$RPC_OUT"
json_assert "失败后状态含 last_error（已记录失败原因）" \
  "isinstance(d['result'].get('last_error'), dict) and bool(d['result']['last_error'].get('code'))" <<<"$RPC_OUT"
PID_AFTER=$(printf '%s' "$RPC_OUT" | json_get "d['result']['client']['daemon_pid']")
if [ -n "$PID_BEFORE" ] && [ "$PID_AFTER" = "$PID_BEFORE" ]; then
  pass "失败后 secgated 未重启（pid 仍为 $PID_BEFORE）"
else
  fail "失败后 daemon pid 变化或缺失（before=$PID_BEFORE after=$PID_AFTER）"
fi
if docker exec "$NAME" pgrep -f '[s]ecgated' >/dev/null 2>&1; then
  pass "失败后 secgated 进程仍存活"
else
  fail "失败后 secgated 进程不存在"
fi

out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl delete-link unreach 2>/dev/null)
rc=$?
if [ "$rc" -eq 0 ]; then
  pass "连接失败后可继续删除链路"
else
  fail "连接失败后 delete-link 退出码 $rc（期望 0）"
fi
json_assert "失败后删除 unreach 成功" \
  "d.get('ok') is True and d['result'].get('deleted') is True and d['result'].get('link_id') == 'unreach'" <<<"$out"

# ---------------------------------------------------------------------------
# 6. force 删除 + disconnect 幂等（纯 RPC）
# ---------------------------------------------------------------------------

section "force 删除 / 断开幂等（RPC）"
call_rpc '{"id":20,"method":"vpn.create_link","params":{"id":"force1","name":"Force","host":"force.example.com","port":8443,"edition":"international","username":"dave","password":"Force-Secret!1"}}'
json_assert "RPC create_link 创建 force1 成功" \
  "d.get('ok') is True and d['result']['link']['id'] == 'force1' and d['result']['link']['has_password'] is True" <<<"$RPC_OUT"
assert_text_absent "RPC create_link 响应不含密码" "Force-Secret!1" "$RPC_OUT"

DEL_REQ='{"id":21,"method":"vpn.delete_link","params":{"link_id":"force1","force":true,"idempotency_key":"it-force-del-1"}}'
call_rpc "$DEL_REQ"
json_assert "force 删除 force1 成功（deleted=true, link_id=force1）" \
  "d.get('ok') is True and d['result'].get('deleted') is True and d['result'].get('link_id') == 'force1' and d['result'].get('disconnected') is False" <<<"$RPC_OUT"
FORCE_DEL_FIRST="$RPC_OUT"
call_rpc "$DEL_REQ"
json_assert "force 删除相同 idempotency_key 重放返回相同结果" \
  "d.get('ok') is True and d.get('result') == $(printf '%s' "$FORCE_DEL_FIRST" | python3 -c 'import json,sys; print(repr(json.load(sys.stdin)["result"]))')" <<<"$RPC_OUT"

call_rpc '{"id":22,"method":"vpn.disconnect","params":{}}'
json_assert "disconnect 幂等：未连接时 ok=true already_disconnected=true" \
  "d.get('ok') is True and d['result'].get('disconnected') is True and d['result'].get('already_disconnected') is True and d['result'].get('operation') is None" <<<"$RPC_OUT"
call_rpc '{"id":23,"method":"vpn.disconnect","params":{"link_id":"force1"}}'
json_assert "disconnect 幂等（带不存在的 link_id）仍成功" \
  "d.get('ok') is True and d['result'].get('already_disconnected') is True and d['result'].get('operation') is None" <<<"$RPC_OUT"

out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl links 2>/dev/null)
json_assert "force 删除后 links 为空" \
  "d.get('ok') is True and d['result']['links'] == []" <<<"$out"
check_perm "force 删除后 links.json 权限仍为 600" "/opt/sslvpnclient/runtime/secgate/links.json" "600"
check_perm "force 删除后 secrets.json 权限仍为 600" "/opt/sslvpnclient/runtime/secgate/secrets.json" "600"
check_perm "force 删除后 state.json 权限仍为 600" "/opt/sslvpnclient/runtime/secgate/state.json" "600"

# ---------------------------------------------------------------------------
# 7. MCP 真容器联调
# ---------------------------------------------------------------------------

section "MCP stdio 真容器联调（SECGATE_CONTAINER=$NAME）"
MCP_LOG="$TMP_DIR/mcp_test.log"
python3 - "$NAME" "$REPO_ROOT" >"$MCP_LOG" 2>&1 <<'PY'
import json
import os
import select
import subprocess
import sys

container = sys.argv[1]
repo = sys.argv[2]
secret = "S3cret-Mcp!9"
script = os.path.join(repo, "control", "secgate_mcp.py")

env = os.environ.copy()
env["SECGATE_CONTAINER"] = container
env.pop("SECGATE_SOCKET", None)
env.pop("SECGATE_SSH_HOST", None)
env["PYTHONUNBUFFERED"] = "1"

proc = subprocess.Popen(
    [sys.executable, script],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    bufsize=0,
    env=env,
)

buf = b""
raw_lines = []
next_id = 1
failures = []


def check(cond, desc, detail=""):
    if cond:
        print("PASS\t" + desc)
    else:
        failures.append(desc)
        detail = str(detail).replace("\n", " ")[:260]
        print("FAIL\t" + desc + (("\t" + detail) if detail else ""))
    sys.stdout.flush()


def read_line(timeout=20.0):
    global buf
    fd = proc.stdout.fileno()
    deadline = None
    import time

    deadline = time.monotonic() + timeout
    while b"\n" not in buf:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("等待 MCP 响应超时")
        ready, _, _ = select.select([fd], [], [], remaining)
        if not ready:
            raise TimeoutError("等待 MCP 响应超时")
        chunk = os.read(fd, 65536)
        if not chunk:
            raise EOFError("MCP stdout 已关闭")
        buf += chunk
    line, _, buf = buf.partition(b"\n")
    text = line.decode("utf-8")
    raw_lines.append(text)
    return text


def send(obj):
    proc.stdin.write((json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
    proc.stdin.flush()


def request(method, params=None):
    global next_id
    msg_id = next_id
    next_id += 1
    msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        msg["params"] = params
    send(msg)
    line = read_line()
    try:
        resp = json.loads(line)
    except Exception as exc:
        raise AssertionError("非 JSON 响应: %s" % exc)
    check(resp.get("jsonrpc") == "2.0" and resp.get("id") == msg_id,
          f"JSON-RPC 响应 id={msg_id} method={method}", line)
    return resp


def tool_call(name, arguments):
    resp = request("tools/call", {"name": name, "arguments": arguments})
    result = resp.get("result")
    check(isinstance(result, dict), f"tools/call {name} 返回 result 对象", resp)
    if not isinstance(result, dict):
        return {}
    return result


try:
    init = request("initialize", {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "secgate-it", "version": "0.1"},
    })
    ir = init.get("result", {})
    check(ir.get("protocolVersion") == "2025-11-25"
          and ir.get("serverInfo", {}).get("name") == "secgate-vpn"
          and isinstance(ir.get("capabilities", {}).get("tools"), dict)
          and isinstance(ir.get("capabilities", {}).get("resources"), dict),
          "initialize 返回协议版本/能力/serverInfo", init)

    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    ping = request("ping", {})
    check(ping.get("result") == {}, "notifications/initialized 后 ping 返回 {}（通知无响应）", ping)

    tl = request("tools/list", {})
    tools = tl.get("result", {}).get("tools", [])
    names = [t.get("name") for t in tools if isinstance(t, dict)]
    expected = {
        "vpn_get_status", "vpn_list_links", "vpn_create_link", "vpn_delete_link",
        "vpn_connect_link", "vpn_disconnect_link", "vpn_submit_2fa",
        "vpn_request_sms_code", "vpn_wait_operation",
    }
    check(len(tools) == 9 and set(names) == expected and len(set(names)) == 9,
          "tools/list 恰好包含 9 个工具", names)
    schemas_ok = all(
        isinstance(t.get("inputSchema"), dict)
        and t["inputSchema"].get("type") == "object"
        and isinstance(t["inputSchema"].get("properties"), dict)
        for t in tools if isinstance(t, dict)
    ) and all(t.get("inputSchema", {}).get("required") == ["host", "username"]
              for t in tools if t.get("name") == "vpn_create_link")
    check(schemas_ok, "tools/list 的 inputSchema 为对象且必填项正确")

    res = tool_call("vpn_get_status", {})
    sc = res.get("structuredContent")
    check(not res.get("isError")
          and isinstance(sc, dict)
          and sc.get("state") == "disconnected"
          and sc.get("tunnel", {}).get("tun_present") is False
          and isinstance(res.get("content"), list)
          and json.loads(res["content"][0]["text"]) == sc,
          "MCP vpn_get_status: structuredContent 正确且 content 同步", res)

    res = tool_call("vpn_list_links", {})
    sc = res.get("structuredContent")
    check(not res.get("isError") and isinstance(sc, dict) and sc.get("links") == [],
          "MCP vpn_list_links: 初始为空且非 isError", res)

    res = tool_call("vpn_create_link", {
        "id": "mcp-link", "name": "MCP Link", "host": "vpn.example.com",
        "port": 443, "edition": "domestic", "username": "mcpuser",
        "password": secret,
    })
    sc = res.get("structuredContent", {})
    check(not res.get("isError")
          and sc.get("link", {}).get("id") == "mcp-link"
          and sc.get("link", {}).get("has_password") is True
          and "password" not in sc.get("link", {}),
          "MCP vpn_create_link 成功且响应无 password 字段", res)
    check(secret not in json.dumps(res, ensure_ascii=False),
          "MCP vpn_create_link 响应不含明文密码")

    res = tool_call("vpn_list_links", {})
    sc = res.get("structuredContent", {})
    links = sc.get("links", [])
    check(not res.get("isError")
          and len(links) == 1
          and links[0].get("id") == "mcp-link"
          and links[0].get("has_password") is True
          and all(k not in links[0] for k in ("password", "passwd", "pwd")),
          "MCP vpn_list_links 包含 mcp-link、has_password=true 且无密码字段", res)
    check(secret not in json.dumps(res, ensure_ascii=False),
          "MCP vpn_list_links 响应不含明文密码")

    rl = request("resources/list", {})
    rlist = rl.get("result", {}).get("resources", [])
    uris = {r.get("uri") for r in rlist if isinstance(r, dict)}
    check(uris == {"secgate://status", "secgate://links"},
          "resources/list 返回 status 与 links 两个资源", uris)

    rr = request("resources/read", {"uri": "secgate://status"})
    contents = rr.get("result", {}).get("contents", [])
    status_doc = json.loads(contents[0]["text"]) if contents else {}
    check(len(contents) == 1
          and contents[0].get("uri") == "secgate://status"
          and contents[0].get("mimeType") == "application/json"
          and status_doc.get("state") == "disconnected"
          and secret not in json.dumps(rr, ensure_ascii=False),
          "resources/read secgate://status 返回 disconnected JSON", rr)

    rr = request("resources/read", {"uri": "secgate://links"})
    contents = rr.get("result", {}).get("contents", [])
    links_doc = json.loads(contents[0]["text"]) if contents else {}
    check(len(contents) == 1
          and contents[0].get("uri") == "secgate://links"
          and any(l.get("id") == "mcp-link" and l.get("has_password") is True
                  for l in links_doc.get("links", []))
          and secret not in json.dumps(rr, ensure_ascii=False),
          "resources/read secgate://links 返回 mcp-link 且无密码", rr)

    res = tool_call("vpn_delete_link", {"link_id": "mcp-link"})
    sc = res.get("structuredContent", {})
    check(not res.get("isError")
          and sc.get("deleted") is True
          and sc.get("link_id") == "mcp-link"
          and secret not in json.dumps(res, ensure_ascii=False),
          "MCP vpn_delete_link 删除 mcp-link 成功", res)

    res = tool_call("vpn_delete_link", {"link_id": "mcp-link"})
    sc = res.get("structuredContent", {})
    err = sc.get("error", {}) if isinstance(sc, dict) else {}
    check(res.get("isError") is True
          and isinstance(sc, dict)
          and err.get("code") == "LINK_NOT_FOUND"
          and isinstance(res.get("content"), list)
          and secret not in json.dumps(res, ensure_ascii=False),
          "MCP vpn_delete_link 不存在链路返回 isError + LINK_NOT_FOUND", res)

    res = tool_call("vpn_list_links", {})
    sc = res.get("structuredContent")
    check(not res.get("isError") and isinstance(sc, dict) and sc.get("links") == [],
          "MCP 删除后 vpn_list_links 为空且服务仍可用", res)

    check(len(raw_lines) == next_id - 1,
          "MCP stdout 仅有 1:1 JSON-RPC 响应（无通知响应/多余输出）",
          "lines=%d expected=%d" % (len(raw_lines), next_id - 1))
    all_jsonrpc = all(isinstance(json.loads(line), dict) and json.loads(line).get("jsonrpc") == "2.0"
                      for line in raw_lines)
    check(all_jsonrpc, "MCP stdout 每行均为 JSON-RPC 2.0 对象")
    check(not any(secret in line for line in raw_lines),
          "MCP stdout 所有响应均不含明文密码")

except Exception as exc:
    check(False, "MCP 联调执行异常", "%s: %s" % (type(exc).__name__, exc))

finally:
    try:
        proc.stdin.close()
    except Exception:
        pass
    try:
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)

stderr_text = b""
try:
    stderr_text = proc.stderr.read() or b""
except Exception:
    pass
stderr_decoded = stderr_text.decode("utf-8", "replace")
check(proc.returncode == 0, "MCP 进程正常退出（rc=0）", "rc=%r" % (proc.returncode,))
check(secret not in stderr_decoded, "MCP stderr 不含明文密码")
check("secgate-mcp" in stderr_decoded, "MCP 有 stderr 日志且未污染 stdout")
# any leftover unparsed stdout bytes?
check(not buf.strip(), "MCP stdout 无多余残留输出", buf[:200])
sys.exit(1 if failures else 0)
PY
MCP_RC=$?
if [ -s "$MCP_LOG" ]; then
  while IFS=$'\t' read -r status desc detail; do
    case "$status" in
      PASS) pass "$desc" ;;
      FAIL) fail "$desc${detail:+ — $detail}" ;;
      *) : ;;
    esac
  done <"$MCP_LOG"
fi
if [ "$MCP_RC" -ne 0 ] && ! grep -q '^FAIL' "$MCP_LOG"; then
  fail "MCP 测试脚本异常退出 rc=$MCP_RC — $(tail -c 400 "$MCP_LOG" | tr '\n' ' ')"
fi
# MCP 密码也绝不能出现在容器日志或状态/链路文件中（防万一）。
MCP_SECRET='S3cret-Mcp!9'
docker_logs_to "$TMP_DIR/docker-after-mcp.log"
assert_file_absent "MCP 后 docker logs 不含 MCP 密码" "$MCP_SECRET" "$TMP_DIR/docker-after-mcp.log"
assert_file_absent "MCP 后 secgated.log 不含 MCP 密码" "$MCP_SECRET" "$LOG_DIR/secgated.log"
if docker exec "$NAME" cat /opt/sslvpnclient/runtime/secgate/state.json >"$TMP_DIR/mcp_state.json" 2>/dev/null; then
  assert_file_absent "MCP 后 state.json 不含 MCP 密码" "$MCP_SECRET" "$TMP_DIR/mcp_state.json"
else
  fail "读取 MCP 后 state.json 失败"
fi

# ---------------------------------------------------------------------------
# 8. 重启回归 + profiles 持久化
# ---------------------------------------------------------------------------

section "重启回归与 profiles 持久化"
out=$(printf '%s\n' "$SECRET" | docker exec -i "$NAME" /usr/local/bin/secgate-ctl create-link \
  --id persist --name "Persist Link" --host vpn.example.com --username carol \
  --password-stdin 2>/dev/null)
rc=$?
if [ "$rc" -eq 0 ]; then
  pass "重启前创建 persist 链路成功"
else
  fail "重启前创建 persist 链路失败 rc=$rc"
fi
json_assert "重启前 persist has_password=true" \
  "d.get('ok') is True and d['result']['link']['id'] == 'persist' and d['result']['link']['has_password'] is True" <<<"$out"

RESTART_OUT="$TMP_DIR/restart.out"
RESTART_ERR="$TMP_DIR/restart.err"
timeout 60 docker restart -t 10 "$NAME" >"$RESTART_OUT" 2>"$RESTART_ERR"
RESTART_RC=$?
if [ "$RESTART_RC" -eq 0 ]; then
  pass "docker restart 成功"
else
  fail "docker restart 失败 rc=$RESTART_RC — $(cat "$RESTART_ERR" 2>/dev/null | tr '\n' ' ')"
fi

if wait_daemon_ready; then
  pass "重启后 secgated socket/RPC 就绪"
else
  fail "重启后 secgated socket 未就绪"
fi
if wait_gui_health; then
  pass "重启后健康状态：Xvfb+display、secgated、sslvpn 均存活"
else
  fail "重启后健康状态检查失败"
fi
sleep 1

if docker exec "$NAME" pgrep -x Xvfb >/dev/null 2>&1; then
  pass "重启后 Xvfb 仍在运行"
else
  fail "重启后 Xvfb 未运行"
fi
if docker exec "$NAME" xdpyinfo -display :1 >/dev/null 2>&1; then
  pass "重启后 X display :1 可用"
else
  fail "重启后 X display :1 不可用"
fi

docker_logs_to "$TMP_DIR/docker-after-restart.log"
if grep -qiE 'Traceback \(most recent call last\)|secgated 启动失败|启动 secgated 失败|无法加载 SecGate SDK|secgated 已有一个实例|未找到 .*secgated|secgated 未在|Server is already active for display|X 未就绪|所有子进程已退出' "$TMP_DIR/docker-after-restart.log"; then
  fail "重启后 docker logs 存在 traceback / X 锁冲突 / 子进程退出"
  grep -inE 'Traceback|secgated 启动失败|启动 secgated 失败|无法加载 SecGate SDK|secgated 已有一个实例|未找到 .*secgated|secgated 未在|Server is already active for display|X 未就绪|所有子进程已退出' "$TMP_DIR/docker-after-restart.log" | head -8 | sed 's/^/    /'
else
  pass "重启后 docker logs 无 traceback / X 锁冲突 / 子进程退出"
fi
xvfb_log=$(docker exec "$NAME" cat /tmp/xvfb.log 2>/dev/null || true)
if printf '%s' "$xvfb_log" | grep -qiE 'Server is already active|Fatal server error|Cannot establish'; then
  fail "重启后 /tmp/xvfb.log 存在 X 启动错误 — $(printf '%s' "$xvfb_log" | grep -iE 'already active|Fatal|Cannot establish' | head -2 | tr '\n' ' ')"
else
  pass "重启后 /tmp/xvfb.log 无 X 锁冲突/致命错误"
fi

out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl links 2>/dev/null)
rc=$?
if [ "$rc" -eq 0 ]; then
  pass "重启后 links 退出码 0"
else
  fail "重启后 links 退出码 $rc"
fi
json_assert "重启后 profiles 持久化：persist 存在且 has_password=true" \
  "d.get('ok') is True and any(l.get('id') == 'persist' and l.get('name') == 'Persist Link' and l.get('username') == 'carol' and l.get('has_password') is True for l in d['result']['links'])" <<<"$out"
assert_text_absent "重启后 links 输出不含明文密码" "$SECRET" "$out"

STATUS_ERR="$TMP_DIR/status.err"
out=$(docker exec "$NAME" /usr/local/bin/secgate-ctl status 2>"$STATUS_ERR")
rc=$?
if [ "$rc" -eq 0 ]; then
  pass "重启后 secgate-ctl status 退出码 0"
else
  fail "重启后 secgate-ctl status 退出码 $rc（期望 0）"
fi
json_assert "重启后 status: ok=true, disconnected, tun_present=false, sdk_loaded=true" \
  "d.get('ok') is True and d['result']['state'] == 'disconnected' and d['result']['tunnel']['tun_present'] is False and d['result']['client']['daemon_running'] is True and d['result']['client']['sdk_loaded'] is True" <<<"$out"
assert_text_absent "重启后 status 输出不含明文密码" "$SECRET" "$out"

check_perm "重启后 runtime/secgate 目录权限" "/opt/sslvpnclient/runtime/secgate" "700"
check_perm "重启后 control.sock 权限" "/opt/sslvpnclient/runtime/secgate/control.sock" "600"
check_perm "重启后 links.json 权限" "/opt/sslvpnclient/runtime/secgate/links.json" "600"
check_perm "重启后 secrets.json 权限" "/opt/sslvpnclient/runtime/secgate/secrets.json" "600"
check_perm "重启后 state.json 权限" "/opt/sslvpnclient/runtime/secgate/state.json" "600"
assert_file_absent "重启后 docker logs 不含明文密码" "$SECRET" "$TMP_DIR/docker-after-restart.log"
assert_file_absent "重启后 secgated.log 不含明文密码" "$SECRET" "$LOG_DIR/secgated.log"
if docker exec "$NAME" cat /opt/sslvpnclient/runtime/secgate/links.json >"$TMP_DIR/links_after_restart.json" 2>/dev/null; then
  assert_file_absent "重启后 links.json 不含明文密码" "$SECRET" "$TMP_DIR/links_after_restart.json"
else
  fail "读取重启后 links.json 失败"
fi

# ---------------------------------------------------------------------------
# 9. 端口 / 监听面检查
# ---------------------------------------------------------------------------

section "端口与容器内 TCP 监听面检查"
ports=$(docker port "$NAME" 2>&1 || true)
expected_port="6080/tcp -> 127.0.0.1:$PORT"
if [ "$(printf '%s\n' "$ports" | sed '/^$/d')" = "$expected_port" ]; then
  pass "docker port 仅映射临时 noVNC 端口：$expected_port"
else
  fail "docker port 异常 — 实际: $(printf '%s' "$ports" | tr '\n' ' ')"
fi

ss_out=$(docker exec "$NAME" ss -ltnpH 2>&1 || true)
ss_msg=$(printf '%s' "$ss_out" | python3 -c '
import re, sys
raw = sys.stdin.read()
ports = set()
bad = []
for line in raw.splitlines():
    if not line.strip():
        continue
    parts = line.split()
    if len(parts) < 4:
        bad.append(line)
        continue
    m = re.search(r":(\d+)$", parts[3])
    if not m:
        bad.append(line)
        continue
    ports.add(int(m.group(1)))
extra = ports - {1080, 5900, 6080}
control = [l for l in raw.splitlines() if re.search(r"secgated|secgate-ctl|python", l)]
if extra or bad or control:
    print("ports=%s extra=%s bad=%s" % (sorted(ports), sorted(extra), (bad + control)[:2]))
    sys.exit(1)
print("ports=%s" % sorted(ports))
' 2>&1)
if [ $? -eq 0 ]; then
  pass "容器内 ss -ltnp 仅原有 TCP 监听端口 (${ss_msg})"
else
  fail "容器内存在额外/控制 TCP 监听 (${ss_msg})"
fi

# ---------------------------------------------------------------------------
# 10. 停止耗时
# ---------------------------------------------------------------------------

section "停止耗时"
STOP_START_NS=$(date +%s%N)
timeout 15 docker stop -t 10 "$NAME" >"$TMP_DIR/stop.out" 2>"$TMP_DIR/stop.err"
STOP_RC=$?
STOP_END_NS=$(date +%s%N)
STOP_MS=$(( (STOP_END_NS - STOP_START_NS) / 1000000 ))
if [ "$STOP_RC" -ne 0 ]; then
  fail "docker stop 失败 rc=$STOP_RC（耗时 ${STOP_MS}ms）"
elif [ "$STOP_MS" -lt 5000 ]; then
  pass "docker stop 耗时 ${STOP_MS}ms (<5s)"
else
  if [ "$STOP_MS" -gt 8000 ]; then
    fail "docker stop 耗时 ${STOP_MS}ms（>8s 失败）"
  else
    fail "docker stop 耗时 ${STOP_MS}ms（未达到 <5s 目标）"
  fi
fi
run_state=$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || echo unknown)
if [ "$run_state" = "false" ]; then
  pass "容器已停止（State.Running=false）"
else
  fail "docker stop 后容器仍运行（State.Running=$run_state）"
fi

# 清掉临时容器，释放端口给 smoke 脚本。
docker rm -f "$NAME" >/dev/null 2>&1 || true
CONTAINER_REGISTERED=0

# ---------------------------------------------------------------------------
# 11. smoke-image.sh
# ---------------------------------------------------------------------------

section "运行 scripts/smoke-image.sh $IMAGE"
SMOKE_LOG="$TMP_DIR/smoke.log"
SMOKE_PORT="$PORT" timeout 300 ./scripts/smoke-image.sh "$IMAGE" >"$SMOKE_LOG" 2>&1
SMOKE_RC=$?
if [ "$SMOKE_RC" -eq 0 ]; then
  pass "scripts/smoke-image.sh 通过"
else
  fail "scripts/smoke-image.sh 失败（rc=$SMOKE_RC）"
  tail -60 "$SMOKE_LOG" | sed 's/^/    /'
fi

# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------

TOTAL_SECS=$(( $(date +%s) - START_TS ))
echo
if [ "$FAIL" -eq 0 ]; then
  printf '\033[32m== 集成测试全部通过：%d 项，耗时 %ds\033[0m\n' "$PASS" "$TOTAL_SECS"
  exit 0
else
  printf '\033[31m== 集成测试失败：通过 %d，失败 %d，耗时 %ds\033[0m\n' "$PASS" "$FAIL" "$TOTAL_SECS"
  for d in "${FAILED_DESCS[@]}"; do
    printf '  - %s\n' "$d"
  done
  exit 1
fi

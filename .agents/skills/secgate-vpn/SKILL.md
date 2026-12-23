---
name: secgate-vpn
description: 操作 SecGate VPN 容器：查询连接状态、管理 link、连接/断开、提交短信/OTP 二次认证；用于访问内网/堡垒机或排障。
---

# SecGate VPN 控制

本 skill 配合 `secgate-vpn` MCP 服务器使用，控制宿主机上的 SecGate VPN 容器（默认
`secgate-gui`）。MCP 工具名在 pi 中带前缀 `mcp__secgate-vpn__`，在本文中简写为
`vpn_*`。

## 前置条件

1. 容器已启动且健康：`docker ps --filter name=<container>`，或让用户确认 `make up` 已完成。
2. 已配置 `secgate-vpn` MCP 服务器（`scripts/agent-setup.sh --check` 可校验配置）。
3. 先做只读查询（`vpn_get_status`、`vpn_list_links`），再决定是否写操作。
4. 只使用本文列出的工具和变量；不要猜测网关地址、账号、link id 或验证码。

## 工具映射

| 工具 | 用途 |
|---|---|
| `vpn_get_status` | 读取状态：`state`、隧道（`tun_present`/虚拟 IP/掩码/DNS/路由/收发字节）、`active_link_id`、`pending_challenge`、`last_error`；可选 `include_routes`、`include_events` |
| `vpn_list_links` | 列出保存的 link（只返回 `has_password`，永不含密码） |
| `vpn_create_link` | 新建/保存 link：`host`、`port`、`edition`、`username`，可选 `name`、`id`、`password` |
| `vpn_delete_link` | 删除 link；`force=true` 会先断开当前连接 |
| `vpn_connect_link` | 连接指定 link，返回 `operation` 与 `session`；可能进入 `awaiting_2fa` |
| `vpn_disconnect_link` | 断开连接（幂等，可取消进行中的连接/2FA） |
| `vpn_submit_2fa` | 提交短信/OTP 验证码，绑定 `challenge_id` |
| `vpn_request_sms_code` | 重发当前短信挑战的验证码 |
| `vpn_wait_operation` | 等待后台 operation 到终态，最长 50 秒 |

Resources：`secgate://status`、`secgate://links`（只读，分别等价于 `vpn_get_status`、
`vpn_list_links`）。完整参数/返回/错误见 `references/tools.md`。

## 标准流程

1. **只读探测**：调用 `vpn_get_status` 和 `vpn_list_links`。确认 `state`、`active_link_id`
   与已保存的 link。
2. **确定 link**：
   - 如果 `vpn_list_links` 已有目标 link，直接复用。
   - 只有缺失时才调用 `vpn_create_link`。参数来源优先级：环境变量
     `SECGATE_GATEWAY_HOST`、`SECGATE_GATEWAY_PORT`、`SECGATE_EDITION`、`SECGATE_USERNAME`、
     `SECGATE_LINK_ID`（可选 `SECGATE_LINK_NAME`）；环境变量缺失时必须向用户询问，
     **绝不猜测或编造**。
   - 密码优先由用户在 `secgate-ctl` CLI 用 `--password-stdin` 预置，或用户已保存过密码；
     通过 MCP `vpn_create_link` 传 `password` 会进入模型 transcript，需先向用户说明。
3. **连接**：调用 `vpn_connect_link`（`link_id` 必填，可带 `wait_seconds` 0..20 观察进展）。
   - 返回 `awaiting_2fa` 时按下方 2FA 流程处理。
   - 若返回 `operation`，用 `vpn_wait_operation` 等待终态，不要盲目重复 connect。
4. **验证成功**：只有同时满足 `state == "connected"`、`tunnel.tun_present == true` 且
   `tunnel.route_count > 0`（或 `include_routes=true` 看到路由）才算连接成功；否则读取
   `last_error` 并参考 `references/troubleshooting.md`。
5. **断开**：调用 `vpn_disconnect_link`，幂等；确认 `state == "disconnected"`。
6. **删除**：仅在用户明确确认后调用 `vpn_delete_link`；只有连接中且用户同意先断开时才用
   `force=true`。

## 2FA（短信 / OTP）

1. `vpn_connect_link` 后若 `state == "awaiting_2fa"`，`pending_challenge` 会给出
   `challenge_id`、`kind`（`sms` / `otp` / `qaxid`）、`prompt`、`phone_hint`、`expires_at`、
   `attempts_remaining`、`sms_requested`。
2. `sms` 类型通常已自动发送一次；需要重发时调用 `vpn_request_sms_code`（可带
   `challenge_id`）。不要频繁重发。
3. 验证码来源二选一：
   - 向用户询问收到的验证码，用户输入后调用 `vpn_submit_2fa`（`challenge_id` + `code`）；
   - 或使用本机 secret provider（如 `rbw get "$SECGATE_RBW_ENTRY"`）在本地取码，
     **不要打印、不要回显到对话**，直接提交。
4. `vpn_submit_2fa` 的 challenge 一次性有效，默认 120 秒过期（`SECGATE_2FA_TTL`）、
   默认 3 次尝试（`SECGATE_2FA_MAX_ATTEMPTS`）。错误码：
   - `INVALID_2FA_CODE`：带 `details.attempts_remaining`，可让用户核对后重试；
   - `TOO_MANY_ATTEMPTS` / `CHALLENGE_EXPIRED`：挑战作废并回到 `disconnected`，重新
     `vpn_connect_link` 获取新 challenge；
   - `qaxid` 不支持通过 CLI/MCP 提交：`vpn_disconnect_link` 取消后，让用户在 noVNC 图形端
     人工完成（或改用图形端流程）。
5. 提交后等待 operation 终态，再按标准流程第 4 步验证隧道。

## 安全边界

- **绝不打印、回显或写入文件**：密码、OTP、验证码、token、cookie。不要把敏感值写进
  shell 历史、日志、命令参数（若必须使用 CLI，用 `--password-stdin` / `--code-stdin`）。
- **MCP 工具参数会进入模型 transcript**：`vpn_create_link` 的 `password`、`vpn_submit_2fa`
  的 `code`、`vpn_create_link` 的其余参数都会被记录。能走本地 CLI/stdin 或 `rbw` 时优先走
  本地路径；不要把密码贴进聊天。
- **`docker exec` / 容器控制 socket 等于完整 VPN 控制权**：不要对不可信输入暴露，不要
  把 `runtime/secgate/control.sock` 或 6080/1080 端口公开到公网。
- **GUI 与控制面不要同时使用**：`secgated` 持有厂商 SDK 的全局会话，noVNC 里手动登录会与
  后台连接冲突。Agent 全权接管时建议容器设 `SECGATE_GUI=0`（无头模式）；需要人工在
  noVNC 操作或处理 `qaxid` 时再保持 `SECGATE_GUI=1`。
- **删除/强制断开需用户确认**：不要自动 `vpn_delete_link --force` 或修改用户既有 link。
- **证书首次信任**：控制面默认 TOFU（首次连接自动信任网关证书并重试，`CODE_CONNECT_CERT_FIRST`
  rc=7）。如需人工核验证书，设 `SECGATE_TRUST_CERT_FIRST=0`，先在 GUI 里完成一次信任。
- **只访问你有权访问的网络**：遵守所在组织的安全策略。

## DNS 与内网访问

- 宿主机若跑 mihomo/clash fake-ip，域名可能被解析为 `198.18.x.x`（仅在跑 mihomo 的机器
  上有效）；容器内 DNS 也可能被网关路由或宿主 DNS 劫持，`getaddrinfo()` 超时。
- 需要真实内网 IP 时，用 DoH 查询：
  `curl 'https://dns.alidns.com/resolve?name=<host>&type=A'`。
- 拿到真实 IP 后通过 SOCKS5 显式解析访问：
  `curl --socks5 127.0.0.1:1080 --resolve <host>:<port>:<real-ip> https://<host>:<port>/`。
- 长期方案：给容器配置可达且返回真实 IP 的 DNS（`SECGATE_DNS_SERVERS` / 旧名
  `DNS_SERVERS`，写入容器 `/etc/resolv.conf`），或在 compose 里加 `extra_hosts` /
  容器 `/etc/hosts`。
- **不要硬编码真实内网地址**：只用 `<host>`、`<real-ip>`、`192.0.2.x` 等占位或 RFC5737
  示例地址。

## 变量表

| 变量 | 说明 |
|---|---|
| `SECGATE_CONTAINER` | 容器名，默认 `secgate-gui` |
| `SECGATE_GATEWAY_HOST` | VPN 网关主机名（不含协议），如 `vpn.example.com` |
| `SECGATE_GATEWAY_PORT` | 网关端口，默认 `443` |
| `SECGATE_EDITION` | 网关版本：`domestic` / `international` |
| `SECGATE_USERNAME` | 登录用户名 |
| `SECGATE_LINK_ID` | 保存的 link ID（如 `office`） |
| `SECGATE_LINK_NAME` | link 显示名（可选） |
| `SECGATE_BASTION_URL` | 堡垒机地址（占位 `https://bastion.example.com`） |
| `SECGATE_BASTION_HOST` | 堡垒机主机名（占位 `bastion.example.com`） |
| `SECGATE_DNS_SERVERS` | 容器 DNS 服务器（逗号分隔；旧名 `DNS_SERVERS` 仍兼容） |
| `SECGATE_IMAGE` | 镜像地址，如 `ghcr.io/zgs225/secgate-vpn-docker:latest` |
| `SECGATE_SSH_HOST` | 可选：通过 ssh 在远端执行 docker exec |
| `SECGATE_RBW_ENTRY` | 本机 rbw 条目名，**仅本地使用，永不提交** |

相关开关（非模板必填）：`SECGATE_GUI=0`（无头模式）、`SECGATE_TRUST_CERT_FIRST=0`
（关闭首次证书 TOFU）。部署脚本的兼容变量：`NAS_HOST`、`NAS_BASE`、`BIND_ADDR`、
`VNC_PORT`、`SOCKS_PORT`。

密码/OTP 永远不写入模板或仓库文件，只在运行时通过 stdin / 环境变量提供。

## 排障

错误码与常见现象（`CONTROL_UNAVAILABLE`、`GATEWAY_UNREACHABLE`、`AUTH_FAILED`、
`TUNNEL_FAILED`、证书 rc=7/TOFU、fake-ip DNS、2FA 过期、GUI 冲突、`SECGATE_GUI=0`）
见 `references/troubleshooting.md`。

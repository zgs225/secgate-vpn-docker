# SecGate VPN 排障

先做只读检查：`vpn_get_status` + `vpn_list_links`（或
`docker exec -i <container> /usr/local/bin/secgate-ctl status`）。不要在未确认前反复
connect / 删除 link。检查日志时只看看状态与错误码，不要把密码/验证码打印出来。

## CONTROL_UNAVAILABLE

MCP 调不到控制面：`docker exec` 失败、容器名不对、守护进程未启动或超时。

- 确认容器存在且在跑：`docker ps --filter name=<container>`；核对
  `SECGATE_CONTAINER`（默认 `secgate-gui`）。
- 直连检查：`docker exec -i <container> /usr/local/bin/secgate-ctl status`。
- 看守护进程：`docker logs <container>`、`log/secgated.log`；确认 entrypoint 已启动
  `secgated`。
- 走 SSH 时检查 `SECGATE_SSH_HOST` 可连；走 `SECGATE_SOCKET` 时检查 socket 路径与权限
  （容器内 0600，同 uid 才可连）。
- 宿主缺少 `docker` 可执行文件也会报此错；必要时设 `SECGATE_DOCKER`。

## GATEWAY_UNREACHABLE

TCP/TLS 连不上网关。

- 核对 link 的 `host` / `port`（默认 443）与 `edition`（`domestic` / `international`），
  域名解析是否正确；不要写死内网 IP。
- 从容器内测试连通性（如 `getent hosts <gateway-host>`、`curl -vk https://<gateway-host>:<port>/`
  ——只看连接结果，不要泄露凭据）。
- 宿主/容器 DNS 被 fake-ip 或 VPN 路由劫持时，先按下方 DNS 章节拿到真实地址再试。
- 检查宿主防火墙/代理/出口网络是否拦截该端口。

## AUTH_FAILED

用户名/密码错误、账号被锁、edition 选错或网关策略拒绝。

- 确认 `edition` 与网关部署一致；确认用户名（不要猜）。
- 密码错误时让用户通过 CLI 重设，使用 stdin，不落盘、不进 transcript：
  `docker exec -i <container> /usr/local/bin/secgate-ctl create-link ... --password-stdin`
  （或对应 `submit-2fa ... --code-stdin`）。
- 若用户密码已在 `runtime/secgate/secrets.json` 中保存，`vpn_list_links` 的
  `has_password` 应为 `true`；为 `false` 时是 `CREDENTIAL_MISSING`。
- 账号锁定需用户联系管理员或等待解锁，不要循环重试。

## TUNNEL_FAILED

认证通过但 `StartTunnel()` / `tun0` 建立失败。

- `vpn_get_status` 看 `tunnel.tun_present`、`last_error` 与事件；必要时
  `include_events=20`。
- 看 `log/sslvpnSdk.log` 与 `log/secgated.log` 的错误；确认容器有 `/dev/net/tun`
  且未被宿主路由/其他 VPN 占用（`tun0` 冲突）。
- 网关下发的路由或策略可能限制客户端；确认没有同时跑图形端登录。
- 仍失败时保留日志与错误码，按 `references/tools.md` 的错误模型反馈，不要伪造成功。

## 证书首次信任：rc=7 / TOFU

首次连接返回 `CODE_CONNECT_CERT_FIRST`（rc=7）表示客户端尚未信任网关证书。

- 控制面默认按 **TOFU** 信任并重试一次；只想自动连接时保持默认即可。
- 需要人工核验证书时设 `SECGATE_TRUST_CERT_FIRST=0`，先在 noVNC 图形端完成一次证书
  信任（或把受信证书放到客户端期望位置），再重试 `vpn_connect_link`。
- 若网关证书变更或不受信，不要盲目关闭校验；先与用户确认证书指纹。

## fake-ip DNS 导致域名解析超时

现象：`curl --socks5-hostname 127.0.0.1:1080 https://<internal-host>/` 挂住，但直接用
IP 访问正常；容器内 `getent hosts <internal-host>` 失败，或宿主 DNS 返回 `198.18.x.x`。

- 宿主机 mihomo/clash fake-ip 的 `198.18.x.x` 只在跑 mihomo 的机器上有效，容器里无法用。
- 用 DoH 查真实内网 IP：
  `curl 'https://dns.alidns.com/resolve?name=<internal-host>&type=A'`，
  然后 `curl --socks5 127.0.0.1:1080 --resolve <internal-host>:<port>:<real-ip> https://<internal-host>:<port>/`。
- 或给容器配一个走默认路由可达、返回真实 IP 的 DNS：`SECGATE_DNS_SERVERS=<dns-ip>`
  （旧名 `DNS_SERVERS` 仍可用），写进容器 `/etc/resolv.conf`；确认
  `docker exec <container> cat /etc/resolv.conf`。
- 长期方案：compose 里加 `extra_hosts` 或把 `<real-ip> <internal-host>` 写进容器
  `/etc/hosts`。不要在 skill/仓库里硬编码真实内网地址。
- 检查是否宿主 DNS 所在网段被 `tun0` 路由吞掉：`ip route get <dns-ip>`。

## 2FA 过期 / 次数用尽 / qaxid

- challenge 默认 120 秒过期（`SECGATE_2FA_TTL`）、默认 3 次尝试
  （`SECGATE_2FA_MAX_ATTEMPTS`）。`CHALLENGE_EXPIRED` / `TOO_MANY_ATTEMPTS` 后状态回到
  `disconnected`：重新 `vpn_connect_link` 获取新 challenge，再请用户提供新验证码。
- `INVALID_2FA_CODE` 会带 `details.attempts_remaining`，让用户核对后再试，不要自动连续重试。
- `vpn_request_sms_code` 仅用于重发短信；频繁重发可能触发网关限制。
- `kind=qaxid`（奇安信 ID 动态码）不支持 CLI/MCP 提交：先 `vpn_disconnect_link`，
  再用 noVNC 图形端人工完成（需要 `SECGATE_GUI=1`）。
- 记住：验证码只经 stdin/本地 `rbw` 进入，不打印、不写文件、不进聊天。

## GUI 与控制面冲突

- `secgated` 持有厂商 SDK 全局会话；在 noVNC 里手动登录/断开与后台连接会互相打架，
  表现为连接莫名失败、状态跳变或需要重新登录。
- 二选一：agent 全权控制时设 `SECGATE_GUI=0`；需要图形端交互（首次证书信任、
  `qaxid`、人工点选）时才用 GUI，并先断开控制面连接。
- 切换模式后重启容器让配置生效；确认 `vpn_get_status` 的 `client.gui_running` 符合预期。

## SECGATE_GUI=0（无头模式）

- `SECGATE_GUI=0` 不启动 `sslvpn` 图形客户端，但 Xvfb / noVNC / microsocks / secgated
  照常运行，容器保持存活，健康检查不再要求 sslvpn 进程。
- 适合只想通过 MCP/CLI 驱动 VPN 的 agent 场景；若网关强制 `qaxid` 等图形端交互，
  仍需 `SECGATE_GUI=1` 人工完成，或先在图形端完成认证后再接管。
- 修改该变量后需重建/重启容器：`SECGATE_GUI=0 docker compose up -d`（或部署脚本对应开关）。

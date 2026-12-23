# 安全说明

## 这个项目本身就是「把内网入口放进容器」

登录成功后，容器里的流量经厂商客户端的 `tun0` 进入你的内网。因此**能操作容器的人
等同于能访问那个内网**。部署前请确认这一点，并遵守所在组织的网络安全策略。

## 默认暴露面（重要）

| 端口 | 服务 | 认证 |
|---|---|---|
| 1080 | `microsocks` SOCKS5 出口 | **无**（不校验用户名/密码，也无来源限制） |
| 6080 | noVNC（websockify → x11vnc） | **无**密码（`x11vnc -nopw`） |

两手都是「no auth by design」：图形端登录需要人工点/输验证码，无法自动化，所以不额外加认证层。

本仓库的默认值因此都绑回环：

- `docker-compose.yml`：`127.0.0.1:1080` / `127.0.0.1:6080`
- `scripts/deploy-nas.sh`：`BIND_ADDR=127.0.0.1`

**不要**把这些端口直接发布到公网或办公网。跨机器使用请建 SSH 隧道：

```bash
ssh -N -L 6080:127.0.0.1:6080 -L 1080:127.0.0.1:1080 <主机>
```

如果确实要改 `BIND_ADDR=0.0.0.0`：请自行在前面加一层有认证的反向代理，并用防火墙
限制来源网段。`deploy-nas.sh` 在这种情况下会打印告警。

## 容器权限

容器需要 `cap_add: NET_ADMIN` 与 `/dev/net/tun` 才能建隧道、改路由、改
`/etc/resolv.conf`。这属于必要权限，但也意味着容器内的 root 可以改写宿主的网络配置
（共享网络命名空间的前提下没有额外逃逸面，但仍建议单机单用）。

## 控制面（secgated / secgate-ctl / MCP）

镜像里新增的控制面（`control/`）不新增任何 TCP 端口，但扩大了**可控范围**：

- **Unix socket**：`/opt/sslvpnclient/runtime/secgate/control.sock`（mode `0600`，目录 0700），
  只存在于容器内，无网络监听。能读写这个 socket 的人等同于能操作 VPN。
- **`docker exec`**：默认用 `docker exec -i secgate-gui secgate-ctl rpc` 调用控制面。
  **能 `docker exec` 进容器（或能驱动宿主机 docker）的人，等价于拥有 VPN 的完整控制权**：读状态、
  增删 link、连接/断开、提交 2FA。这本来就是容器管理员权限，但要确认哪些 agent / 人能拿到
  docker 权限（把 agent 跑在自己的开发机上时尤其注意）。
- **MCP stdio**：宿主机 `control/secgate_mcp.py` 只是 stdio 代理（不监听端口、不存秘密），
  把工具调用转给上述 `docker exec`（或 `SECGATE_SSH_HOST` 走 ssh、`SECGATE_SOCKET` 直连
  挂载出来的 socket）。若通过 `SECGATE_SOCKET` 把 socket 挂到宿主机，请限制目录权限（同 uid 才能连）。
  MCP 配置该写在哪、哪些文件不能入库，见下文「仓库接入配置与 Secret Scan」。
- **凭证与 2FA 码**：存盘只在 `runtime/secgate/secrets.json`（0600），密码/验证码**不**进
  `links.json`、`state.json`、事件、`status`/`links` 返回或日志（后端有脱敏）。但注意：
  - **经 MCP 工具参数的密码 / 验证码会进入模型对话 transcript**，并可能被模型提供商/日志
    留存。能走 CLI 时优先 `--password-stdin` / `--code-stdin`（stdin），或预先把 link 建好。
  - 命令行参数（`--password` 等）会出现在 shell 历史与 `ps` 输出里。
  - 不要把这些值写进提交/issue/README 示例；`runtime/secgate/` 已在 `.gitignore` 的 `runtime/*` 里。
- **无新端口**：控制面不加任何 TCP 端口，`control.sock` **不得**以 TCP 代理/共享等方式暴露到网络；
  noVNC(6080)/SOCKS5(1080) 的“无认证”警告同样适用于控制面。
- 控制面代码与厂商 SDK 运行在同一容器、同一 root 权限下；容器内 root 本来就可以直接调
  `libsslvpnsdk.so`。控制面不引入新的提权面，但任何调用输入都做了白名单校验（host 禁 shell
  元字符、无 shell 插值、参数全部走 argv/JSON）。
- **首次使用的网关证书**：网关第一次返回 `CODE_CONNECT_CERT_FIRST` 时，控制面默认按
  TOFU 自动信任该证书并重试（指纹写入事件/日志，属于公开信息）。这等价于 GUI 首次连接
  的“信任该证书”提示，但**没有人工确认**；如果担心中间人，设置
  `SECGATE_TRUST_CERT_FIRST=0`，先通过 GUI 完成一次证书信任，再使用控制面。

## 客户端与二进制

- 仓库**不含**任何厂商二进制。deb 由 `make fetch` 从官方下载站获取，并按 md5 + sha256 校验。
- 预构建镜像（`ghcr.io/zgs225/secgate-vpn-docker`）由 GitHub Actions 用同一套源码 + 官方 deb
  构建，构建日志公开可查；镜像里的厂商代码依旧归厂商所有。
- 客户端在容器里以 root 运行（官方安装方式），厂商代码的漏洞就是本项目的漏洞；
  上游版本的更新请自行跟进。
- `vendor/*.deb` 与镜像的版权归厂商所有，本项目只提供容器化封装。

## 敏感信息不该进仓库

以下目录已在 `.gitignore` 中排除，因为它们会泄漏真实的网关地址、内网路由和账号：

```
runtime/                  登录态（保存的服务器地址/账号），含 runtime/secgate/{links,secrets,state}.json
log/                      gui.out、sslvpnSdk.log、secgated.log（含网关下发的路由与报错）
root-home/                GUI 的 HOME（QQml 缓存、openbox 日志）
screenshots/*.png         仅跟踪 screenshots/login.png（字段为空的那张）
vendor/*.deb *.part *.sha256
```

提 PR 前请自查（下面前两条就是自动化版本）：

```bash
make secret-scan                 # 私网 IP / 内部域名 / 家目录 / 明文密码与 token
make secret-scan-history         # git 历史里新增过的行（旧提交也会被抓）
git status --ignored --short     # 有没有意外的未忽略文件
```

## 仓库接入配置与 Secret Scan（agent 集成）

这一节只说 skill / MCP 接入带来的新风险：**谁的配置会被自动执行**，以及哪些值绝不能入库。

### 不入库的 live 配置

```
.pi/mcp.json                 live pi 项目级 MCP 配置（项目被 trust 后自动执行）
.mcp.json                    live Claude Code 项目级 MCP 配置（同上）
.claude/settings.local.json
.env / .env.*                只跟踪 .env.example
config/env.local
```

规则：

- **仓库只跟踪示例和安装器**：`agent/mcp.json.example`、`agent/codex.config.toml.example`、
  `config/env.example`、`scripts/agent-setup.sh`。这些文件里只有 `__SECGATE_REPO__`、
  `<...>` 这类占位符。
- **安装器默认写用户级**（`scripts/agent-setup.sh`，默认 `--scope user`）：
  `~/.pi/agent/mcp.json`（合并已有条目，0600）、`~/.codex/config.toml`（只改标记块，0600）、
  用户级 skill 软链。它不写仓库里被跟踪的文件，也不发网络请求。
- **project scope 需要 trust**：`--scope project` 会写 `.pi/mcp.json` / `.mcp.json`。pi 在项目
  被 trust 后会**自动执行**条目里的 `command`——「克隆 + trust」就等于执行仓库作者写的命令。
  因此：不要把这两个文件提交到任何仓库；拿到别人的仓库时，先读一遍 `.pi/mcp.json` /
  `.mcp.json` / `.claude/settings*.json` 再 trust。安装器会打印警告，但警告不是保护。
- **skill 是纯文本**：`.agents/skills/secgate-vpn/`（`SKILL.md` + `references/*.md`）只有
  markdown，不含可执行脚本和凭据，可以安全 review / 提交；`.claude/skills/secgate-vpn` 是
  仓库内跟踪的软链，指向同一份文本。
- **密码 / OTP 只存在于运行时**：模板、示例、skill 里都没有这两类值。真实凭据走
  `--password-stdin` / `--code-stdin`、本机 secret provider（`rbw get "$SECGATE_RBW_ENTRY"`，
  不打印）或人工输入；`SECGATE_RBW_ENTRY` 只是本机条目名，同样不入库。

### Secret scan

```bash
make secret-scan          # 工作区
make secret-scan-history  # git 历史里新增过的行
make check                # static-check + secret-scan + 单测 + 安装器测试（CI 必过）
```

- 扫描器 `scripts/secret-scan.py`（纯标准库）覆盖：RFC1918 / 回环 / CGNAT / fake-ip 私网地址、
  公网 IPv4、内部域名后缀（`.internal` / `.local` / `.lan` / `.corp` 等）、家目录路径、
  `password` / `token` 这类赋值、常见 token 格式、`rbw get <明文条目>`。
- 退出码：`0` 干净、`1` 有发现、`2` 工具/配置错误（**fail closed**：扫不了不算干净）。
- 命中只输出**脱敏**片段，不会把命中内容整段写进 CI 日志。
- **allowlist 需评审**：`scripts/secret-scan-allowlist.json` 每条只允许「规则 + 路径 glob +
  精确 token + 理由」，没有全局 `**/*` 豁免。允许的占位包括 RFC5737（`192.0.2.0/24`、
  `198.51.100.0/24`、`2001:db8::/32`）、`example.com`、`127.0.0.1` 和测试 fixture。新增条目
  必须在 PR 里写理由，reviewer 确认它确实是占位/测试数据才合并。
- **作者署名不算 secret**：`zgs225`（GHCR 路径）、`yuez`（LICENSE）、`yuez.me` 是公开信息，
  保留不改，必要时在 allowlist 里注明「public attribution」。
- 不要在 issue / PR / 提交信息里贴真实网关地址、内网地址、账号、密码、OTP；复现问题时用
  `<lan-gateway>` / `<lan-cidr>` / `<dns-server>` 这类占位符。

## 报告问题

发现安全问题（例如默认配置可被利用、脚本注入、凭据泄漏）请不要开公开 issue，
直接私下联系仓库维护者；确认后再公开。

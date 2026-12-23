# secgate-vpn-docker

[![Build & Publish](https://github.com/zgs225/secgate-vpn-docker/actions/workflows/docker.yml/badge.svg)](https://github.com/zgs225/secgate-vpn-docker/actions/workflows/docker.yml)

把**奇安信（网神）SecGate Access**（SD-WAN / SSL VPN）客户端塞进容器：容器内跑
Xvfb + noVNC 提供浏览器桌面，用它完成登录（含**二次认证**）；同时跑 `microsocks`
对外提供 SOCKS5，登录成功后容器内流量走客户端建立的 `tun0` 进入内网。

定位与「VPN 客户端进容器 + 暴露 socks」这类镜像（如 `docker-atrust`、`docker-easyconnect`）
一致，只是厂商换成了奇安信。

![登录页（容器内 noVNC 看到的客户端界面）](screenshots/login.png)

## 为什么要用图形端

命令行版（`sslvpnclient` 的 `secgateaccess`）在开启二次认证的网关上走不通，实测现象：

```
log.txt: <info>  Connect server success
         <error> Login error .        ← %s 为空，且不打印到终端、进程不退出（停在 poll 里空转）
```

- TCP/TLS 能连上，`/service` 是 XML-RPC 端点（非法请求会返回 `faultCode 1677 / SSL协议封装错误`）
- `Login error %s` 的 `%s` 取自客户端内置码表（`用户名或密码错误`/`SSL用户锁定`/`证书无效`…），
  为空说明服务端返回的码不在表里
- 二次认证没有对应的输入入口 → 认证必被拒

图形端（Qt5 + QML）登录后会弹二次认证窗口，是唯一能走完流程的实现，所以本项目以图形端为主。
曾验证过的命令行版镜像已从仓库移除（走不完认证流程的镜像没有保留价值），上面的结论留作背景。

## 客户端来源

| 项 | 值 |
|---|---|
| 产品 | 奇安信 SecGate Access（SD-WAN / NGFW 的 SSL VPN · ZTNA 客户端） |
| 下载站 | https://sdwanapp.qianxin.com/download.html?product-type=sdwan |
| 包（amd64） | `download/sdwan-v6.0/hygon_kylin/KYLIN-X86_SDWANClient_Setup.deb`（「海光麒麟」GUI） |
| 包（arm64） | `download/sdwan-v6.0/kunpeng_kylin/KYLIN-ARM_SDWANClient_Setup.deb`（「鲲鹏麒麟」GUI；「飞腾麒麟」用同一个文件） |
| 版本 / 校验 | amd64 `sslvpnclient 1.1.3.1010701` / md5 `49e3472a779e62be596117e4cefaee4a`<br>arm64 `sslvpnclient 1.1.5.1010901` / md5 `5d3ea8c60927bc902a166f14b6cbacd6` |
| 包结构 | linuxdeployqt 打包：`files/bin/sslvpn` + `libsslvpnsdk.so` + 自带 Qt5/字体，落盘 `/opt/sslvpnclient`；两个架构都是**原生**二进制 |

> 厂商的安装包**不入库**（本仓库不转发第三方二进制）。第一次构建前先取包：
>
> ```bash
> make fetch        # → vendor/ 里本机架构的包（带 md5 校验）
> make fetch-all    # amd64 + arm64 都取（多架构构建/CI 用）
> ```
>
> 详见 `vendor/README.md`。

## 架构

```
浏览器 ──http──▶ websockify:6080 ──▶ x11vnc:5900 ──▶ Xvfb :1 ──▶ 客户端窗口(sslvpn)
                                                        └─ openbox（弹窗/对话框靠它）
容器内 microsocks:1080 ──▶ 客户端建好的 tun0 ──▶ 内网（网关下发的网段）

coding agent（pi / Claude） ──MCP stdio──▶ control/secgate_mcp.py（宿主机）
    ──docker exec─▶ secgate-ctl（容器内 CLI）──Unix socket 0600──▶ secgated（容器内守护进程）
    ──ctypes──▶ libsslvpnsdk.so ──▶ tun0
```

## 目录

```
Dockerfile            图形端镜像（ubuntu24.04 + 麒麟 GUI 包 + Xvfb/noVNC + microsocks + 控制面）
docker-entrypoint.sh  清理 X 锁 → 起 Xvfb/openbox/x11vnc/websockify/microsocks/secgated → 按 SECGATE_GUI 拉起 GUI
docker-compose.yml    secgate-gui
Makefile               make help 看全部
control/              控制面（纯 Python 标准库）：secgate_sdk.py（ctypes 封装厂商 SDK）、secgated.py（守护进程，
                      Unix socket + link/状态/2FA）、secgate_ctl.py（secgate-ctl CLI）、secgate_mcp.py（宿主机 MCP stdio 服务）
tests/                控制面单元测试（python3 -m unittest discover -s tests）与集成脚本
.github/workflows/docker.yml  main 分支构建 amd64+arm64 镜像并发布到 ghcr.io
scripts/verify.sh      只读自检（含自动截图）
scripts/smoke-image.sh 运行时冒烟（临时起容器验证 X/noVNC/SOCKS/GUI/控制面）
scripts/deploy-nas.sh  部署到 NAS（Synology）并（重）建容器
scripts/fetch-client-deb.sh  从官方下载站取厂商 deb（amd64 / arm64，带 md5 校验）
scripts/export-clash-ruleset.sh  tun0 路由 → clash/mihomo ipcidr ruleset
scripts/agent-setup.sh  安装器：把 MCP server + skill 装进用户目录（make agent-setup）
agent/                MCP / Codex 配置模板（*.example）与客户端接入说明
config/env.example    `SECGATE_*` 变量模板（只有占位符，不含密码/OTP）
.agents/skills/secgate-vpn/  skill（SKILL.md + references/，纯文本；.claude/skills/ 下是指向它的软链）
LICENSE                MIT
vendor/                安装包放这里（不入库，见 vendor/README.md）
runtime/ log/ root-home/  登录态、日志、GUI 家目录（已 gitignore）；控制面 profile 在 runtime/secgate/
```

## 镜像（GitHub Container Registry）

`main` 分支每次推送由 GitHub Actions（[`.github/workflows/docker.yml`](.github/workflows/docker.yml)）
构建并发布到 GHCR，不用本地取包也能直接用：

```bash
docker pull ghcr.io/zgs225/secgate-vpn-docker:latest
```

| tag | 说明 |
|---|---|
| `latest` | `main` 最新构建 |
| `sha-xxxxxxx` | 每次提交一个，便于回滚/复现 |
| `1.2.3` / `1.2` | 打 `v1.2.3` tag 时额外产生 |

**多架构**：同一个 tag 下是 `linux/amd64` + `linux/arm64` 的 manifest list，`docker pull`
按宿主架构自动选。两边都用厂商**原生**包（amd64 海光麒麟 / arm64 鲲鹏麒麟），不靠 qemu 计
译。两个包的客户端小版本不同（厂商各自打包），所以 tag 里不带客户端版本号；实际版本看
镜像里的 `/opt/sslvpnclient/.client-version`（启动日志会打一行）。

CI 说明：

- 厂商 deb **不入库**，workflow 按架构跑 `scripts/fetch-client-deb.sh <arch>` 取包并校验 md5，
  命中 `actions/cache` 时不再下载（每个架构 ~50 MB）
- 构建用**两个原生 runner**（`ubuntu-latest` 建 amd64、`ubuntu-24.04-arm` 建 arm64），
  各自按 digest 推送，再由 merge job 用 `docker buildx imagetools create` 合成 manifest list——
  不走 qemu，整条流水线约 3 分钟（qemu 时代是 10 分钟）
- PR 不推送：两个架构各自 `--load` 到原生 runner 跑 `scripts/smoke-image.sh`
  （Xvfb/noVNC/SOCKS5/GUI 进程 + ELF 机器码与架构匹配）
- 仓库是 public，包随仓库公开可匿名拉取（这一点已用空凭据 `docker pull` 验证过）；
  如果以后把仓库或包改成私有，其它机器上就要 `docker login ghcr.io`
  （PAT 至少带 `read:packages`）

## 用法（本机）

不想本地构建（不装 deb、不需要 docker build）：

```bash
make pull       # 拉 ghcr.io/zgs225/secgate-vpn-docker:latest
make up         # 启动
make url        # http://127.0.0.1:6080/vnc.html
```

从源码构建（等于把同一个 ghcr tag 打在本地）：

```bash
make fetch      # 先取本机架构的厂商包（vendor/*.deb 不入库，arm64 主机会取 ARM 包）
make build      # 构建 ghcr.io/zgs225/secgate-vpn-docker:latest
make up         # 启动
make shot       # 截一张当前桌面到 screenshots/（不开浏览器也能看状态）
make window     # 列 X 窗口，确认客户端窗口在
make verify     # 全套自检（在已启动的容器上）
make smoke      # 运行时冒烟（自己起临时容器，不碰现有容器）
make logs           # 容器日志
make status         # 控制面 JSON 状态（见下一节）
make agent-setup    # 一条命令接入 pi / Claude Code / Codex（用户级配置 + skill 软链）
make mcp-config     # 打印手工 MCP JSON（安装器的 fallback）
```

浏览器打开 `http://127.0.0.1:6080/vnc.html` → 点 Connect（noVNC 里不需要密码）：

1. 右上角下拉选「国内版 / 国际版」（按网关部署选）
2. 填服务器地址 / 端口号 → 连接
3. 输账号密码 → 出现二次认证窗口，输入短信/OTP 码
4. 成功后 `make verify` 应看到 `tun0` 与网关下发的路由

走代理：

```bash
curl --socks5-hostname 127.0.0.1:1080 http://<内网地址>/
# 或者让其它容器共享网络命名空间
#   network_mode: "service:secgate-gui"
```

## 给 Coding Agent / MCP 的控制接口

除了浏览器桌面，镜像里还带了一套**只用 Python 标准库**的控制面（`control/`）：
coding agent（pi、Claude Code 等）不必点 noVNC，就能读状态、管理保存的 link、连接/断开、
走完 2FA。**不新增任何端口**。

```
agent (pi / Claude Code)
  │  MCP stdio（宿主机，零依赖）
  ▼
control/secgate_mcp.py
  │  docker exec -i secgate-gui /usr/local/bin/secgate-ctl rpc
  ▼
/opt/sslvpnclient/runtime/secgate/control.sock   (0600，仅容器内可见)
  │  line-delimited JSON（一请求一行 / 一响应一行）
  ▼
secgated（容器内守护进程，持有厂商 SDK 全局会话）
  │  ctypes
  ▼
libsslvpnsdk.so  ─▶  tun0  ─▶  内网
```

- `secgated`：容器内守护进程（entrypoint 启动，日志 `log/secgated.log`）。独占厂商 SDK 会话，
  维护状态机（`disconnected/connecting/awaiting_2fa/connected/disconnecting/error`）、
  2FA challenge、事件环，并把状态原子写入 `runtime/secgate/state.json`。
- `secgate-ctl`：容器内 JSON CLI（`status / links / create-link / delete-link / connect /
  disconnect / submit-2fa / request-sms / wait-operation / rpc`）。`rpc` 从 stdin 读一行 JSON 请求、
  写一行 JSON 响应（紧凑 JSON）。
- `control/secgate_mcp.py`：宿主机 MCP stdio 服务器，把这套能力暴露成 9 个 MCP 工具 +
  2 个 resource；默认通过 `docker exec -i` 转发（也支持 `SECGATE_SSH_HOST` 走 ssh、
  `SECGATE_SOCKET` 直连挂载出来的 socket）。
- **profile 持久化在 `runtime/secgate/`**（宿主机 `./runtime/secgate/`）：`links.json`（保存的
  link，不含密码）、`secrets.json`（link_id → 密码）、`state.json`（脱敏状态快照）、
  `daemon.lock`；目录 0700，文件 0600。容器 restart 后 link 仍在。密码/验证码**不会**出现在
  `links`、`status`、`state.json`、事件或日志里。

### 其他用户如何接入（skill + MCP 一条命令）

本仓库**面向所有使用者**，不依赖作者的机器环境（README 里的 `zgs225`、`yuez` 只是作者署名/
镜像路径，不是你需要配置的值）。克隆后跑一次安装器，它会把这套 MCP 服务和一份 skill
（教 agent 怎么安全地用那 9 个工具）装进**你自己的用户目录**，**不往仓库写任何文件**
（跑完 `git status` 仍然干净）：

```bash
make agent-setup                      # 等价于 scripts/agent-setup.sh --client all
scripts/agent-setup.sh --client pi    # 只装 pi
```

装了什么、装到哪：

| 客户端 | 安装器写什么 | 落盘位置（用户级） |
|---|---|---|
| pi | 合并一条 `mcpServers.secgate-vpn`（原子写，0600，保留 `trilium` 等已有条目） | `~/.pi/agent/mcp.json` |
| Claude Code | 有 `claude` 命令时跑 `claude mcp add --scope user`；没有时只打印该命令 | 由 `claude` 自己维护 |
| Codex | 只更新一段带 `# >>> secgate-vpn >>>` 标记的 TOML 块，其余原文不动 | `~/.codex/config.toml` |
| skill（pi / Codex 原生） | 软链 → 仓库里的 `.agents/skills/secgate-vpn` | `~/.agents/skills/secgate-vpn` |
| skill（Claude Code） | 同上，Claude 的 skills 目录 | `~/.claude/skills/secgate-vpn` |

`command` / `args` 里写的是**本仓库的绝对路径**（pi 的 `command/args` 不做 `${VAR}` 展开），
仓库搬家后重跑一次即可。`env` 里只写非敏感值（`SECGATE_CONTAINER` 等）。

常用开关：

| 参数 | 作用 |
|---|---|
| `--client pi\|claude\|codex\|all` | 只装指定客户端（默认 `all`，能探测到哪个就装哪个） |
| `--print-config` | 只把解析好的配置打到 stdout，不写盘 |
| `--uninstall` | 只删本安装器加过的条目 / 指向本仓库的软链，其它配置原样保留 |
| `--scope project` | 写当前仓库内的 `.pi/mcp.json` / `.mcp.json`（默认是 user scope） |

> ⚠️ **`--scope project` 有信任风险**：这两个文件已在 `.gitignore` 里，**不要提交**。pi 在项目
> 被 trust 之后会**自动执行** project 级 MCP 配置里的 `command`——对来源不明的仓库 trust +
> 打开就等于远程执行别人写的命令。安装器会打印警告，但警告不是保护：只对自己 review 过的
> 仓库用 project scope，平时保持默认的 user scope。

装完验证（不要求真容器在跑）：

```bash
pi mcp list           # 应看到 secgate-vpn（9 个工具）
make agent-check      # 安装器自检：配置存在、路径是绝对路径、权限、软链指向正确
```

变量配置：非敏感值走用户配置文件或环境变量，**密码 / OTP 永远不进这里**：

```bash
mkdir -p ~/.config/secgate-vpn
cp config/env.example ~/.config/secgate-vpn/config.env
chmod 600 ~/.config/secgate-vpn/config.env   # 该文件是你的，不是仓库的
$EDITOR ~/.config/secgate-vpn/config.env     # 填 SECGATE_GATEWAY_HOST 等占位符
```

也可以直接 `export SECGATE_GATEWAY_HOST=vpn.example.com`。字段说明见
[`config/env.example`](config/env.example) 与 [`agent/README.md`](agent/README.md)：
`SECGATE_CONTAINER`、`SECGATE_GATEWAY_HOST`/`PORT`/`EDITION`、`SECGATE_USERNAME`、
`SECGATE_LINK_ID`/`NAME`、`SECGATE_BASTION_URL`/`HOST`、`SECGATE_DNS_SERVERS`、
`SECGATE_IMAGE`、`SECGATE_SSH_HOST`、`SECGATE_RBW_ENTRY`（本机 secret provider，仅本地）。

- **密码 / OTP 只存在于运行时**：示例和模板里只有占位符。agent 需要密码时优先用本机
  secret provider（`rbw get "$SECGATE_RBW_ENTRY"`，不打印）、`--password-stdin` / `--code-stdin`，
  或者你先在 noVNC 里把 link 建好存好密码，agent 只做 `connect` + 提交你念给它的码。
- **skill 是纯文本**：`.agents/skills/secgate-vpn/` 只有 markdown（`SKILL.md` +
  `references/`），没有可执行脚本，可以放心 review 和提交；Claude Code 通过仓库里跟踪的
  `.claude/skills/secgate-vpn` 软链读到同一份内容。

### MCP 工具（9 个）

| 工具 | 作用 |
|---|---|
| `vpn_get_status` | 当前状态：`state`、隧道（`tun_present`/虚拟 IP/掩码/DNS/路由/收发字节）、`active_link_id`、`pending_challenge`、守护进程与 GUI 进程、`last_error`；可选 `include_routes` / `include_events` |
| `vpn_list_links` | 列出保存的 link（含 `has_password`，**不含**密码） |
| `vpn_create_link` | 新建/保存 link（`host`/`port`/`edition`/`username`，可选 `password`、`name`、`id`） |
| `vpn_delete_link` | 删除 link（连接中需 `force=true` 或先断开） |
| `vpn_connect_link` | 连接某个 link，返回 `operation` + `session`（`wait_seconds` 最多等 20s 看进展） |
| `vpn_disconnect_link` | 断开（幂等；可取消进行中的连接/等待中的 2FA） |
| `vpn_submit_2fa` | 提交短信/OTP 验证码（绑定 `challenge_id`，有过期时间与次数上限） |
| `vpn_request_sms_code` | 重发短信验证码 |
| `vpn_wait_operation` | 等某个 operation 到终态（`timeout_seconds` 最大 50s） |

Resources：`secgate://status`、`secgate://links`。

### 快速开始

```bash
make up
make status                       # docker exec -i secgate-gui secgate-ctl status
make ctl ARGS="links"
make ctl ARGS="connect office --wait-seconds 5"
```

不用 make 的等价写法：

```bash
docker exec -i secgate-gui /usr/local/bin/secgate-ctl status
docker exec -i secgate-gui /usr/local/bin/secgate-ctl rpc <<'JSON'
{"method":"vpn.get_status","params":{}}
JSON
```

### MCP 配置（安装器优先，手工为 fallback）

**首选 `make agent-setup`**（见上一节）：它写出的就是下面这份配置，区别只是路径换成当前
仓库的绝对路径，并顺手把 skill 软链装好。

想手工配（安装器跑不了 / 只想临时试一下）：`make mcp-config` 打印可直接粘贴的 JSON，
里面的路径已经是当前仓库的绝对路径：

```json
{
  "mcpServers": {
    "secgate-vpn": {
      "command": "python3",
      "args": ["/path/to/secgate-vpn-docker/control/secgate_mcp.py"],
      "env": { "SECGATE_CONTAINER": "secgate-gui" }
    }
  }
}
```

- **pi**：`pi mcp add secgate-vpn -- python3 /path/to/secgate-vpn-docker/control/secgate_mcp.py`，
  然后 `pi mcp list` 确认能连上；也可以手工把上面 JSON 合并进 `~/.pi/agent/mcp.json`。
- **Claude Code**：`claude mcp add --scope user secgate-vpn -- python3 /path/to/secgate-vpn-docker/control/secgate_mcp.py`
  （`--scope project` 会写项目里的 `.mcp.json`，该文件已 gitignore，**别提交**）。
- **Codex**：在 `~/.codex/config.toml` 里加一段 `[mcp_servers.secgate-vpn]`，模板见
  [`agent/codex.config.toml.example`](agent/codex.config.toml.example)。

手工配置的两个坑：`command` / `args` 里的路径必须是**绝对路径**（`${VAR}` 不会展开）；
`env` 里只放非敏感值。live 的 `.pi/mcp.json` / `.mcp.json` 都不入库，原因见
[SECURITY.md](SECURITY.md) 的「仓库接入配置与 Secret Scan」。

宿主机只需要 `python3` + `docker`，不需要 `pip install` 任何包。可选环境变量：
`SECGATE_CONTAINER`（默认 `secgate-gui`）、`SECGATE_DOCKER`、`SECGATE_CTL_PATH`、
`SECGATE_SSH_HOST`、`SECGATE_SOCKET`、`SECGATE_MCP_TIMEOUT`（默认 55s）。

### CLI 示例

```bash
CTL="docker exec -i secgate-gui /usr/local/bin/secgate-ctl"

$CTL status                                  # 只读状态（JSON）
$CTL links                                   # 保存的 link（永远不返回密码）
$CTL create-link --name office --host vpn.example.com --port 443 \
     --edition domestic --username alice --password-stdin <<< "$VPN_PASSWORD"
$CTL connect office --wait-seconds 10        # 起后台连接，最多等 10s 看进展
$CTL submit-2fa chg_1a2b3c4d --code-stdin --wait-seconds 10 <<< "123456"
$CTL disconnect --wait-seconds 5             # 幂等
$CTL delete-link office --force              # 连着会先断开
$CTL request-sms --challenge-id chg_1a2b3c4d # 重发短信验证码
$CTL wait-operation op_1730000000_a1b2c3 --timeout-seconds 30
```

`--password-stdin`（或 `--password-env`） / `--code-stdin`（或 `--code-env`）从 stdin / 环境变量
读敏感值（不进 shell 历史/进程参数）；也可以直接用命令行参数或 JSON `rpc`。完整参数以
`docker exec -i secgate-gui /usr/local/bin/secgate-ctl <子命令> --help` 为准。

### 2FA（短信 / OTP）challenge 流程

1. `vpn_connect_link`（或 `connect`）起后台连接并 login。网关要求二次认证时，
   `vpn_get_status` 里 `state=awaiting_2fa`，`pending_challenge` 给出 `challenge_id`、
   `kind`（`sms` / `otp` / `qaxid`）、`prompt`、`phone_hint`、`expires_at`、
   `attempts_remaining`、`sms_requested`。SMS 类型会自动发一次码，也可用
   `vpn_request_sms_code` 重发。
2. 把用户收到的验证码交给 `vpn_submit_2fa`（`challenge_id` + `code`；CLI 用
   `submit-2fa <challenge_id> --code-stdin`）。challenge 一次性、默认 120s 过期
   （`SECGATE_2FA_TTL`）、默认 3 次尝试（`SECGATE_2FA_MAX_ATTEMPTS`）。
3. 验证通过 → `StartTunnel()` → `state=connected`、`tun_present=true`；验证码错误返回
   `INVALID_2FA_CODE`（带 `details.attempts_remaining`），用尽 → `TOO_MANY_ATTEMPTS`，
   过期 → `CHALLENGE_EXPIRED`，两者都会回到 `disconnected` 并 best-effort `Logout`。
4. `qaxid`（奇安信 ID 动态码）不支持通过 CLI 提交，请 `disconnect` 取消后用 noVNC 人工完成。

### 状态与错误模型

- `state`：`disconnected` / `connecting` / `awaiting_2fa` / `connected` / `disconnecting` / `error`。
- 写操作返回 `operation`（`operation_id`、`type`、`link_id`、`state`、`step`、`error`），终态为
  `succeeded` / `failed` / `cancelled` / `expired`；用 `vpn_wait_operation` 等它结束。
- 响应信封：成功 `{"ok":true,"result":{...}}`，失败
  `{"ok":false,"error":{"code","message","retryable","details"}}`。常见 `code`：
  `INVALID_ARGUMENT`、`LINK_NOT_FOUND`、`LINK_EXISTS`、`LINK_CONNECTED`、`ALREADY_CONNECTED`、
  `CONFLICT_OPERATION_IN_PROGRESS`、`NOT_CONNECTED`、`CREDENTIAL_MISSING`、`CHALLENGE_NOT_FOUND`、
  `CHALLENGE_EXPIRED`、`INVALID_2FA_CODE`、`TOO_MANY_ATTEMPTS`、`GATEWAY_UNREACHABLE`、
  `AUTH_FAILED`、`TUNNEL_FAILED`、`SDK_ERROR`、`CONTROL_UNAVAILABLE`（MCP 侧：容器/docker 不可达）、`INTERNAL`。
- 幂等：同一 link 已连接时 `connect` 返回 `already_connected`；已断开时 `disconnect` 返回
  `already_disconnected`；写操作可带 `idempotency_key`。

### 安全与限制（必读）

- **不新增端口**：控制面只走容器内 Unix socket（0600）+ `docker exec` + MCP stdio；
  默认暴露面仍是 6080/1080（且只绑回环）。
- **能 `docker exec` 进容器（或能读写 `runtime/secgate/control.sock`）的人 = 能连/断 VPN、
  能改 link**。能把 `control.sock` 挂到宿主机时，注意 uid 权限（同 uid 才能连）。
- **密码 / OTP 会进模型上下文**：MCP 工具参数会写进对话 transcript；`vpn_create_link` 的
  `password`、`vpn_submit_2fa` 的 `code` 都是敏感的。能走 CLI 时优先 `--password-stdin` /
  `--code-stdin`，或者先人工建好 link / 存好密码，让 agent 只做 `connect` 与提交用户念给它的码。
- 密码只存 `runtime/secgate/secrets.json`（0600），不出现在 `links`/`status`/事件/日志/`state.json`。
- **GUI 与控制面不要同时用**：`secgated` 持有厂商 SDK 的全局单例会话，在 noVNC 里手动点登录
  会和后台连接互相打架。二选一；需要 agent 全权接管时建议 `SECGATE_GUI=0`。
- **`SECGATE_GUI=0` 无头模式**：不启动 `sslvpn` 图形客户端（Xvfb / noVNC / microsocks /
  secgated 照常，容器保持存活，健康检查不再要求 sslvpn 进程）。适合只想用控制面驱动 VPN；
  但若网关要求 `qaxid` 这类图形端交互，仍需保持 `SECGATE_GUI=1` 人工完成。
- **真实网关的 2FA（短信/OTP）流程**：已在真实奇安信网关上用 OTP 跑通过一次（连接、`tun0`、路由和 SOCKS5 访问内网都正常）；不同网关/策略仍可能要求额外步骤（首次密码修改、`qaxid`、客户端证书、短信验证等）。首次连接若返回 `CODE_CONNECT_CERT_FIRST`（rc=7），控制面默认按 **TOFU** 信任网关证书并重试；可用 `SECGATE_TRUST_CERT_FIRST=0` 关闭（关闭后需先在 GUI 里完成一次证书信任）。
- 厂商 SDK 的 `conf/config.xml`、`userconfig.xml` 不解析、不手写（密码是随机加盐混淆）；
  link 存在我们自己的 `links.json` + `secrets.json`。

### 检查与 CI（含 secret scan）

改这个仓库的脚本 / 文档 / 安装器后，提交前跑一遍（CI 里也跑同一套，见
[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）：

```bash
make check                # 一次跑完下边五项
make static-check         # py_compile / bash -n / JSON·TOML·YAML 解析 / skill frontmatter
make secret-scan          # 工作区：私网 IP、内部域名、家目录路径、token、明文密码/OTP
make secret-scan-history  # git 历史里新增过的行（翻旧提交）
make test                 # 控制面单元测试
make install-test         # 安装器测试（临时 HOME，不碰真 ~）
```

- **不入库**：live 的 `.pi/mcp.json`、`.mcp.json`、`.env`、`runtime/`、`log/`、`root-home/`、
  `vendor/*.deb`、`screenshots/gui-*.png`。仓库只跟踪示例（`agent/*.example`、
  `config/env.example`）与安装器。
- 不需要 docker，也不需要厂商 deb；只要 `python3` 3.11+（`tomllib`）。
- secret scan 的豁免在 `scripts/secret-scan-allowlist.json`（规则 + 路径 + 精确 token + 理由），
  改它要说明原因，规则见 [SECURITY.md](SECURITY.md) 的「仓库接入配置与 Secret Scan」。

## 部署到 NAS（Synology 等）

```bash
NAS_HOST=nas make nas-deploy              # 幂等：NAS 上已有镜像就跳过，否则先在 NAS 上 docker pull
NAS_HOST=nas FORCE_PUSH=1 make nas-deploy # 本地构建后强制 save/load 过去（跳过 pull）
```

- 默认部署 `ghcr.io/zgs225/secgate-vpn-docker:latest`：先看 NAS 上有没有，没有就在 NAS 上
  `docker pull`（公开包匿名可拉；还是私有包就得先在 NAS 上 `sudo docker login ghcr.io`）
- 拉不到才退回本机 `docker save | ssh | docker load`（此时本机要有镜像，`make build`/`make pull`）
- 固定版本：`NAS_HOST=nas IMAGE=ghcr.io/zgs225/secgate-vpn-docker:sha-abc1234 make nas-deploy`

- 宿主机只需 `docker`/Container Manager，且内核有 `tun`（`ls /dev/net/tun`）
- 镜像是多架构的，NAS（amd64）上 `docker pull` 会自动挑 `linux/amd64` 那层
- 默认发布 `127.0.0.1:1080 → 容器 1080`（SOCKS5）、`127.0.0.1:6080 → 容器 6080`（noVNC），
  用 `SOCKS_PORT` / `VNC_PORT` 覆盖；端口别和宿主上已有的 VPN 容器撞车
- **两个端口都没有认证**：默认只绑 NAS 回环，本机访问走 SSH 隧道。
  `BIND_ADDR=0.0.0.0` 会把桌面和 SOCKS5 暴露给能连到 NAS 的任何人，脚本会告警
- 数据目录 `NAS_BASE`（默认 `/volume2/docker/secgate-vpn`）
- 容器内 DNS 默认沿用宿主的 `/etc/resolv.conf`；若登录后 VPN 下发的路由把宿主 DNS
  所在网段吞进 `tun0`，或宿主 DNS 是 fake-ip（返回 `<fake-ip>` 这类假地址），用
  `DNS_SERVERS=192.0.2.53`（换成你环境里可达且返回真实 IP 的 DNS）传给
  `make nas-deploy` 即可写进容器 `/etc/resolv.conf`
- noVNC 地址（走隧道后）：`http://127.0.0.1:6080/vnc.html`

NAS 上验证：

```bash
ssh "$NAS_HOST" 'sudo docker ps --filter name=secgate-gui'
ssh -N -L 6080:127.0.0.1:6080 -L 1080:127.0.0.1:1080 "$NAS_HOST" &      # 隧道
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:6080/vnc.html # 200
curl --socks5-hostname 127.0.0.1:1080 http://<内网地址>/                # 登录后 200
```

## 接入 Clash / mihomo

网关下发的路由用脚本导出，不要手写：

```bash
# 已登录的前提下，把你的 LAN 段排除掉（占位符换成你自己办公/家里的网段，逗号分隔）
EXCLUDE_CIDRS='<lan-cidr>' make ruleset > qax.yml
```

- `EXCLUDE_CIDRS`：**必须**把你自己办公/家里的 LAN 段排除，否则网关下发的大汇总路由
  （很可能把整个私网段汇总成一条）会把本地网络也一起吞进 VPN。多个网段用逗号分隔，例如
  `192.0.2.0/24,198.51.100.0/24`（RFC5737 示例地址，换成你的真实网段）。
- 脚本还会自动排除 `tun0` 自身所在的那个 `/24`
- 导出的文件是 `behavior: ipcidr` 的 rule-provider 格式：

```yaml
payload:
  - "192.0.2.0/24"
  - "198.51.100.0/24"
```

对应的 mihomo 配置（示例）：

```yaml
proxies:
  - name: qax-vpn-local
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: qax-vpn-nas
    type: socks5
    server: <NAS_IP>
    port: 1080

proxy-groups:
  - name: qax-vpn
    type: select
    # url 指向只有内网可达的地址，可用于探测
    url: http://<内网地址>/
    interval: 300
    proxies: [qax-vpn-local, qax-vpn-nas, DIRECT]

rule-providers:
  qax:
    type: http
    behavior: ipcidr
    url: "<你托管 ruleset 的地址>/qax.yml"
    path: ./ruleset/qax.yml
    interval: 86400

rules:
  - RULE-SET,qax,qax-vpn
```

> 规则顺序很重要：把 `RULE-SET,qax,qax-vpn` 放在 `GEOIP,LAN,DIRECT`、`RULE-SET,lancidr,DIRECT`
> 之类的直连规则**之前**，或把 qax 规则放进 profile 的 `extra_rules` 最前面。

## 人工验证清单

1. `make pull` 或 `make build` 成功（镜像里 `dpkg -i` 无报错）
2. `make up && make verify` 全绿（未登录时「无 tun0」正常）
3. `make shot` 截图里能看到奇安信登录窗口，**中文不是「口口」**
4. noVNC 能操作（键盘/鼠标），能切换「国内版/国际版」
5. 登录 → 二次认证 → 提示连接成功
6. `make verify`：`tun0` 存在，路由与网关下发的网段一致
7. `curl --socks5-hostname 127.0.0.1:1080 http://<内网服务>/` 通
8. `make restart` 后服务器地址/账号仍记得（`runtime/` + `root-home/` 卷），
   Xvfb 能重新起来（日志里没有 `Server is already active`）、`secgated` 正常
9. 断开连接 → `tun0` 消失、路由复原
10. 控制面存活：`make status` 返回 `ok:true`、`state:"disconnected"`、`daemon_running:true`、
    `sdk_loaded:true`（真镜像加载厂商 `.so`）；`dbus`/日志无异常
11. CLI 全流程（真网关）：`create-link` → `links`（`has_password:true`，输出里没有密码）→
    `connect`（可达时进入 `awaiting_2fa` 或 `connected`）→ `submit-2fa`（真实短信/OTP）→
    `status` 显示 `connected` 且 `tun_present:true` → `disconnect` → `delete-link`
12. 敏感信息不泄露：密码/验证码不出现在 `docker logs secgate-gui`、`runtime/secgate/state.json`、
    `secgate-ctl status` 输出里；`ls -l runtime/secgate/` 为 0700、文件 0600
13. MCP（真容器）：`pi mcp list` 能看到 `secgate-vpn`，调用 `vpn_get_status` / `vpn_list_links`
    返回正确结果；`SECGATE_CONTAINER` 写错时返回 `CONTROL_UNAVAILABLE` 而不是卡住
14. 生命周期：`docker restart secgate-gui` 后 daemon 与 link 恢复；`docker stop secgate-gui`
    在 5 秒内返回（不卡清 10 秒 SIGKILL）；`SECGATE_GUI=0 make up` 时无 sslvpn 进程但
    `make status` / 健康检查正常
15. 接入器：临时 HOME 下 `scripts/agent-setup.sh --client pi --home $(mktemp -d)` 后 `--check`
    通过，再 `--uninstall` 只删自己加的条目/软链；`git status` 仍干净
16. 门禁：`make check` 全绿（static-check / secret-scan / 单测 / 安装器测试）

## 常见问题

- **中文显示成「口口」** — 客户端自带的思源黑体默认没注册进 fontconfig。镜像构建时已把
  `files/bin/lib/fonts/*.ttf` 拷到 `/usr/local/share/fonts/sslvpn` 并 `fc-cache -f`。
- **窗口是纯黑/没有界面** — 看 `make logs`：Xvfb 是否就绪、`x11vnc`/`websockify` 是否在跑；
  Qt Quick 已在 Xvfb 下走软件渲染（`QT_QUICK_BACKEND=software`、`LIBGL_ALWAYS_SOFTWARE=1`）。
- **二次认证窗口不出现** — 缺窗口管理器时有些弹窗不显示，镜像里已带 `openbox`。
- **会话会自己掉** — 客户端日志（`log/sslvpnSdk.log`）出现 `heartbeat timeout` 时隧道被拆、
  路由被清，界面退回登录页（服务器地址/端口保留），**不会自动重连**，需要再点一次「连接」
  并重新过二次认证。
- **SOCKS5 域名请求超时，换 IP 又正常** — `microsocks` 在容器里用宿主继承的
  `/etc/resolv.conf` 解析域名。如果登录后网关下发的路由把宿主 DNS 所在网段（例如
  `<lan-cidr>`，网关地址是 `<lan-gateway>` 那种）也吞进了 `tun0`，或者宿主 DNS 本身是
  fake-ip（返回 `<fake-ip>` 这类假地址，只能在跑 mihomo 的机器上用），`getaddrinfo()` 就会超时。
  现象：`curl --socks5-hostname <nas>:1080 https://<内网域名>/` 挂住直到超时，但
  `curl --socks5 <nas>:1080 https://<lan-ip>/` 立刻 200；容器里
  `getent hosts <内网域名>` 失败、`ip route get <dns-server>` 显示 `dev tun0`。
  解决：给容器指定一个通过默认路由可达、且返回真实 IP 的 DNS：
  `DNS_SERVERS=192.0.2.53 make up` 或在 `docker compose` 里设 `DNS_SERVERS` /
  `dns:`。容器内可用 `docker exec secgate-gui cat /etc/resolv.conf` 确认。
  如果宿主的 mihomo 连 `DNS_SERVERS` 的 53 端口也劫持（仍然返回 `<fake-ip>`），
  可以用 DoH 查真实地址：`curl 'https://dns.alidns.com/resolve?name=<内网域名>&type=A'`，
  再用 `curl --socks5 127.0.0.1:1080 --resolve <域名>:<端口>:<真实IP> https://<域名>:<端口>/`
  验证；长期使用可把真实地址写进容器 `/etc/hosts` 或 compose `extra_hosts`。
- **noVNC / SOCKS 没有认证** — 默认只绑回环或仅在内网。要在别的机器用请走 SSH 隧道：
  `ssh -L 6080:127.0.0.1:6080 -L 1080:127.0.0.1:1080 <本机>`，不要直接暴露到公网。
- **需要命令行版** — 不提供。CLI 端在开二次认证的网关上进不了隧道，镜像也就不保留。
- **arm64 主机** — 厂商有原生 arm64 包（鲲鹏/飞腾麒麟），`make fetch` 会按本机架构
  自动取 ARM 包，`make build` 直接能出 arm64 镜像；预构建镜像也是双架构，`docker pull`
  自动选。不需要 `platform: linux/amd64` + qemu 转译。
- **`docker restart` 后界面空白 / Xvfb 起不来** — 旧版 entrypoint 不清 `/tmp/.X1-lock`，
  restart 后报 `Server is already active for display 1`。现在 entrypoint 会按 `DISPLAY` 号
  清理残留的 `/tmp/.X<N>-lock` 与 `/tmp/.X11-unix/X<N>` 并清 stale `control.sock`。
- **`docker stop` 要等 10 秒** — 旧版前台 sslvpn 循环阻塞了 trap；现在子进程全部后台起 +
  `trap` 清理（最多等 3 秒后 SIGKILL）。
- **控制接口报 `CONTROL_UNAVAILABLE`** — 容器没起 / `SECGATE_CONTAINER` 名字不对 /
  `secgated` 没起来（看 `log/secgated.log` 与 `docker logs secgate-gui`）。
- **MCP 里 `password` / `code` 会不会被记下来** — 会进模型 transcript（工具参数）；
  敏感值优先用 `secgate-ctl` 的 `--password-stdin` / `--code-stdin`。

## 免责声明

- 本项目与奇安信科技集团无关，未获其授权或背书；SecGate / aTrust 等名称与客户端的
  版权归各自厂商所有。
- 仓库不包含任何厂商客户端二进制，`vendor/` 与镜像均由使用者自行从官方下载站获取。
- 仅用于访问**你自己有权访问**的网络；请遵守所在组织的网络安全策略。
- 代码部分以 MIT 许可证发布，见 [LICENSE](LICENSE)。

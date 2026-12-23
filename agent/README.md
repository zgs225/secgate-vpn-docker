# Agent 接入（MCP + Skill）

本目录存放 **示例模板**，不存放任何 live 配置。真正写入客户端配置由
`scripts/agent-setup.sh` 完成；skill 源在仓库 `.agents/skills/secgate-vpn/`
（Claude Code 通过仓库内符号链接 `.claude/skills/secgate-vpn` 共用同一份）。

## 客户端矩阵

| 客户端 | 用户级（默认） | 项目级（需信任） | Skill 位置（用户级软链） |
|---|---|---|---|
| **pi** | `~/.pi/agent/mcp.json`（合并 JSON，0600） | `<repo>/.pi/mcp.json` | `~/.agents/skills/secgate-vpn` |
| **Claude Code** | 优先 `claude mcp add --scope user ...`；无 CLI 时打印命令 | `<repo>/.mcp.json` | `~/.claude/skills/secgate-vpn` |
| **Codex** | `~/.codex/config.toml`（标记块，0600） | 不支持（脚本跳过并提示） | `~/.agents/skills/secgate-vpn` |

模板：

- `agent/mcp.json.example`：pi / Claude Code 通用 `mcpServers` JSON 片段，
  `__SECGATE_REPO__` 由安装器替换为仓库绝对路径。
- `agent/codex.config.toml.example`：Codex TOML 片段，同样以 `__SECGATE_REPO__` 占位。
- `config/env.example`：`SECGATE_*` 非敏感变量示例；复制到
  `~/.config/secgate-vpn/config.env`（0600）或 export。

## 安装

在仓库根目录执行：

```bash
scripts/agent-setup.sh                       # 默认 --client all --scope user
scripts/agent-setup.sh --client pi
scripts/agent-setup.sh --client claude
scripts/agent-setup.sh --client codex
scripts/agent-setup.sh --check               # 校验已安装配置（不需要真 VPN）
scripts/agent-setup.sh --print-config        # 只打印解析后的 pi JSON，不写文件
scripts/agent-setup.sh --print-config --client codex
scripts/agent-setup.sh --uninstall           # 只删除本安装器写入的条目/软链
```

可用选项：

- `--client pi|claude|codex|all`（默认 `all`）
- `--scope user|project`（默认 `user`）
- `--uninstall` / `--check` / `--print-config`（互斥）
- `--repo DIR`（默认 `git rev-parse --show-toplevel`）
- `--home DIR`（默认 `$HOME`，测试/多用户隔离用）
- `--container NAME`（默认 `$SECGATE_CONTAINER` 或 `secgate-gui`）

安装器写入的 `command`/`args` 使用**仓库绝对路径**（pi 不会在 `args` 里展开
`${VAR}`）；`env` 中写入解析后的具体值。若环境里设置了 `SECGATE_SSH_HOST` 或
`SECGATE_DOCKER`，会一并写入 `env`（未设置则不写）。

### 用户级 vs 项目级与信任警告

- 默认 **user** scope：只写 `$HOME` 下文件与 skill 软链，不改仓库。
- `--scope project` 会写仓库本地的 `.pi/mcp.json` / `.mcp.json`（应由 `.gitignore`
  忽略），并打印 **trust warning**：项目配置在授予 project trust 后会被自动执行，
  只应在受信任的项目里启用，且**不要把 live 配置提交进 git**。
- 本仓库只跟踪示例模板；请勿提交 live `.pi/mcp.json`、`.mcp.json`、`.claude/settings.local.json`。

### 校验

- pi：`--check` 检查 `~/.pi/agent/mcp.json`（或项目 `.pi/mcp.json`）的 JSON、绝对路径、
  `env.SECGATE_CONTAINER`、文件权限 0600 与 skill 软链；也可运行 `pi mcp list` 确认连接。
- Codex：检查 `~/.codex/config.toml` 中标记块
  `# >>> secgate-vpn (managed by agent-setup.sh) >>>` ... `# <<< secgate-vpn <<<`
  存在且路径正确（保留其余配置）。
- Claude Code：用户级优先调用 `claude mcp add --scope user ...`；若本机没有 `claude`
  命令，则打印需要手工执行的完整命令（不会盲写 `~/.claude.json`）。项目级直接合并
  `.mcp.json`。`--uninstall` 在有 `claude` 时调用 `claude mcp remove --scope user secgate-vpn`，
  否则打印移除命令。

## 环境变量

变量表与安全边界见仓库 skill：`.agents/skills/secgate-vpn/SKILL.md`。可用变量包括
`SECGATE_CONTAINER`、`SECGATE_GATEWAY_HOST/PORT/EDITION/USERNAME`、
`SECGATE_LINK_ID/NAME`、`SECGATE_BASTION_URL/HOST`、`SECGATE_DNS_SERVERS`、
`SECGATE_IMAGE`、`SECGATE_SSH_HOST`、`SECGATE_RBW_ENTRY`（仅本地，永不提交）。
旧部署变量 `DNS_SERVERS`、`NAS_HOST`、`NAS_BASE`、`BIND_ADDR`、`VNC_PORT`、
`SOCKS_PORT` 仍兼容。密码/OTP 不进入任何模板或配置文件，只在运行时经
`--password-stdin` / `--code-stdin` 或本地 `rbw` 提供。

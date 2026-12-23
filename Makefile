SERVICE := secgate-gui
IMAGE   := $(or $(SECGATE_IMAGE),ghcr.io/zgs225/secgate-vpn-docker:latest)
GUI     := /opt/sslvpnclient/files/bin/sslvpn
URL     := http://127.0.0.1:6080/vnc.html
ARGS    ?=

.PHONY: help build pull up down restart ps logs url shot verify smoke shell window ruleset nas-deploy fetch fetch-all rebuild multiarch clean \
        mcp mcp-config ctl status test itest \
        agent-setup agent-check static-check secret-scan secret-scan-history install-test check

help: ## 显示所有可用命令
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## 本地构建镜像（按本机架构选 vendor/ 里的 deb，打 ghcr 同名 tag）
	docker compose build

pull: ## 拉取 GitHub Actions 发布到 GHCR 的镜像（不想本地构建时用它）
	docker compose pull $(SERVICE)

rebuild: ## 无缓存重建图形端镜像
	docker compose build --no-cache secgate-gui

up: ## 启动图形端容器
	docker compose up -d secgate-gui
	@sleep 2; docker compose ps; echo; echo "浏览器打开: $(URL)"

down: ## 停止并删除图形端容器
	docker compose down

restart: ## 重启图形端容器
	docker compose restart secgate-gui

ps: ## 查看容器状态
	docker compose ps

logs: ## 跟随容器内各服务日志（entrypoint/Xvfb/websockify）
	docker compose logs -f --tail=80 $(SERVICE)

url: ## 打印 noVNC 地址
	@echo $(URL)

shot: ## 截图当前桌面 → ./screenshots/（自检 GUI 是否正常渲染）
	@mkdir -p screenshots
	@docker exec $(SERVICE) scrot -o /tmp/screen.png
	@docker cp $(SERVICE):/tmp/screen.png screenshots/gui-$$(date +%H%M%S).png >/dev/null
	@ls -t screenshots/*.png | head -1

window: ## 列出 X 里的窗口（确认客户端窗口存在）
	@docker exec $(SERVICE) xwininfo -root -tree | head -30

verify: ## 自检：X / noVNC / SOCKS5 / 客户端进程 / 窗口 / 隧道
	@./scripts/verify.sh

smoke: ## 运行时冒烟：临时起容器确认 X/noVNC/SOCKS/GUI 都活着（不登录）
	@./scripts/smoke-image.sh $(IMAGE)

ruleset: ## 导出 tun0 路由为 clash ipcidr ruleset（需已登录）
	@./scripts/export-clash-ruleset.sh

fetch: ## 取本机架构的厂商 deb 到 vendor/（不入库）
	@./scripts/fetch-client-deb.sh

fetch-all: ## 取 amd64 + arm64 两个 deb（多架构构建用）
	@./scripts/fetch-client-deb.sh all

multiarch: ## 本地构建 amd64+arm64 并推送（需先 docker login；平时交给 CI）
	docker buildx build --platform linux/amd64,linux/arm64 -t $(IMAGE) \
	  --build-arg IMAGE_VERSION=$$(git rev-parse --short HEAD) --push .

nas-deploy: ## 部署/更新到 NAS（NAS_HOST=...，端口可用 SOCKS_PORT/VNC_PORT 覆盖）
	@./scripts/deploy-nas.sh

shell: ## 进入容器
	docker exec -it $(SERVICE) bash

# ── 控制面（给 Coding Agent / MCP） ──────────────────────────────────

mcp: ## 前台跑 MCP stdio 服务（由 pi/Claude 拉起；一般不用手跑）
	@test -f control/secgate_mcp.py || { echo "缺少 control/secgate_mcp.py"; exit 2; }
	@python3 control/secgate_mcp.py

mcp-config: ## 打印 pi / Claude 可用的 MCP JSON 配置片段
	@test -f control/secgate_mcp.py || { echo "缺少 control/secgate_mcp.py"; exit 2; }
	@printf '%s\n' \
	  '{' \
	  '  "mcpServers": {' \
	  '    "secgate-vpn": {' \
	  '      "command": "python3",' \
	  '      "args": ["$(CURDIR)/control/secgate_mcp.py"],' \
	  '      "env": {"SECGATE_CONTAINER": "$(SERVICE)"}' \
	  '    }' \
	  '  }' \
	  '}'
	@printf '\n# pi:    写入 ~/.pi/agent/mcp.json（或 pi mcp add secgate-vpn -- python3 %s/control/secgate_mcp.py）\n' '$(CURDIR)' >&2
	@printf '# Claude: 写入项目 .mcp.json，或 claude mcp add secgate-vpn -- python3 %s/control/secgate_mcp.py\n' '$(CURDIR)' >&2

ctl: ## 在容器里跑 secgate-ctl（例：make ctl ARGS='status'；rpc 可从 stdin 进）
	@test -n "$(ARGS)" || { echo '用法: make ctl ARGS="status|links|create-link ...|connect ...|submit-2fa ...|disconnect|delete-link ..."'; exit 2; }
	@docker exec -i $(SERVICE) /usr/local/bin/secgate-ctl $(ARGS)

status: ## 打印控制面状态（JSON：VPN/隧道/2FA/守护进程）
	@docker exec -i $(SERVICE) /usr/local/bin/secgate-ctl status

test: ## 跑控制面单元测试（纯 Python 标准库，不需要 docker/镜像）
	python3 -m unittest discover -s tests -v

itest: ## 跑集成测试（会本地 docker build + 起临时容器，比较慢）
	@test -x ./tests/test_integration.sh || { echo "缺少 tests/test_integration.sh"; exit 2; }
	@./tests/test_integration.sh

# ── Agent 接入 / 静态检查 / Secret Scan / CI ─────────────────────────

agent-setup: ## 安装 pi/Claude/Codex 的 secgate-vpn skill 与 MCP 配置（默认 user scope）
	@test -x ./scripts/agent-setup.sh || { echo "缺少 scripts/agent-setup.sh"; exit 2; }
	@./scripts/agent-setup.sh

agent-check: ## 检查已安装的 secgate-vpn skill/MCP 配置
	@test -x ./scripts/agent-setup.sh || { echo "缺少 scripts/agent-setup.sh"; exit 2; }
	@./scripts/agent-setup.sh --check

static-check: ## 静态检查：py_compile / bash -n / 模板 JSON+TOML / workflow YAML / skill frontmatter+软链
	@./scripts/static-check.sh

secret-scan: ## 扫描工作区里的私网 IP、内部域名、家目录、明文密码/token、rbw 条目
	@python3 scripts/secret-scan.py

secret-scan-history: ## 扫描 git 历史新增行里的敏感信息（含旧提交）
	@python3 scripts/secret-scan.py --history

install-test: ## 跑 agent 安装器测试（临时 HOME，不碰真实配置）
	@python3 -m unittest tests.test_install_config -v

check: static-check secret-scan test install-test ## 完整检查：静态检查 + secret scan + 单测 + 安装器测试

clean: ## 停容器并删除本地镜像
	docker compose down
	docker rmi $(IMAGE) 2>/dev/null || true

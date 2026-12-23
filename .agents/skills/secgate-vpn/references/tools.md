# SecGate VPN MCP 工具参考

MCP 服务器名：`secgate-vpn`（pi 里工具名为 `mcp__secgate-vpn__<tool>`）。
所有工具返回统一信封：成功 `{"ok": true, "result": {...}}`（MCP 层直接给出
`structuredContent` / 文本 `result`），失败为
`{"ok": false, "error": {"code", "message", "retryable", "details"}}`。
写操作通常返回 `operation`（含 `operation_id`、`type`、`link_id`、`state`、`step`、
`error`），终态为 `succeeded` / `failed` / `cancelled` / `expired`。

## 工具一览

| 工具 | 关键参数 | 返回 | 常见错误 |
|---|---|---|---|
| `vpn_get_status` | `include_routes: bool = false`；`include_events: int 0..100 = 0` | `session`：`state`、`since`、`active_link_id`、`active_operation`、`pending_challenge`、`tunnel`（`tun_present`、`tun_name`、`virtual_ip`、`local_addr`、`mask`、`dns`、`route_count`、`routes`、收发字节）、`client`（`daemon_running`、`sdk_loaded`、`gui_running` 等）、`last_error` | `CONTROL_UNAVAILABLE`、`INTERNAL` |
| `vpn_list_links` | 无 | `links: [...]`，每项含 `id`、`name`、`host`、`port`、`edition`、`username`、`has_password`、`created_at`、`updated_at`、`active`；**永不返回密码** | `CONTROL_UNAVAILABLE`、`INTERNAL` |
| `vpn_create_link` | 必填 `host`（1..253，`[A-Za-z0-9._:-]`）、`username`（1..128）；可选 `id`（`^[a-z0-9][a-z0-9_-]{0,31}$`）、`name`（≤64）、`port`（1..65535，默认 443）、`edition`（`domestic`/`international`，默认 `domestic`）、`password`（≤256，会进 transcript）、`idempotency_key` | 保存后的 link 摘要（不含密码） | `INVALID_ARGUMENT`、`LINK_EXISTS`、`CONTROL_UNAVAILABLE` |
| `vpn_delete_link` | 必填 `link_id`；可选 `force: bool = false`、`idempotency_key` | `operation` / 删除结果 | `LINK_NOT_FOUND`、`LINK_CONNECTED`（未 force）、`CONFLICT_OPERATION_IN_PROGRESS`、`CONTROL_UNAVAILABLE` |
| `vpn_connect_link` | 必填 `link_id`；可选 `wait_seconds: int 0..20 = 0`、`idempotency_key` | `operation` + `session`；可能 `state=awaiting_2fa` 且带 `pending_challenge`；已连接返回 `already_connected` | `LINK_NOT_FOUND`、`CREDENTIAL_MISSING`、`ALREADY_CONNECTED`、`CONFLICT_OPERATION_IN_PROGRESS`、`GATEWAY_UNREACHABLE`、`AUTH_FAILED`、`TUNNEL_FAILED`、`CONTROL_UNAVAILABLE` |
| `vpn_disconnect_link` | 可选 `link_id`、`wait_seconds: int 0..20 = 0`、`idempotency_key` | `operation` / `session`；幂等，可取消进行中的连接或等待中的 2FA；已断开返回 `already_disconnected` | `CONFLICT_OPERATION_IN_PROGRESS`、`CONTROL_UNAVAILABLE` |
| `vpn_submit_2fa` | 必填 `challenge_id`（1..64）、`code`（1..64，会进 transcript）；可选 `wait_seconds: int 0..20 = 0`、`idempotency_key` | `operation` + `session`（成功进入 connecting/connected） | `CHALLENGE_NOT_FOUND`、`CHALLENGE_EXPIRED`、`CHALLENGE_ALREADY_USED`、`INVALID_2FA_CODE`（附 `details.attempts_remaining`）、`TOO_MANY_ATTEMPTS`、`CONTROL_UNAVAILABLE` |
| `vpn_request_sms_code` | 可选 `challenge_id` | 重发结果（`sms_requested` 等） | `CHALLENGE_NOT_FOUND`、`CHALLENGE_EXPIRED`、`CONTROL_UNAVAILABLE` |
| `vpn_wait_operation` | 必填 `operation_id`（1..64）；可选 `timeout_seconds: int 0..50 = 30` | 等待后的 `operation`（或超时时的当前进度/状态） | `INVALID_ARGUMENT`、`CONTROL_UNAVAILABLE`、`INTERNAL` |

## Resources

| URI | 读取内容 |
|---|---|
| `secgate://status` | 等价 `vpn_get_status`（默认参数），`application/json` |
| `secgate://links` | 等价 `vpn_list_links`，`application/json`，不含密码 |

## 常见错误码

- `CONTROL_UNAVAILABLE`：MCP 侧无法执行 `docker exec` / 容器不可达 / 守护进程无响应 /
  后端超时。先检查容器与 `SECGATE_CONTAINER`。
- `INVALID_ARGUMENT`：参数校验失败（未知参数、缺必填、超范围）。
- `LINK_NOT_FOUND` / `LINK_EXISTS` / `LINK_CONNECTED`：link 生命周期状态不符。
- `CONFLICT_OPERATION_IN_PROGRESS`：已有写操作在进行，等待或先 disconnect。
- `CREDENTIAL_MISSING`：link 未保存密码，需要先设置密码或用 CLI 补上。
- `GATEWAY_UNREACHABLE` / `AUTH_FAILED` / `TUNNEL_FAILED`：网络/认证/建隧道失败，
  详见 `troubleshooting.md`。
- `CHALLENGE_NOT_FOUND` / `CHALLENGE_EXPIRED` / `CHALLENGE_ALREADY_USED` /
  `INVALID_2FA_CODE` / `TOO_MANY_ATTEMPTS`：2FA challenge 相关。
- `SDK_ERROR` / `INTERNAL`：容器内 SDK 或守护进程内部错误，附 `last_error` 与日志线索。

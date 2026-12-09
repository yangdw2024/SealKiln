# 上线运维手册（LAUNCH RUNBOOK）

本手册面向 **Auto Order Factory（一单一沙箱全自动接单与交付系统）** 的生产上线、日常风控调优与应急接管，所有端口、服务名、文件路径与状态枚举均与当前仓库代码严格一致。

---

## 零、架构端口与安全暴露边界速查

| 服务 / 组件 | Systemd 单元 / 进程 | 监听绑定地址 | 公网可达性 | 核心职责 |
| :--- | :--- | :--- | :--- | :--- |
| **Caddy 边缘反代** | `docker compose` (`caddy`) | `:80`, `:443` | **公网开放** | 自动 HTTPS 与强安全头；仅放行 `/d/*`、`/webhooks/*`、`/intake*`，对 `/internal/*` 与 `/admin*` 直接返回 `403` |
| **LLM 预算代理** | `aof-llm-proxy.service` | `$BRIDGE_GW:8081` | **仅限断网容器** | 宿主机注入真实 API Key、模型白名单校验、按订单 `ORDER_LOCKS` 硬熔断单笔成本 |
| **一次性交付网关** | `aof-delivery-gateway.service` | `127.0.0.1:8082` | 仅经 Caddy 反代 `/d/*` | Stage 1 水印预览、Stage 2 确权解锁、原子扣减下载配额与 SHA-256 举证留档 |
| **接单回调与店长台** | `aof-webhook-server.service` | `127.0.0.1:8083` | `/webhooks/*` 与 `/intake*` 经 Caddy；`/admin` 仅回环/Tailscale | 抖店/闲鱼/Web 验签入队、买家自助下单页与 `/admin` 店长审批后台 |
| **沙箱状态机 Worker** | `aof-worker.service` | 无监听端口 | 无 | 轮询 SQLite WAL 队列、拉起 `--network sandbox_internal --read-only` 沙箱、硬质检并签发预览令牌 |
| **闲鱼桥接与 CDP（可选）** | `aof-xianyu-bridge.service` / 本机桌面 | 无监听端口 | 仅出站回环 | 人工节律限频、反风控熔断、签名推送至 `/webhooks/xianyu/event` 并回传 PNG 凭证卡 |

---

## 一、Linux VPS 防火墙与 Tailscale 私有访问 `/admin` 配置

### 1.1 首次部署与时间同步核验

将本地 `scripts/package_vps_release.py` 打出的洁净包上传至 VPS `/opt/`，校验完整性后执行一键部署脚本：

```bash
cd /opt
sha256sum -c auto-order-factory-vps-*.sha256
tar -xzf auto-order-factory-vps-*.tar.gz
cd /opt/auto-order-factory

# 自动创建 sandbox_internal 断网桥接、构建 sandbox-runner:v1、初始化高熵 .env（chmod 600）、校验 Caddyfile 并跑通 9 项 Docker 红队探针 + 全量 pytest
sudo bash deploy/deploy_vps.sh --domain deliver.<你的域名> --init-env
```

确认宿主机系统时钟已开启 NTP 同步（防止 Webhook 与抖店开放平台验签因时间偏差报错）：

```bash
timedatectl status | grep -E "System clock synchronized|NTP service"
```

### 1.2 UFW 防火墙最小暴露规则

公网仅允许 SSH、80/TCP（ACME 证书签发与 HTTPS 跳转）和 443/TCP；同时必须放行 `sandbox_internal` 容器网段访问宿主机代理端口 `8081`，并允许 Tailscale 虚拟网卡 `tailscale0` 的私有运维流量：

```bash
# 1. 获取 sandbox_internal 断网桥接的子网与宿主机网关 IP
SANDBOX_SUBNET="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' sandbox_internal)"
BRIDGE_GW="$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' sandbox_internal)"
echo "SANDBOX_SUBNET=$SANDBOX_SUBNET  BRIDGE_GW=$BRIDGE_GW"

# 2. 配置 UFW 默认拒绝入站
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp

# 3. 仅允许无公网沙箱子网访问宿主机 LLM 预算代理 8081（严禁对公网开放 8081/8082/8083）
sudo ufw allow from "$SANDBOX_SUBNET" to "$BRIDGE_GW" port 8081 proto tcp

# 4. 允许 Tailscale 私有组网接口入站
sudo ufw allow in on tailscale0

sudo ufw --force enable
sudo ufw status verbose
```

### 1.3 通过 Tailscale 私有访问 `/admin` 店长控制台

Caddy 公网入口已硬编码 `@internal path /internal/* /admin*` 返回 `403`。严禁通过修改 `Caddyfile` 将 `/admin` 暴露到公网，请从以下两种私有通道二选一：

**方案 A：Tailscale Serve 私有 HTTPS（推荐，手机与电脑随时免密隧道访问）**

```bash
# 在 VPS 上安装并登录 Tailscale
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up

# 将本机 127.0.0.1:8083 仅暴露给当前 Tailnet 内已登录设备（自动签发内网 HTTPS 证书，不暴露公网）
sudo tailscale serve --bg --https=8443 http://127.0.0.1:8083
tailscale serve status
```

随后在同样登录了 Tailscale 的手机或电脑浏览器中打开 `https://<vps-hostname>.<tailnet-name>.ts.net:8443/admin`：
* HTTP Basic 弹窗用户名任意（如 `owner`）；
* 密码填写 VPS `/opt/auto-order-factory/.env` 中的 `ADMIN_API_TOKEN`。

**方案 B：SSH 本地端口转发（零额外守护进程，适合临时排障）**

```bash
ssh -N -L 18083:127.0.0.1:8083 root@<VPS_IP>
# 本机浏览器打开 http://127.0.0.1:18083/admin
```

### 1.4 上线边缘隔离验收命令

```bash
# 1. 公网访问 /admin 与 /internal/* 必须全部返回 HTTP 403
curl -s -o /dev/null -w "admin=%{http_code}\n" https://deliver.<你的域名>/admin
curl -s -o /dev/null -w "internal=%{http_code}\n" -X POST https://deliver.<你的域名>/internal/orders/test/unlock

# 2. 宿主机监听端口核对（8082/8083 必须仅监听 127.0.0.1，8081 必须仅监听 $BRIDGE_GW）
ss -tlnp | grep -E ":8081|:8082|:8083"
```

---

## 二、抖店与飞鸽（Douyin / Feige）官方回调配置步骤

抖店开放平台提供正规消息推送与飞鸽客服 API，是跑通冷启动单品后最稳健的合规放大渠道。

### 2.1 凭据注入与服务重启

1. 在抖店开放平台创建**自用型应用**（个体户或企业营业执照均可），申请订单查询、消息推送及飞鸽客服（`pigeon.sendMsg`）权限。
2. 将应用控制台中的 `App Key` 与 `App Secret` 写入 `/opt/auto-order-factory/.env`：

```bash
DOUDIAN_APP_KEY=你的真实AppKey
DOUDIAN_APP_SECRET=你的真实AppSecret
```

3. 重启回调服务使其加载新密钥：

```bash
sudo systemctl restart aof-webhook-server.service
```

### 2.2 消息推送地址与探活配置

1. 在抖店开放平台 -> **消息服务** -> **推送配置** 填写回调地址（注意：**末尾不要加 `/`**）：
   `https://deliver.<你的域名>/webhooks/douyin/push`
2. 点击保存时，抖店会立即下发 `tag="0"` 探活 POST 请求。`control_plane/adapters/douyin_feige.py` 会基于原始 UTF-8 请求体校验 `MD5(app-id + raw_body + DOUDIAN_APP_SECRET)`，校验通过后直接返回 `{"code": 0, "msg": "success"}`。
3. 勾选订阅以下核心交易事件，并与 `control_plane/adapters/douyin_feige.py` 中的 `DOUDIAN_TAG_MAP` 逐一核对：

| 抖店推送事件 / Tag | 内部标准事件 | 系统自动动作 |
| :--- | :--- | :--- |
| `101` / `doudian_trade_TradePaid` | `ORDER_PAID` | 按 `p_id` 幂等建单，落盘 `spec.json` 并入队 `QUEUED` |
| `103` / `doudian_trade_TradeSuccess` | `ORDER_CONFIRMED` | 状态推进 `UNLOCKED`，自动调用交付网关 `/internal/orders/{id}/unlock` 解锁原件 |
| `200` / `201`（售后/退款） | `ORDER_REFUNDED` | 状态置为 `REVOKED`，即时调用 `/internal/orders/{id}/revoke` 使预览与下载链接全部 `410` 失效 |

### 2.3 商品商家编码（SKU）绑定

在抖店商家后台为每个自动化定制商品设置**商家编码（`out_sku_id` / `biz_sku_code`）**，使其匹配 `DOUDIAN_SKU_MAP`：
* `SKU_DOC_GBT_01` -> 路由至 `doc_format_gbt`（GB/T 7714-2015 参考文献规范排版）
* `SKU_PDF_XLS_01` -> 路由至 `pdf_to_excel`（PDF / 复杂文本表格清洗与双表 Excel 生成）

### 2.4 本地/线上探活联调命令

上线保存前可直接在 VPS 上模拟发送一条 `tag="0"` 签名探活包，验证 Caddy -> `8083` 全链路通畅：

```bash
source /opt/auto-order-factory/.env
BODY='[{tag:0,msgId:smoke-0,data:{}}]'
SIGN=$(printf "%s%s%s" "$DOUDIAN_APP_KEY" "$BODY" "$DOUDIAN_APP_SECRET" | md5sum | awk '{print $1}')
curl -s -X POST https://deliver.<你的域名>/webhooks/douyin/push \
  -H "Content-Type: application/json" \
  -H "app-id: $DOUDIAN_APP_KEY" \
  -H "event-sign: $SIGN" \
  -d "$BODY"
# 预期输出: {code:0,msg:success}
```

---

## 三、闲鱼小号冷启动与防风控参数调优

闲鱼无个人开放 API，属于高风控流量池。本项目通过 `bridges/xianyu_cdp_collector.py`（只读被动监听，零页面注入）与 `bridges/xianyu_local_bridge.py`（人工节律 + 合规护栏 + 熔断器）配合降低封号风险。

### 3.1 账号与浏览器隔离铁律

1. **绝不使用主力实名号测试**：使用独立副号冷启动，绑定独立浏览器用户目录（`--user-data-dir`）。
2. **固定住宅网络 + 仅回环 CDP 端口**：采集器必须在你本地电脑（家庭宽带/住宅 IP）运行，禁止把闲鱼登录态挂在海外机房 VPS 上；Chrome 调试端口强制绑定回环地址：

```powershell
chrome.exe --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222 --user-data-dir=C:\tmp\xianyu_cdp_profile
```

3. **零外链与零导流词**：绝不在闲鱼聊天窗口发裸 URL、微信号、QQ 群或网盘链接。桥接器已内置 `sanitize_xianyu_outbound_text()` 强校验，仅允许发送 `render_delivery_voucher_card()` 合成的 PNG 凭证卡片与合规纯文本指引。

### 3.2 `BridgeConfig` 分阶段防风控参数推荐

| 参数（`bridges/xianyu_local_bridge.py` / `.env`） | 养号冷启动期（第 1–7 天） | 稳态运行期（第 8 天+） | 风控作用 |
| :--- | :--- | :--- | :--- |
| `MAX_DAILY_ORDERS`（`.env`） | `5` ~ `10` | `15` ~ `40` | 触发日接单熔断上限，防 Bug 引发集中退款拖垮店铺分 |
| `min_delay_sec` / `max_delay_sec` | `8.0` / `20.0` | `4.0` / `11.0` | 每条回传消息间的随机人工思考抖动间隔 |
| `typing_chars_per_sec` / `max_typing_delay_sec` | `8.0` / `6.0` | `12.0` / `4.0` | 按字数模拟真实打字耗时 |
| `max_msgs_per_min` / `max_msgs_per_hour` | `2` / `15` | `5` / `35` | 滚动窗口限频，超额自动 `RateLimitDeferred` 延后至下周期 |
| `quiet_hours` | `(0, 8)` | `(1, 7)` | 凌晨静默窗口，暂停自动发消息避免异常作息标记 |
| `poll_interval_sec` | `15.0` | `8.0` | 桥接轮询间隔 |
| `max_consecutive_errors` / `cooldown_sec` | `2` / `3600` | `3` / `1800` | 连续异常熔断阈值与自动冷却时长（秒） |

### 3.3 触发滑块 / 429 熔断后的标准处置

* 当 CDP 采集器遇到 HTTP `403`/`429` 或 `滑块`/`验证码`/`安全验证` 关键字时，会**立刻中止并以退出码 `2` 退出**，不污染 `runtime/xianyu_inbox.jsonl`。
* 当桥接器触发风控熔断时，状态会持久化写入 `runtime/xianyu_bridge_state.db` 的 `breaker_state` 表（`is_open=1`），后续所有周期自动跳过。
* **人工解除步骤**：
  1. 在本地 Chrome 窗口人工完成滑块/验证，确认账号无“限制发言”提示；
  2. 静置 30–60 分钟，同时下调 `max_msgs_per_min` 或加大 `min_delay_sec`；
  3. 执行复位命令后重新拉起：

```bash
python -m bridges.xianyu_local_bridge --reset-breaker
python scripts/run_local_stack.py --with-xianyu-cdp --cdp-port 9222
```

---

## 四、异常订单人工接管与纠纷举证流程

通过 Tailscale（或 SSH 隧道）打开 `/admin?state=ESCALATED`，可集中处理所有被自动拦截或失败升级的异常单。

### 4.1 四类典型异常场景与标准 SOP

| 异常场景 | 状态与特征 | 标准人工处置步骤 |
| :--- | :--- | :--- |
| **1. 沙箱失败或硬质检拦截** | `ESCALATED`；`last_event` 含 `exit_code`、`sandbox_timeout` 或 `qa_error` | 查看 `runtime/workspaces/<order_id>/input/spec.json` 与 `journalctl -u aof-worker -n 80`。若因买家输入格式畸形，手工修补 `spec.json` 后在 `/admin` 点击【重置重试】重新入队 `QUEUED`。 |
| **2. 单笔推理预算耗尽熔断** | `ESCALATED` 且 `spent_cost_cents >= max_cost_cents`（代理返回 `402`） | 评估该单利润空间；确认值得继续时，调用重试接口追加预算（最多单次 `+1000` 分）并重跑。 |
| **3. 高客单人工抽检或超时放行** | `PREVIEW_READY`，水印预览图已生成 | 在 `/admin` 直接点击缩略图查验清晰度与内容完整性；确认无误后点【批准放行】，系统先解锁交付网关再 CAS 推进为 `UNLOCKED`（记录 `actor=human:admin`）。 |
| **4. 买家申请退款或恶意仅退款** | 任意未终结状态 | 立即在 `/admin` 点【吊销退款】，交付页、水印预览与原件下载瞬间全部返回 `410`；若对方已下载原件却声称未收到货，按 4.3 导出举证包申诉。 |

### 4.2 命令行追加预算重试（API 示例）

```bash
source /opt/auto-order-factory/.env
curl -s -X POST http://127.0.0.1:8083/admin/orders/<order_id>/retry \
  -H "X-Admin-Token: $ADMIN_API_TOKEN" \
  -d "add_budget_cents=50"
```

### 4.3 售后纠纷一键举证导出（SHA-256 + 下载 IP + 状态轨迹）

遇到“已下载原件却申请仅退款”的买家，可直接从 SQLite 导出交付审计记录与完整状态流转证据提交平台小二：

```bash
ORDER_ID="<order_id>"
sqlite3 -header -column /opt/auto-order-factory/runtime/factory.db \
  "SELECT order_id, token_id, client_ip, bytes_sent, artifact_sha256, datetime(downloaded_at, 'unixepoch', 'localtime') AS downloaded_at FROM delivery_audit_logs WHERE order_id = '$ORDER_ID';"

sqlite3 -header -column /opt/auto-order-factory/runtime/factory.db \
  "SELECT from_state, to_state, actor, payload_json, datetime(created_at, 'unixepoch', 'localtime') AS at FROM order_events WHERE order_id = '$ORDER_ID' ORDER BY id ASC;"
```

---

## 五、日常巡检、热备份与紧急熔断

### 5.1 五大服务状态与实时日志

```bash
sudo systemctl status aof-llm-proxy aof-delivery-gateway aof-webhook-server aof-worker --no-pager
docker compose -f /opt/auto-order-factory/docker-compose.yml ps
sudo journalctl -u aof-worker -u aof-llm-proxy -f -n 100
```

### 5.2 SQLite WAL 在线热备（严禁直接 `cp` 正在写入的 `.db`）

```bash
mkdir -p /opt/backups
sqlite3 /opt/auto-order-factory/runtime/factory.db ".backup '/opt/backups/factory_$(date +%F_%H%M).db'"
```

### 5.3 过期工作区清理与紧急停接单

```bash
# 清理 7 天前的沙箱临时工作区（不影响 runtime/factory.db 中的审计日志与 SHA-256 指纹）
find /opt/auto-order-factory/runtime/workspaces -mindepth 1 -maxdepth 1 -type d -mtime +7 -exec rm -rf {} +

# 发现严重配方 Bug 时立即暂停自动生产（已交付链接仍正常服务）
sudo systemctl stop aof-worker.service
```

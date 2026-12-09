# GitHub 仓库初始化推送与 Ubuntu 41/41 CI 验收指南（`yangdw2024`）

本指南适配本机已验证的 `yangdw2024` GitHub 账号与 `gh` CLI 环境，用于将 `SealKiln` 安全推送至 GitHub 并完成 Ubuntu 真机 Docker 41/41（零跳过）红队 CI 验证。

---

## 一、推送前安全自检（Dry-Run 预览）

内置脚本 `scripts/publish_github.py` 在执行任何远端操作前会自动完成 4 项硬检查：工作区干净、当前位于 `main` 分支、无 `.env`/`runtime/`/`dist/`/`*.db` 误跟踪、源码无真实 Token/API Key/私钥泄露。

```bash
# 1. 仅执行安全审计并预览将要执行的建仓与推送命令（不触碰 GitHub）
python scripts/publish_github.py --repo SealKiln --visibility private --watch-ci --dry-run
```

---

## 二、一键建仓并推送到 `yangdw2024`

### 方式 A：使用 `scripts/publish_github.py`（推荐，本机 `gh` CLI 已登录 `yangdw2024`）

```bash
# 默认创建私有仓库（更安全，上线前避免暴露业务选品与配置）并自动跟踪 CI 状态：
python scripts/publish_github.py --repo SealKiln --visibility private --watch-ci

# 若确认开源展示，可显式改为 public：
# python scripts/publish_github.py --repo SealKiln --visibility public --watch-ci
```

### 方式 B：纯 Git 手动绑定远端（若你已在网页端建好空仓库）

```bash
git remote add origin https://github.com/yangdw2024/SealKiln.git
# 或使用本机已有 SSH Key：
# git remote add origin git@github.com:yangdw2024/SealKiln.git
git push -u origin main
```

---

## 三、推送后验证 Ubuntu 41/41 CI 的 8 项核心检查要点

推送 `main` 后，`.github/workflows/ci.yml` 中的 `Ubuntu Docker Sandbox + 41/41 Red-Team Suite` 会自动触发。在 GitHub Actions 页面或用 `gh run view --log` 逐项核对以下 8 个门禁：

| # | CI 步骤名称 | 必须核验的绿灯输出要点 |
| :--- | :--- | :--- |
| 1 | **Verify Python compilation and deploy script bash syntax** | 全部包字节码编译通过；`bash -n deploy/deploy_vps.sh` 退出码 `0`；确认 `deploy_vps.sh` 无 Windows `CRLF` 换行 |
| 2 | **Build hardened non-root sandbox image (`sandbox-runner:v1`)** | 镜像构建成功且输出 `Built sandbox-runner:v1 with User=65534:65534`（非 root 降权运行） |
| 3 | **Create isolated no-egress Docker network (`sandbox_internal`)** | 输出 `Network sandbox_internal Internal=true`（断网桥接无公网路由） |
| 4 | **Validate Caddyfile via official `caddy:2-alpine` image** | 官方镜像 `caddy validate` 输出 `Valid configuration`，确认 `/internal/*` 与 `/admin*` 边缘 `403` 规则语法无误 |
| 5 | **Run production pre-flight audit and 9-point Docker red-team probe** | 输出 `docker:redteam_probe: 9/9 isolation checks passed` 与 `Pre-flight verdict: PASS (fails=0, ...)` |
| 6 | **Run full 41/41 red-team and deployment test suite (zero skipped gate)** | `pytest -v` 显示 **`41 passed`（零 skipped）**，特别是 `test_docker_sandbox_hardening_and_network_isolation PASSED`；JUnit 门禁打印 `CI JUnit Gate -> total=41, skipped=0, failures=0, errors=0` |
| 7 | **Run live end-to-end demo inside real Docker sandbox** | 在 `SANDBOX_BACKEND=docker` 环境下跑完 `[1/5]` 至 `[5/5]`，真实容器产出 `references_gbt7714.docx` 与水印 PNG 并校验 `SHA-256` 一致 |
| 8 | **Build and verify clean VPS release tarball + Cleanup** | 打包成功且 `sha256sum -c SealKiln-vps-*.sha256` 返回 `OK`；`always()` 清理掉临时 `runtime/ci.env` 与 `sandbox_internal` 网络 |

---

## 四、命令行快速查 CI 日志与常见排障

```bash
# 查看最近 3 次 CI 运行状态
gh run list --repo yangdw2024/SealKiln --workflow ci.yml --limit 3

# 实时跟踪最新一次 CI（失败时返回非 0 退出码）
gh run watch <RUN_ID> --repo yangdw2024/SealKiln --exit-status

# 若某一步失败，直接拉取失败步骤日志
gh run view <RUN_ID> --repo yangdw2024/SealKiln --log-failed
```

| 常见异常现象 | 根因与处置 |
| :--- | :--- |
| 推送后 Actions 页未触发 | 确认远端分支为 `main`（或 `master`），且仓库 Settings -> Actions -> General 已允许运行工作流 |
| `skipped=1` 触发零跳过门禁失败 | 检查步骤 2/3 是否正确构建 `sandbox-runner:v1` 与 `sandbox_internal`，避免 `test_docker_sandbox_hardening_and_network_isolation` 跳过 |
| 容器内报 `PermissionError` 写 `/work/output` | 确认 `control_plane/worker.py` 已对宿主机挂载 `out_dir` 执行 `0o777` 赋权，且 `sandbox/Dockerfile` 保持 `chmod -R a+rX,a-w /app` |
| 本地提交作者显示 `yangdw2026` | GitHub 按提交邮箱 `yangdw2021@gmail.com` 归属贡献图；若希望提交显示名一致，可在仓库内执行 `git config user.name yangdw2024` |

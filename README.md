# SealKiln

[![Release](https://img.shields.io/github/v/release/yangdw2024/SealKiln?style=flat-square&color=2563eb&label=Release)](https://github.com/yangdw2024/SealKiln/releases) [![CI](https://img.shields.io/github/actions/workflow/status/yangdw2024/SealKiln/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI)](https://github.com/yangdw2024/SealKiln/actions/workflows/ci.yml) [![Website](https://img.shields.io/badge/Website-Live_Portal-2563eb?style=flat-square&logo=githubpages&logoColor=white)](https://yangdw2024.github.io/SealKiln/) [![License](https://img.shields.io/github/license/yangdw2024/SealKiln?style=flat-square)](LICENSE) [![Platform](https://img.shields.io/badge/platform-Windows_%7C_macOS_%7C_Linux-475569?style=flat-square)](https://yangdw2024.github.io/SealKiln/)

One-Order-One-Sandbox automated order intake, isolated production, hard QA, and one-time secure delivery gateway.

## Architecture

- **Adapters (`control_plane/adapters/`)**: Normalizes self-hosted Web webhooks (`/webhooks/web/order`, `/intake`), Douyin/Feige official push (`/webhooks/douyin/push`), and Xianyu bridge (`/webhooks/xianyu/event`) with HMAC/MD5 signature verification and replay protection.
- **State Machine & Budget Proxy (`control_plane/`)**: SQLite WAL database with optimistic CAS locking (`db.py`), host-side LLM budget proxy with model allowlist and per-order `asyncio.Lock` anti-TOCTOU circuit breaker (`llm_proxy.py`), and dual-backend worker (`worker.py`: hardened Docker container when available, clean-env `python -I` subprocess fallback locally).
- **Sandbox Recipes (`sandbox/`)**: Read-only non-root container + two high-margin deterministic SKUs: `doc_format_gbt` (GB/T 7714-2015 `.docx`/`.txt`) and `pdf_to_excel` (PDF/complex-text extraction, deduplication, Excel/CSV formula-injection neutralization, styled multi-sheet `.xlsx` + UTF-8-SIG `.csv` + watermarked PNG preview).
- **Secure Delivery Gateway (`delivery_gateway/`)**: Two-stage delivery (Stage 1 watermarked preview -> Stage 2 confirmation unlock -> atomic quota decrement + SHA-256 audit log).

- **Shop-Owner Admin Console (`control_plane/admin.py`, `/admin`)**: Auth-protected (HTTP Basic / `X-Admin-Token` / `Bearer`) HTML dashboard & JSON API (`/admin/api/orders`) for viewing all orders, LLM cost ledger, watermarked previews, one-click approve/unlock, one-click revoke/refund, and retrying `ESCALATED` orders with optional budget top-up. Blocked on public edge by Caddy (`403`); access over localhost or Tailscale.

- **Xianyu Local Bridge (`bridges/xianyu_local_bridge.py`)**: Human-cadence rate limiter (jitter, typing delay, minute/hour quotas, quiet hours), persistent SQLite dedup cache, anti-risk circuit breaker (captcha/429/consecutive errors), outbound URL/diversion sanitizer, HMAC-signed webhook push (`/webhooks/xianyu/event`), and two-stage PNG voucher card delivery.

## Quick Start

```bash
# 1. Run full security red-team & E2E verification suite
pytest -v

# 2. Run live end-to-end demo (paid -> sandbox -> QA -> preview -> unlock -> download)
python scripts/demo_e2e.py

# 3. Start local 4-process stack (proxy :8081, gateway :8082, webhooks/intake :8083, worker)
python scripts/run_local_stack.py
```

## Local Stack with Optional Xianyu Bridge

```bash
python scripts/run_local_stack.py --with-xianyu-bridge
# Inspect launch commands without spawning processes:
python scripts/run_local_stack.py --dry-run --with-xianyu-bridge
```

## Linux VPS One-Click Deployment & Pre-Flight Audit (Docker + Caddy)

```bash
# 1. Generate strong random secrets (chmod 600) and run secret/Caddy audit
python scripts/preflight_check.py --init-env --mode prod
python scripts/preflight_check.py --mode prod

# 2. One-click Linux VPS deployment (creates internal no-egress Docker network,
#    builds sandbox-runner:v1, validates Caddyfile, runs 9-point Docker red-team
#    probe + pytest, and installs systemd services with LLM proxy bound only to
#    the internal bridge gateway IP)
sudo bash deploy/deploy_vps.sh --domain deliver.your-real-domain.com --init-env
# Add --with-xianyu-bridge to also enable aof-xianyu-bridge.service
```

## Packaging a Clean VPS Release Tarball

```bash
# Build clean tar.gz + .sha256 in dist/ (excludes runtime/, .env, __pycache__, .pytest_cache, .git)
python scripts/package_vps_release.py --list

# Upload to Linux VPS, verify checksum, extract, and deploy:
# scp dist/auto-order-factory-vps-*.tar.gz dist/auto-order-factory-vps-*.sha256 root@<VPS_IP>:/opt/
# ssh root@<VPS_IP> "cd /opt && sha256sum -c auto-order-factory-vps-*.sha256 && tar -xzf auto-order-factory-vps-*.tar.gz"
```

## Passive Local Chrome CDP Collector for Xianyu

Capture new paid/confirmed Xianyu orders passively from a local Chrome debugging session (loopback `127.0.0.1` only, zero page injection, strips cookies/tokens/addresses and masks phone/ID/email/nick) into `runtime/xianyu_inbox.jsonl` for `bridges/xianyu_local_bridge.py`:

```bash
# 1. Start a dedicated Chrome profile with local-only CDP port 9222
# Windows example:
# chrome.exe --remote-debugging-address=127.0.0.1 --remote-debugging-port=9222 --user-data-dir=C:\tmp\xianyu_cdp_profile

# 2. One-command launch: control plane + gateway + worker + Xianyu bridge + passive CDP collector
python scripts/run_local_stack.py --with-xianyu-cdp --cdp-port 9222
# Or preview exact commands without starting processes:
python scripts/run_local_stack.py --dry-run --with-xianyu-cdp --cdp-port 9222

# (Optional) Run the passive CDP collector standalone (exits with code 2 on 429/captcha)
python -m bridges.xianyu_cdp_collector --cdp-port 9222
```

## Operations & Launch Runbook

See [`docs/LAUNCH_RUNBOOK.md`](docs/LAUNCH_RUNBOOK.md) for Linux VPS UFW firewall + Tailscale `/admin` setup, Douyin/Feige callback onboarding, Xianyu anti-risk tuning, and `ESCALATED` order takeover SOPs.

## Generating Xianyu / Douyin Listing Hero Images

```bash
# Renders real doc_format_gbt & pdf_to_excel outputs into 1200x1200 compliant PNG cards in runtime/listing_assets/
python scripts/generate_listing_assets.py
```

## GitHub Publishing & Ubuntu 41/41 CI

See [`docs/GITHUB_CI_GUIDE.md`](docs/GITHUB_CI_GUIDE.md) or preview the pre-push audit with:

```bash
python scripts/publish_github.py --repo SealKiln --visibility private --watch-ci --dry-run
```

## Global & Overseas Commerce Adapters

- **Stripe Checkout / Payment Links** (`POST /webhooks/stripe/event`): Official `Stripe-Signature` (`t=...,v1=...` HMAC-SHA256 + ±300s replay protection) handling `checkout.session.completed` (`paid`) and `charge.refunded` (instant delivery revocation).
- **Lemon Squeezy (Merchant of Record)** (`POST /webhooks/lemonsqueezy/event`): Official `X-Signature` HMAC-SHA256 handling `order_created` (`paid`) and `order_refunded` — handles global VAT/sales tax for solo developers selling worldwide.
- **Afdian / 爱发电 (Domestic Solo Creator Commerce)** (`POST /webhooks/afdian/event`): Dual-layer anti-forgery verification (`AFDIAN_WEBHOOK_TOKEN` constant-time check + authoritative `/api/open/query-order` MD5-signed cross-check on `status=2`, `plan_id`, `user_id`, and `total_amount`), dynamic SKU routing via `AFDIAN_SKU_MAP_JSON`, automatic shipping-PII stripping, and official `/api/open/send-msg` buyer notice helper.

## License (Open-Core Dual Licensing)

- **Open-Source Core**: Licensed under the [GNU AGPL-3.0-or-later](LICENSE) (free for personal use, research, self-hosting, and open-source contributors; modified network-service deployments must disclose source under AGPLv3).
- **Commercial / Closed-Source Extensions**: See [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) for commercial white-label licensing and closed-source vertical SKU recipe packs (`SealKiln-Pro`).

---

## Governance & Resources

- **Interactive Website**: [https://yangdw2024.github.io/SealKiln/](https://yangdw2024.github.io/SealKiln/)
- **Trust & Policies**: [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md)

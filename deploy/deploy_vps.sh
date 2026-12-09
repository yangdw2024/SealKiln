#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$APP_DIR"

DOMAIN=""
INIT_ENV=0
SKIP_SYSTEMD=0
WITH_XIANYU_BRIDGE=0
ALLOW_PLACEHOLDER=0
SANDBOX_IMAGE="sandbox-runner:v1"
SANDBOX_NETWORK="sandbox_internal"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --init-env) INIT_ENV=1; shift ;;
    --skip-systemd) SKIP_SYSTEMD=1; shift ;;
    --with-xianyu-bridge) WITH_XIANYU_BRIDGE=1; shift ;;
    --allow-placeholder-domain) ALLOW_PLACEHOLDER=1; shift ;;
    -h|--help)
      echo "Usage: bash deploy/deploy_vps.sh [--domain fqdn] [--init-env] [--with-xianyu-bridge] [--skip-systemd] [--allow-placeholder-domain]"
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

echo "[1/8] Checking Linux VPS prerequisites (docker, compose, python3)..."
for bin in docker python3; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: $bin is required" >&2; exit 1; }
done
docker info >/dev/null 2>&1 || { echo "ERROR: Docker daemon is not reachable" >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "ERROR: docker compose plugin is required" >&2; exit 1; }

echo "[2/8] Preparing Python virtualenv (.venv)..."
if [[ ! -x "$APP_DIR/.venv/bin/python" ]]; then
  python3 -m venv "$APP_DIR/.venv"
fi
VENV_PY="$APP_DIR/.venv/bin/python"
"$VENV_PY" -m pip install --upgrade pip >/dev/null
"$VENV_PY" -m pip install -e ".[dev]" reportlab >/dev/null

echo "[3/8] Ensuring strong production .env secrets..."
if [[ ! -f "$APP_DIR/.env" ]]; then
  if [[ "$INIT_ENV" -eq 1 ]]; then
    "$VENV_PY" scripts/preflight_check.py --init-env --mode prod
  else
    echo "ERROR: .env not found. Re-run with --init-env or run: python3 scripts/preflight_check.py --init-env" >&2
    exit 1
  fi
fi
chmod 600 "$APP_DIR/.env"

if [[ -n "$DOMAIN" ]]; then
  echo "[4/8] Configuring domain $DOMAIN in infra/Caddyfile and .env..."
  "$VENV_PY" -c "from pathlib import Path; p=Path('infra/Caddyfile'); p.write_text(p.read_text(encoding='utf-8').replace('deliver.yourdomain.com', '$DOMAIN'), encoding='utf-8', newline='\n')"
  "$VENV_PY" -c "from pathlib import Path; p=Path('.env'); ls=[('DELIVERY_PUBLIC_BASE_URL=https://$DOMAIN' if l.startswith('DELIVERY_PUBLIC_BASE_URL=') else l) for l in p.read_text(encoding='utf-8').splitlines()]; p.write_text('\n'.join(ls)+'\n', encoding='utf-8', newline='\n')"
else
  echo "[4/8] Keeping existing infra/Caddyfile domain configuration..."
fi

echo "[5/8] Verifying or creating isolated no-internet Docker network ($SANDBOX_NETWORK)..."
if ! docker network inspect "$SANDBOX_NETWORK" >/dev/null 2>&1; then
  docker network create --driver bridge --internal "$SANDBOX_NETWORK"
fi
IS_INTERNAL="$(docker network inspect -f '{{.Internal}}' "$SANDBOX_NETWORK")"
if [[ "$IS_INTERNAL" != "true" ]]; then
  echo "FATAL: Docker network $SANDBOX_NETWORK is NOT internal (Internal=$IS_INTERNAL). Remove it and re-run!" >&2
  exit 1
fi
BRIDGE_GW="$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$SANDBOX_NETWORK")"
echo "  -> sandbox_internal gateway IP: $BRIDGE_GW"
"$VENV_PY" -c "from pathlib import Path; p=Path('.env'); ls=[('HOST_PROXY_URL=http://$BRIDGE_GW:8081/v1' if l.startswith('HOST_PROXY_URL=http://127.0.0.1:') else l) for l in p.read_text(encoding='utf-8').splitlines()]; p.write_text('\n'.join(ls)+'\n', encoding='utf-8', newline='\n')"

echo "[6/8] Building hardened non-root sandbox image ($SANDBOX_IMAGE)..."
docker build -t "$SANDBOX_IMAGE" -f sandbox/Dockerfile .

echo "[7/8] Validating Caddyfile, launching Caddy, and running production red-team preflight + pytest..."
docker run --rm -v "$APP_DIR/infra/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2-alpine caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
docker compose up -d caddy

PREFLIGHT_ARGS=(--mode prod --require-docker --run-docker-probe)
if [[ "$ALLOW_PLACEHOLDER" -eq 1 ]]; then
  PREFLIGHT_ARGS+=(--allow-placeholder-domain)
fi
"$VENV_PY" scripts/preflight_check.py "${PREFLIGHT_ARGS[@]}"
SANDBOX_IMAGE="$SANDBOX_IMAGE" SANDBOX_NETWORK="$SANDBOX_NETWORK" "$VENV_PY" -m pytest -v

echo "[8/8] Generating systemd service units in deploy/systemd/..."
UNIT_DIR="$APP_DIR/deploy/systemd"
mkdir -p "$UNIT_DIR"
RUN_USER="${SUDO_USER:-$(id -un)}"

write_unit() {
  local name="$1"
  local desc="$2"
  local exec_cmd="$3"
  cat > "$UNIT_DIR/${name}.service" <<EOF
[Unit]
Description=${desc}
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
WorkingDirectory=${APP_DIR}
Environment=PYTHONPATH=${APP_DIR}
EnvironmentFile=${APP_DIR}/.env
ExecStart=${exec_cmd}
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
}

write_unit "aof-llm-proxy" "Auto Order Factory Host LLM Budget Proxy" "$VENV_PY -m uvicorn control_plane.llm_proxy:app --host $BRIDGE_GW --port 8081"
write_unit "aof-delivery-gateway" "Auto Order Factory Secure Delivery Gateway" "$VENV_PY -m uvicorn delivery_gateway.app:app --host 127.0.0.1 --port 8082"
write_unit "aof-webhook-server" "Auto Order Factory Webhooks and Admin Console" "$VENV_PY -m uvicorn control_plane.webhook_server:app --host 127.0.0.1 --port 8083"
write_unit "aof-worker" "Auto Order Factory Isolated Sandbox Worker" "$VENV_PY -m control_plane.worker"
write_unit "aof-xianyu-bridge" "Auto Order Factory Xianyu Local Bridge" "$VENV_PY -m bridges.xianyu_local_bridge"

SERVICES=(aof-llm-proxy aof-delivery-gateway aof-webhook-server aof-worker)
if [[ "$WITH_XIANYU_BRIDGE" -eq 1 ]]; then
  SERVICES+=(aof-xianyu-bridge)
fi

if [[ "$SKIP_SYSTEMD" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
  if [[ "$(id -u)" -eq 0 ]]; then
    cp "$UNIT_DIR"/*.service /etc/systemd/system/
    systemctl daemon-reload
    for svc in "${SERVICES[@]}"; do
      systemctl enable --now "${svc}.service"
    done
    echo "Systemd services enabled and started: ${SERVICES[*]}"
  else
    echo "Units written to $UNIT_DIR. Run with sudo to install into /etc/systemd/system/."
  fi
else
  echo "Skipped systemd installation (--skip-systemd or systemctl unavailable). Units written to $UNIT_DIR."
fi

echo "Deployment and red-team preflight complete!"

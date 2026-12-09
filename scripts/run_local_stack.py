import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def build_local_env(base_env: dict[str, str] | None = None, proxy_port: int = 8081, gateway_port: int = 8082, webhook_port: int = 8083) -> dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    env['PYTHONPATH'] = str(ROOT)
    env.setdefault('PROXY_HMAC_SECRET', 'local-dev-proxy-secret')
    env.setdefault('PICKUP_CODE_SALT', 'local-dev-pickup-salt')
    env.setdefault('INTERNAL_API_SECRET', 'local-dev-internal-secret')
    env.setdefault('WEB_WEBHOOK_SECRET', 'local-dev-web-secret')
    env.setdefault('DOUDIAN_APP_KEY', 'local-dev-doudian-key')
    env.setdefault('DOUDIAN_APP_SECRET', 'local-dev-doudian-secret')
    env.setdefault('XIANYU_BRIDGE_SECRET', 'local-dev-xianyu-secret')
    env.setdefault('ADMIN_API_TOKEN', 'local-dev-admin-token')
    env.setdefault('HOST_PROXY_URL', 'http://127.0.0.1:' + f'{proxy_port}/v1')
    env.setdefault('GATEWAY_INTERNAL_URL', 'http://127.0.0.1:' + f'{gateway_port}')
    env.setdefault('DELIVERY_PUBLIC_BASE_URL', 'http://127.0.0.1:' + f'{gateway_port}')
    env.setdefault('WEBHOOK_BASE_URL', 'http://127.0.0.1:' + f'{webhook_port}')
    return env


def build_process_specs(python_exe: str = sys.executable, host: str = '127.0.0.1', proxy_port: int = 8081, gateway_port: int = 8082, webhook_port: int = 8083, with_xianyu_bridge: bool = False, with_xianyu_cdp: bool = False, cdp_port: int = 9222) -> list[tuple[str, list[str]]]:
    specs: list[tuple[str, list[str]]] = [
        ('llm_proxy', [python_exe, '-m', 'uvicorn', 'control_plane.llm_proxy:app', '--host', host, '--port', str(proxy_port)]),
        ('delivery_gateway', [python_exe, '-m', 'uvicorn', 'delivery_gateway.app:app', '--host', host, '--port', str(gateway_port)]),
        ('webhook_server', [python_exe, '-m', 'uvicorn', 'control_plane.webhook_server:app', '--host', host, '--port', str(webhook_port)]),
        ('worker', [python_exe, '-m', 'control_plane.worker']),
    ]
    if with_xianyu_bridge or with_xianyu_cdp:
        specs.append(('xianyu_bridge', [python_exe, '-m', 'bridges.xianyu_local_bridge']))
    if with_xianyu_cdp:
        specs.append(('xianyu_cdp', [python_exe, '-m', 'bridges.xianyu_cdp_collector', '--cdp-host', '127.0.0.1', '--cdp-port', str(cdp_port)]))
    return specs


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Start Auto Order Factory local development stack')
    parser.add_argument('--with-xianyu-bridge', action='store_true', default=os.environ.get('ENABLE_XIANYU_BRIDGE', '').lower() in ('1', 'true', 'yes'), help='Also launch bridges.xianyu_local_bridge daemon')
    parser.add_argument('--with-xianyu-cdp', action='store_true', default=os.environ.get('ENABLE_XIANYU_CDP', '').lower() in ('1', 'true', 'yes'), help='Also launch local Chrome CDP collector (automatically enables xianyu_bridge)')
    parser.add_argument('--cdp-port', type=int, default=int(os.environ.get('XIANYU_CDP_PORT', '9222')), help='Local Chrome remote debugging port for --with-xianyu-cdp')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--proxy-port', type=int, default=8081)
    parser.add_argument('--gateway-port', type=int, default=8082)
    parser.add_argument('--webhook-port', type=int, default=8083)
    parser.add_argument('--dry-run', action='store_true', help='Print resolved launch plan and exit')
    args = parser.parse_args(argv)
    if args.with_xianyu_cdp:
        args.with_xianyu_bridge = True
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    env = build_local_env(proxy_port=args.proxy_port, gateway_port=args.gateway_port, webhook_port=args.webhook_port)
    specs = build_process_specs(host=args.host, proxy_port=args.proxy_port, gateway_port=args.gateway_port, webhook_port=args.webhook_port, with_xianyu_bridge=args.with_xianyu_bridge, with_xianyu_cdp=args.with_xianyu_cdp, cdp_port=args.cdp_port)
    if args.dry_run:
        print('Dry-run launch plan:')
        for name, cmd in specs:
            print(f'  [{name}] ' + ' '.join(cmd))
        return 0
    procs = [(name, subprocess.Popen(cmd, cwd=str(ROOT), env=env)) for name, cmd in specs]
    base = 'http://' + args.host
    print('Auto Order Factory local stack running:')
    print(f'  LLM Proxy        -> {base}:{args.proxy_port}/health')
    print(f'  Delivery Gateway -> {base}:{args.gateway_port}/health')
    print(f'  Web Intake Form  -> {base}:{args.webhook_port}/intake')
    print(f'  Admin Console    -> {base}:{args.webhook_port}/admin  (Basic password: {env["ADMIN_API_TOKEN"]})')
    if args.with_xianyu_bridge:
        print('  Xianyu Bridge    -> ACTIVE (runtime/xianyu_inbox.jsonl -> runtime/xianyu_outbox/)')
    if args.with_xianyu_cdp:
        print(f'  Xianyu CDP       -> ACTIVE (127.0.0.1:{args.cdp_port} -> runtime/xianyu_inbox.jsonl)')
    print('Press Ctrl+C to stop all services.')
    def _shutdown(*_args):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _shutdown)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        for _, p in procs:
            p.terminate()
        for _, p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

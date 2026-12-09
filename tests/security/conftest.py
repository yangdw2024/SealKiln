import hashlib
import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

os.environ.setdefault("PROXY_HMAC_SECRET", "redteam-test-hmac-secret")
os.environ.setdefault("UPSTREAM_LLM_API_KEY", "sk-real-secret-must-never-leak")
os.environ.setdefault("PICKUP_CODE_SALT", "redteam-pickup-salt")
os.environ.setdefault("INTERNAL_API_SECRET", "redteam-internal-secret")
os.environ.setdefault("WEB_WEBHOOK_SECRET", "redteam-web-secret")
os.environ.setdefault("DOUDIAN_APP_KEY", "redteam-dy-key")
os.environ.setdefault("DOUDIAN_APP_SECRET", "redteam-dy-secret")
os.environ.setdefault("XIANYU_BRIDGE_SECRET", "redteam-xy-secret")
os.environ.setdefault("ADMIN_API_TOKEN", "redteam-admin-token")
os.environ.setdefault("STRIPE_WEBHOOK_SECRET", "redteam-stripe-secret")
os.environ.setdefault("LEMONSQUEEZY_WEBHOOK_SECRET", "redteam-lemonsqueezy-secret")
os.environ.setdefault("AFDIAN_USER_ID", "redteam_afdian_uid")
os.environ.setdefault("AFDIAN_API_TOKEN", "redteam-afdian-api-token")
os.environ.setdefault("AFDIAN_WEBHOOK_TOKEN", "redteam-afdian-webhook-token")

from control_plane import admin as admin_mod
from control_plane import db as db_mod
from control_plane import llm_proxy
from control_plane import worker as worker_mod
from control_plane.adapters import base as adapter_base
from control_plane.adapters import xianyu_bridge as xianyu_mod
from delivery_gateway import app as gateway_mod


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class MockUpstreamState:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.prompt_tokens = 100_000
        self.completion_tokens = 25_000
        self.delay_seconds = 0.0


@pytest.fixture()
def mock_upstream_llm():
    state = MockUpstreamState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            if state.delay_seconds > 0:
                time.sleep(state.delay_seconds)
            length = int(self.headers.get('Content-Length', '0'))
            body = json.loads(self.rfile.read(length).decode('utf-8'))
            state.calls.append({'path': self.path, 'auth': self.headers.get('Authorization'), 'body': body})
            resp = {
                'id': 'chatcmpl-redteam-mock',
                'object': 'chat.completion',
                'model': body.get('model'),
                'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': 'ok'}, 'finish_reason': 'stop'}],
                'usage': {'prompt_tokens': state.prompt_tokens, 'completion_tokens': state.completion_tokens, 'total_tokens': state.prompt_tokens + state.completion_tokens},
            }
            payload = json.dumps(resp).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    port = get_free_port()
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield 'http://127.0.0.1:' + f'{port}/v1', state
    server.shutdown()
    server.server_close()


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch, mock_upstream_llm):
    upstream_url, upstream_state = mock_upstream_llm
    db_file = tmp_path / 'factory.db'
    ws_dir = tmp_path / 'workspaces'
    artifacts_dir = tmp_path / 'artifacts'
    ws_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(db_mod, 'DB_PATH', db_file)
    monkeypatch.setattr(worker_mod, 'WORKSPACES_ROOT', ws_dir.resolve())
    monkeypatch.setattr(worker_mod, 'ARTIFACTS_ROOT', artifacts_dir.resolve())
    monkeypatch.setattr(adapter_base, 'WORKSPACES_ROOT', ws_dir.resolve())
    monkeypatch.setattr(gateway_mod, 'ARTIFACTS_ROOT', artifacts_dir.resolve())
    monkeypatch.setattr(admin_mod, 'ARTIFACTS_ROOT', artifacts_dir.resolve())
    monkeypatch.setattr(admin_mod, 'WORKSPACES_ROOT', ws_dir.resolve())
    monkeypatch.setattr(xianyu_mod, 'ARTIFACTS_ROOT', artifacts_dir.resolve())
    monkeypatch.setattr(xianyu_mod, 'WORKSPACES_ROOT', ws_dir.resolve())
    monkeypatch.setattr(llm_proxy, 'UPSTREAM_BASE_URL', upstream_url)
    llm_proxy.ORDER_LOCKS.clear()
    db_mod.init_db()

    def seed_order(order_id: str = 'ord_001', state: str = 'RUNNING', max_cost_cents: int = 5, spent_cost_cents: int = 0) -> str:
        now = int(time.time())
        with db_mod.get_conn() as conn:
            conn.execute('INSERT INTO orders (order_id, platform, platform_order_id, sku_code, state, version, spec_json, max_cost_cents, spent_cost_cents, retry_count, lease_until, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?, ?, ?)', (order_id, 'web', f'plat_{order_id}', 'doc_format_gbt', state, '{}', max_cost_cents, spent_cost_cents, now + 300, now, now))
        return order_id

    def seed_delivery_token(order_id: str = 'ord_001', token_id: str = 'tok_test_001', stage: str = 'preview', pickup_code: str = '123456', downloads_remaining: int = 3, expires_in: int = 3600, revoked: int = 0, custom_artifact_rel_path: str | None = None) -> dict[str, Any]:
        order_dir = artifacts_dir / order_id
        order_dir.mkdir(parents=True, exist_ok=True)
        artifact_bytes = b'PK\x03\x04redteam-verified-deliverable-content'
        (order_dir / 'deliverable.zip').write_bytes(artifact_bytes)
        (order_dir / 'preview_watermarked.png').write_bytes(b'\x89PNG\r\n\x1a\nfake-preview')
        sha256_hex = hashlib.sha256(artifact_bytes).hexdigest()
        salt = os.environ['PICKUP_CODE_SALT']
        pickup_hash = hashlib.sha256(f'{salt}:{pickup_code}'.encode('utf-8')).hexdigest()
        with db_mod.get_conn() as conn:
            conn.execute('INSERT INTO delivery_tokens (token_id, order_id, stage, pickup_code_hash, preview_rel_path, artifact_rel_path, artifact_sha256, downloads_remaining, expires_at, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', (token_id, order_id, stage, pickup_hash, f'{order_id}/preview_watermarked.png', custom_artifact_rel_path or f'{order_id}/deliverable.zip', sha256_hex, downloads_remaining, int(time.time()) + expires_in, revoked))
        return {'token_id': token_id, 'pickup_code': pickup_code, 'sha256': sha256_hex, 'bytes': artifact_bytes}

    return {'db_file': db_file, 'workspaces_dir': ws_dir, 'artifacts_dir': artifacts_dir, 'upstream_state': upstream_state, 'seed_order': seed_order, 'seed_delivery_token': seed_delivery_token}

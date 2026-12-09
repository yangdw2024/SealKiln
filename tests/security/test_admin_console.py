import base64
import hashlib
import json
import os
import threading
import time

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from control_plane import admin as admin_mod
from control_plane import db as db_mod
from control_plane import worker as worker_mod
from control_plane.webhook_server import app as webhook_app
from delivery_gateway.app import app as gateway_app
from tests.security.conftest import get_free_port


@pytest.fixture()
def live_gateway_for_admin(isolated_env, monkeypatch):
    port = get_free_port()
    cfg = uvicorn.Config(gateway_app, host='127.0.0.1', port=port, log_level='error')
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    gw_url = 'http://127.0.0.1:' + str(port)
    for _ in range(80):
        try:
            httpx.get(f'{gw_url}/health', timeout=0.5)
            break
        except Exception:
            time.sleep(0.05)
    monkeypatch.setattr(admin_mod, 'GATEWAY_INTERNAL_URL', gw_url)
    yield gw_url
    srv.should_exit = True
    th.join(timeout=3)


def _admin_headers() -> dict[str, str]:
    return {'X-Admin-Token': os.environ['ADMIN_API_TOKEN']}


def test_admin_auth_guards_and_xss_escaping(isolated_env):
    client = TestClient(webhook_app)
    # 1. Missing or wrong credentials -> 401 on all admin routes
    for method, path in [('GET', '/admin'), ('GET', '/admin/api/orders'), ('GET', '/admin/orders/ord_x/preview'), ('POST', '/admin/orders/ord_x/approve'), ('POST', '/admin/orders/ord_x/revoke'), ('POST', '/admin/orders/ord_x/retry')]:
        r = client.request(method, path)
        assert r.status_code == 401, (method, path, r.status_code)
        assert 'Basic' in r.headers.get('www-authenticate', '')
    assert client.get('/admin/api/orders', headers={'X-Admin-Token': 'wrong-token'}).status_code == 401

    # 2. Valid X-Admin-Token, Bearer, and HTTP Basic Auth all pass
    tok = os.environ['ADMIN_API_TOKEN']
    basic_b64 = base64.b64encode(f'owner:{tok}'.encode('utf-8')).decode('ascii')
    assert client.get('/admin/api/orders', headers={'X-Admin-Token': tok}).status_code == 200
    assert client.get('/admin/api/orders', headers={'Authorization': f'Bearer {tok}'}).status_code == 200
    assert client.get('/admin', headers={'Authorization': f'Basic {basic_b64}'}).status_code == 200

    # 3. Malicious script in platform_order_id must be HTML-escaped in dashboard
    now = int(time.time())
    with db_mod.get_conn() as conn:
        conn.execute('INSERT INTO orders (order_id, platform, platform_order_id, sku_code, state, version, spec_json, max_cost_cents, spent_cost_cents, retry_count, lease_until, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, 150, 12, 0, 0, ?, ?)', ('ord_xss_1', 'web', '<script>alert(1)</script>', 'doc_format_gbt', 'PREVIEW_READY', '{}', now, now))
    html_resp = client.get('/admin', headers=_admin_headers())
    assert html_resp.status_code == 200
    assert '<script>alert(1)</script>' not in html_resp.text
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html_resp.text


def test_admin_dashboard_cost_visibility_filter_and_preview(isolated_env):
    isolated_env['seed_order'](order_id='ord_a', state='PREVIEW_READY', max_cost_cents=150, spent_cost_cents=18)
    isolated_env['seed_order'](order_id='ord_b', state='ESCALATED', max_cost_cents=300, spent_cost_cents=42)
    isolated_env['seed_delivery_token'](order_id='ord_a', token_id='tok_a', stage='preview', pickup_code='555666')
    client = TestClient(webhook_app)

    # Summary aggregates all orders and costs accurately
    res = client.get('/admin/api/orders', headers=_admin_headers()).json()
    assert res['summary']['total_orders'] == 2
    assert res['summary']['total_spent_cents'] == 60
    assert res['summary']['total_max_cost_cents'] == 450
    assert res['summary']['by_state']['PREVIEW_READY'] == 1
    assert res['summary']['by_state']['ESCALATED'] == 1

    # State query filter works
    esc_only = client.get('/admin/api/orders?state=ESCALATED', headers=_admin_headers()).json()
    assert len(esc_only['orders']) == 1 and esc_only['orders'][0]['order_id'] == 'ord_b'

    # Direct watermarked preview endpoint serves PNG and blocks traversal
    r_png = client.get('/admin/orders/ord_a/preview', headers=_admin_headers())
    assert r_png.status_code == 200 and r_png.content.startswith(b'\x89PNG')
    assert r_png.headers.get('cache-control') == 'no-store'
    assert client.get('/admin/orders/..%2Ffactory.db/preview', headers=_admin_headers()).status_code == 404


def test_admin_one_click_approve_unlocks_live_gateway(isolated_env, live_gateway_for_admin):
    isolated_env['seed_order'](order_id='ord_app_1', state='PREVIEW_READY')
    tok = isolated_env['seed_delivery_token'](order_id='ord_app_1', token_id='tok_app_1', stage='preview', pickup_code='246810')
    wh = TestClient(webhook_app)

    with httpx.Client(base_url=live_gateway_for_admin) as gw:
        # Before admin approval, buyer download is locked (423)
        assert gw.post(f'/d/{tok["token_id"]}/download', data={'pickup_code': '246810'}).status_code == 423

        # Admin approves via HTML form -> 303 redirect to /admin
        r_app = wh.post('/admin/orders/ord_app_1/approve', headers={**_admin_headers(), 'Accept': 'text/html'}, follow_redirects=False)
        assert r_app.status_code == 303 and r_app.headers['location'] == '/admin'

        # Second approve attempt -> 409 conflict
        assert wh.post('/admin/orders/ord_app_1/approve', headers=_admin_headers()).status_code == 409

        # Buyer can now download final deliverable with exact SHA-256
        r_dl = gw.post(f'/d/{tok["token_id"]}/download', data={'pickup_code': '246810'})
        assert r_dl.status_code == 200
        assert hashlib.sha256(r_dl.content).hexdigest() == tok['sha256']

    with db_mod.get_conn() as conn:
        row = conn.execute('SELECT state FROM orders WHERE order_id = ?', ('ord_app_1',)).fetchone()
        ev = conn.execute('SELECT actor, from_state, to_state FROM order_events WHERE order_id = ? ORDER BY id DESC LIMIT 1', ('ord_app_1',)).fetchone()
    assert row['state'] == 'UNLOCKED'
    assert ev['actor'] == 'human:admin' and ev['from_state'] == 'PREVIEW_READY' and ev['to_state'] == 'UNLOCKED'


def test_admin_one_click_revoke_kills_gateway_and_prevents_repeat(isolated_env, live_gateway_for_admin):
    isolated_env['seed_order'](order_id='ord_rv_1', state='UNLOCKED')
    tok = isolated_env['seed_delivery_token'](order_id='ord_rv_1', token_id='tok_rv_1', stage='final', pickup_code='135790')
    wh = TestClient(webhook_app)

    r_rev = wh.post('/admin/orders/ord_rv_1/revoke', headers=_admin_headers(), data={'reason': 'buyer_refund_request'})
    assert r_rev.status_code == 200 and r_rev.json()['state'] == 'REVOKED'
    assert wh.post('/admin/orders/ord_rv_1/revoke', headers=_admin_headers()).status_code == 409

    with httpx.Client(base_url=live_gateway_for_admin) as gw:
        assert gw.get(f'/d/{tok["token_id"]}').status_code == 410
        assert gw.get(f'/d/{tok["token_id"]}/preview').status_code == 410
        assert gw.post(f'/d/{tok["token_id"]}/download', data={'pickup_code': '135790'}).status_code == 410


def test_admin_retry_escalated_order_recovers_through_worker(isolated_env):
    oid = isolated_env['seed_order'](order_id='ord_esc_1', state='ESCALATED', max_cost_cents=150, spent_cost_cents=150)
    with db_mod.get_conn() as conn:
        conn.execute('UPDATE orders SET retry_count = 2 WHERE order_id = ?', (oid,))
    in_dir = isolated_env['workspaces_dir'] / oid / 'input'
    in_dir.mkdir(parents=True, exist_ok=True)
    (in_dir / 'spec.json').write_text(json.dumps({'doc_title': '重试恢复订单', 'raw_references': ['Wang X | Retry Test | Nature | 2026 | 650 | 1-8']}, ensure_ascii=False), encoding='utf-8')

    wh = TestClient(webhook_app)
    # Non-ESCALATED order cannot be retried
    isolated_env['seed_order'](order_id='ord_ok_1', state='PREVIEW_READY')
    assert wh.post('/admin/orders/ord_ok_1/retry', headers=_admin_headers()).status_code == 409

    # Retry ESCALATED order with optional +50 cents budget top-up
    r_retry = wh.post(f'/admin/orders/{oid}/retry', headers=_admin_headers(), data={'add_budget_cents': '50'})
    assert r_retry.status_code == 200
    assert r_retry.json()['state'] == 'QUEUED' and r_retry.json()['max_cost_cents'] == 200

    with db_mod.get_conn() as conn:
        row = conn.execute('SELECT state, retry_count, max_cost_cents FROM orders WHERE order_id = ?', (oid,)).fetchone()
    assert row['state'] == 'QUEUED' and row['retry_count'] == 0 and row['max_cost_cents'] == 200

    # Worker picks up the retried order and completes sandbox + QA -> PREVIEW_READY
    res = worker_mod.process_one_order()
    assert res and res['order_id'] == oid and res['state'] == 'PREVIEW_READY'
    # Admin can now directly view the newly generated watermarked preview
    r_prev = wh.get(f'/admin/orders/{oid}/preview', headers=_admin_headers())
    assert r_prev.status_code == 200 and r_prev.content.startswith(b'\x89PNG')

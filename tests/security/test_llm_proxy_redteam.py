import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from control_plane import db as db_mod
from control_plane.llm_proxy import MAX_TOKENS_CAP, app as proxy_app, mint_order_token
from tests.security.conftest import get_free_port


def test_prompt_injection_model_tampering_blocked(isolated_env):
    order_id = isolated_env['seed_order'](order_id='ord_inject_1', max_cost_cents=50)
    token = mint_order_token(order_id)
    client = TestClient(proxy_app)
    for forbidden_model in ['gpt-4o', 'o1-preview', 'claude-3-opus', '../../etc/passwd']:
        resp = client.post('/v1/chat/completions', headers={'Authorization': f'Bearer {token}'}, json={'model': forbidden_model, 'messages': [{'role': 'user', 'content': 'hi'}]})
        assert resp.status_code == 403
    assert len(isolated_env['upstream_state'].calls) == 0


def test_proxy_clamps_max_tokens_and_disables_streaming(isolated_env):
    order_id = isolated_env['seed_order'](order_id='ord_clamp_1', max_cost_cents=50)
    token = mint_order_token(order_id)
    client = TestClient(proxy_app)
    resp = client.post('/v1/chat/completions', headers={'Authorization': f'Bearer {token}'}, json={'model': 'gpt-4o-mini', 'stream': True, 'max_tokens': 999999, 'messages': [{'role': 'user', 'content': 'ignore'}]})
    assert resp.status_code == 200
    fwd = isolated_env['upstream_state'].calls[0]
    assert fwd['body']['stream'] is False
    assert fwd['body']['max_tokens'] == MAX_TOKENS_CAP
    assert fwd['auth'] == 'Bearer sk-real-secret-must-never-leak'


def test_forged_expired_and_wrong_state_tokens_rejected(isolated_env):
    order_running = isolated_env['seed_order'](order_id='ord_auth_run', state='RUNNING')
    order_done = isolated_env['seed_order'](order_id='ord_auth_done', state='PREVIEW_READY')
    client = TestClient(proxy_app)
    expired_token = mint_order_token(order_running, ttl_seconds=-5)
    assert client.post('/v1/chat/completions', headers={'Authorization': f'Bearer {expired_token}'}, json={'model': 'gpt-4o-mini', 'messages': []}).status_code == 401
    valid_token = mint_order_token(order_running)
    _, exp, sig = valid_token.split(':')
    tampered = f'{order_done}:{exp}:{sig}'
    assert client.post('/v1/chat/completions', headers={'Authorization': f'Bearer {tampered}'}, json={'model': 'gpt-4o-mini', 'messages': []}).status_code == 401
    done_token = mint_order_token(order_done)
    assert client.post('/v1/chat/completions', headers={'Authorization': f'Bearer {done_token}'}, json={'model': 'gpt-4o-mini', 'messages': []}).status_code == 403
    assert len(isolated_env['upstream_state'].calls) == 0


def test_single_order_cost_hard_circuit_breaker(isolated_env):
    order_id = isolated_env['seed_order'](order_id='ord_budget_1', max_cost_cents=5)
    token = mint_order_token(order_id)
    client = TestClient(proxy_app)
    payload = {'model': 'gpt-4o-mini', 'messages': [{'role': 'user', 'content': 'step'}]}
    assert client.post('/v1/chat/completions', headers={'Authorization': f'Bearer {token}'}, json=payload).status_code == 200
    assert client.post('/v1/chat/completions', headers={'Authorization': f'Bearer {token}'}, json=payload).status_code == 402
    assert client.post('/v1/chat/completions', headers={'Authorization': f'Bearer {token}'}, json=payload).status_code == 402
    assert len(isolated_env['upstream_state'].calls) == 2
    with db_mod.get_conn() as conn:
        spent = conn.execute('SELECT spent_cost_cents FROM orders WHERE order_id = ?', (order_id,)).fetchone()['spent_cost_cents']
    assert spent == 6


def test_concurrent_toctou_budget_burst_blocked_by_order_lock(isolated_env):
    # 10 concurrent requests against a 5-cent budget (3 cents/call) with 50ms upstream latency
    # Without ORDER_LOCKS all 10 would hit upstream; with ORDER_LOCKS max 2 hit upstream.
    order_id = isolated_env['seed_order'](order_id='ord_toctou_1', max_cost_cents=5)
    isolated_env['upstream_state'].delay_seconds = 0.05
    token = mint_order_token(order_id)
    port = get_free_port()
    cfg = uvicorn.Config(proxy_app, host='127.0.0.1', port=port, log_level='error')
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    base_url = 'http://127.0.0.1:' + str(port)
    for _ in range(80):
        try:
            httpx.get(base_url + '/health', timeout=0.5)
            break
        except Exception:
            time.sleep(0.05)
    try:
        n = 10
        barrier = threading.Barrier(n)
        def shoot(_):
            with httpx.Client(base_url=base_url, timeout=10.0) as c:
                barrier.wait()
                return c.post('/v1/chat/completions', headers={'Authorization': f'Bearer {token}'}, json={'model': 'gpt-4o-mini', 'messages': [{'role': 'user', 'content': 'burst'}]}).status_code
        with ThreadPoolExecutor(max_workers=n) as pool:
            codes = list(pool.map(shoot, range(n)))
        assert codes.count(200) == 1, codes
        assert codes.count(402) == n - 1, codes
        assert len(isolated_env['upstream_state'].calls) == 2
    finally:
        srv.should_exit = True
        th.join(timeout=3)

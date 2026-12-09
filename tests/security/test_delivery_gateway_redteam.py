import hashlib
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
import uvicorn

from control_plane import db as db_mod
from delivery_gateway.app import app as gateway_app
from tests.security.conftest import get_free_port


@pytest.fixture()
def live_gateway_url(isolated_env):
    port = get_free_port()
    config = uvicorn.Config(gateway_app, host='127.0.0.1', port=port, log_level='error')
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = 'http://127.0.0.1:' + str(port)
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            httpx.get(f'{url}/health', timeout=0.5)
            break
        except httpx.ConnectError:
            time.sleep(0.05)
    yield url
    server.should_exit = True
    thread.join(timeout=3)


def test_stage_lock_wrong_code_and_path_traversal_blocked(isolated_env, live_gateway_url):
    isolated_env['seed_order'](order_id='ord_gw_1')
    tok = isolated_env['seed_delivery_token'](order_id='ord_gw_1', token_id='tok_lock', stage='preview', pickup_code='888999', downloads_remaining=3)
    with httpx.Client(base_url=live_gateway_url) as client:
        assert client.post(f'/d/{tok["token_id"]}/download', data={'pickup_code': '888999'}).status_code == 423
        assert client.post('/internal/orders/ord_gw_1/unlock', headers={'X-Internal-Secret': 'wrong'}).status_code == 403
        assert client.post('/internal/orders/ord_gw_1/unlock', headers={'X-Internal-Secret': os.environ['INTERNAL_API_SECRET']}).status_code == 200
        assert client.post(f'/d/{tok["token_id"]}/download', data={'pickup_code': '000000'}).status_code == 403
        isolated_env['seed_delivery_token'](order_id='ord_gw_1', token_id='tok_traversal', stage='final', pickup_code='654321', custom_artifact_rel_path='../factory.db')
        assert client.post('/d/tok_traversal/download', data={'pickup_code': '654321'}).status_code == 404
    with db_mod.get_conn() as conn:
        rem = conn.execute('SELECT downloads_remaining FROM delivery_tokens WHERE token_id = ?', ('tok_lock',)).fetchone()['downloads_remaining']
        audit_cnt = conn.execute('SELECT COUNT(*) AS c FROM delivery_audit_logs').fetchone()['c']
    assert rem == 3
    assert audit_cnt == 0


def test_concurrent_download_burst_strictly_enforces_quota(isolated_env, live_gateway_url):
    isolated_env['seed_order'](order_id='ord_race_1')
    tok = isolated_env['seed_delivery_token'](order_id='ord_race_1', token_id='tok_race', stage='final', pickup_code='777123', downloads_remaining=3)
    concurrency = 20
    barrier = threading.Barrier(concurrency)
    def fire_download(idx: int) -> tuple[int, str | None]:
        with httpx.Client(base_url=live_gateway_url, timeout=10.0) as client:
            barrier.wait()
            resp = client.post(f'/d/{tok["token_id"]}/download', data={'pickup_code': '777123'}, headers={'X-Real-IP': f'203.0.113.{idx + 1}', 'User-Agent': f'RedTeamBot/{idx}'})
            body_hash = hashlib.sha256(resp.content).hexdigest() if resp.status_code == 200 else None
            return resp.status_code, body_hash
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(fire_download, range(concurrency)))
    statuses = [r[0] for r in results]
    success_hashes = [r[1] for r in results if r[0] == 200]
    assert statuses.count(200) == 3, statuses
    assert statuses.count(410) == concurrency - 3, statuses
    assert all(h == tok['sha256'] for h in success_hashes)
    with db_mod.get_conn() as conn:
        rem = conn.execute('SELECT downloads_remaining FROM delivery_tokens WHERE token_id = ?', ('tok_race',)).fetchone()['downloads_remaining']
        audits = conn.execute('SELECT client_ip, artifact_sha256, bytes_sent FROM delivery_audit_logs WHERE order_id = ?', ('ord_race_1',)).fetchall()
    assert rem == 0
    assert len(audits) == 3
    assert all(row['artifact_sha256'] == tok['sha256'] for row in audits)
    assert all(row['bytes_sent'] == len(tok['bytes']) for row in audits)


def test_refund_revocation_immediately_kills_preview_and_download(isolated_env, live_gateway_url):
    isolated_env['seed_order'](order_id='ord_rev_1')
    tok = isolated_env['seed_delivery_token'](order_id='ord_rev_1', token_id='tok_rev', stage='final', pickup_code='111222', downloads_remaining=3)
    with httpx.Client(base_url=live_gateway_url) as client:
        assert client.post('/internal/orders/ord_rev_1/revoke', headers={'X-Internal-Secret': os.environ['INTERNAL_API_SECRET']}).status_code == 200
        assert client.get(f'/d/{tok["token_id"]}').status_code == 410
        assert client.get(f'/d/{tok["token_id"]}/preview').status_code == 410
        assert client.post(f'/d/{tok["token_id"]}/download', data={'pickup_code': '111222'}).status_code == 410

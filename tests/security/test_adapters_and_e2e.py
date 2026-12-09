import hashlib
import hmac
import io
import json
import os
import threading
import time
import zipfile

import httpx
import uvicorn
from fastapi.testclient import TestClient

from control_plane import db as db_mod
from control_plane import worker as worker_mod
from control_plane.adapters import base as adapter_base
from control_plane.adapters.douyin_feige import canonicalize_param_json, sign_doudian_api_request
from control_plane.adapters.web_webhook import sign_web_webhook
from control_plane.webhook_server import app as webhook_app
from delivery_gateway.app import app as gateway_app
from tests.security.conftest import get_free_port


def test_web_webhook_hmac_replay_and_idempotency(isolated_env):
    client = TestClient(webhook_app)
    body = json.dumps({'event': 'paid', 'order_no': 'WEB-IDEMP-001', 'sku_code': 'doc_format_gbt', 'spec': {'raw_references': ['A | T | J | 2025 | 1 | 1-2']}}).encode('utf-8')
    # Forged signature -> 401
    assert client.post('/webhooks/web/order', content=body, headers={'X-Webhook-Timestamp': str(int(time.time())), 'X-Webhook-Signature': 'deadbeef'}).status_code == 401
    # Expired timestamp (>300s) -> 401
    old_ts, old_sig = sign_web_webhook(body, timestamp=int(time.time()) - 600)
    assert client.post('/webhooks/web/order', content=body, headers={'X-Webhook-Timestamp': old_ts, 'X-Webhook-Signature': old_sig}).status_code == 401
    # Valid signature -> accepted=1; duplicate replay -> ignored=1
    ts, sig = sign_web_webhook(body)
    r1 = client.post('/webhooks/web/order', content=body, headers={'X-Webhook-Timestamp': ts, 'X-Webhook-Signature': sig})
    r2 = client.post('/webhooks/web/order', content=body, headers={'X-Webhook-Timestamp': ts, 'X-Webhook-Signature': sig})
    assert r1.status_code == 200 and r1.json()['accepted'] == 1
    assert r2.status_code == 200 and r2.json()['accepted'] == 0 and r2.json()['ignored'] == 1


def test_douyin_push_md5_probe_and_openapi_signing(isolated_env):
    client = TestClient(webhook_app)
    ak = os.environ['DOUDIAN_APP_KEY']
    sec = os.environ['DOUDIAN_APP_SECRET']
    # 1. tag=0 availability probe must return code=0 without creating an order
    probe_raw = json.dumps([{'tag': '0', 'msgId': 'probe-1', 'data': '{}'}]).encode('utf-8')
    probe_sign = hashlib.md5(f'{ak}{probe_raw.decode()}{sec}'.encode('utf-8')).hexdigest()
    r_probe = client.post('/webhooks/douyin/push', content=probe_raw, headers={'app-id': ak, 'event-sign': probe_sign})
    assert r_probe.status_code == 200 and r_probe.json()['code'] == 0
    # 2. Tampered event-sign -> 401
    assert client.post('/webhooks/douyin/push', content=probe_raw, headers={'app-id': ak, 'event-sign': '0' * 32}).status_code == 401
    # 3. Real TradePaid event creates QUEUED order
    paid_raw = json.dumps([{'tag': '101', 'msgId': 'dy-msg-1', 'data': json.dumps({'p_id': 'DY9001', 'out_sku_id': 'SKU_DOC_GBT_01', 'buyer_words': 'Wang L | Title | JACS | 2026 | 148 | 10-20'})}]).encode('utf-8')
    paid_sign = hashlib.md5(f'{ak}{paid_raw.decode()}{sec}'.encode('utf-8')).hexdigest()
    r_paid = client.post('/webhooks/douyin/push', content=paid_raw, headers={'app-id': ak, 'event-sign': paid_sign})
    assert r_paid.status_code == 200 and r_paid.json()['code'] == 0
    with db_mod.get_conn() as conn:
        row = conn.execute('SELECT state, sku_code FROM orders WHERE platform = ? AND platform_order_id = ?', ('douyin', 'DY9001')).fetchone()
    assert row and row['state'] == 'QUEUED' and row['sku_code'] == 'doc_format_gbt'
    # 4. Canonicalize & HMAC-SHA256 OpenAPI signing check
    pjson, sign = sign_doudian_api_request('pigeon.sendMsg', {'z': 'a&b<c>', 'a': 1}, '2026-12-09 01:00:00')
    assert pjson == '{"a":1,"z":"a\\u0026b\\u003cc\\u003e"}' and len(sign) == 64


def test_xianyu_bridge_hmac_verification(isolated_env):
    client = TestClient(webhook_app)
    body = json.dumps({'event': 'paid', 'order_no': 'XY-2026-88', 'sku_code': 'doc_format_gbt', 'buyer_nick': 'fish_user', 'spec': {'raw_references': ['Li H | Study | Science | 2025 | 388 | 1-5']}}).encode('utf-8')
    ts = str(int(time.time()))
    sec = os.environ['XIANYU_BRIDGE_SECRET'].encode('utf-8')
    sig = hmac.new(sec, f'{ts}.'.encode('utf-8') + body, hashlib.sha256).hexdigest()
    r = client.post('/webhooks/xianyu/event', content=body, headers={'X-Bridge-Timestamp': ts, 'X-Bridge-Signature': sig})
    assert r.status_code == 200 and r.json()['accepted'] == 1


def test_full_end_to_end_gbt7714_order_lifecycle(isolated_env, monkeypatch):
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
    monkeypatch.setattr(adapter_base, 'GATEWAY_INTERNAL_URL', gw_url)
    try:
        wh = TestClient(webhook_app)
        paid = json.dumps({'event': 'paid', 'order_no': 'E2E-GBT-01', 'sku_code': 'doc_format_gbt', 'spec': {'doc_title': 'E2E 文献排版测试', 'raw_references': ['Zhang S, Li M | Non-fused acceptors | Nature Energy | 2025 | 10(4) | 312-324']}}).encode('utf-8')
        ts, sig = sign_web_webhook(paid)
        assert wh.post('/webhooks/web/order', content=paid, headers={'X-Webhook-Timestamp': ts, 'X-Webhook-Signature': sig}).json()['accepted'] == 1
        res = worker_mod.process_one_order()
        assert res and res['state'] == 'PREVIEW_READY'
        with httpx.Client(base_url=gw_url) as gw:
            assert gw.get(f'/d/{res["token_id"]}/preview').content.startswith(b'\x89PNG')
            assert gw.post(f'/d/{res["token_id"]}/download', data={'pickup_code': res['pickup_code']}).status_code == 423
            conf = json.dumps({'event': 'confirmed', 'order_no': 'E2E-GBT-01'}).encode('utf-8')
            ts2, sig2 = sign_web_webhook(conf)
            assert wh.post('/webhooks/web/order', content=conf, headers={'X-Webhook-Timestamp': ts2, 'X-Webhook-Signature': sig2}).json()['accepted'] == 1
            dl = gw.post(f'/d/{res["token_id"]}/download', data={'pickup_code': res['pickup_code']})
            assert dl.status_code == 200
            assert hashlib.sha256(dl.content).hexdigest() == res['sha256']
            with zipfile.ZipFile(io.BytesIO(dl.content)) as zf:
                assert 'references_gbt7714.docx' in zf.namelist()
                assert '[1] Zhang S, Li M. Non-fused acceptors[J]. Nature Energy, 2025, 10(4): 312-324.' in zf.read('references_gbt7714.txt').decode('utf-8')
    finally:
        srv.should_exit = True
        th.join(timeout=3)

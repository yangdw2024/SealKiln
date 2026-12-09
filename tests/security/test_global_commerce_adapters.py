import hashlib
import io
import json
import threading
import time
import zipfile

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from control_plane import db as db_mod
from control_plane import worker as worker_mod
from control_plane.adapters import base as adapter_base
from control_plane.adapters.global_commerce import sign_lemonsqueezy_webhook, sign_stripe_webhook
from control_plane.webhook_server import app as webhook_app
from delivery_gateway.app import app as gateway_app
from tests.security.conftest import get_free_port


@pytest.fixture()
def live_gateway_for_global(isolated_env, monkeypatch):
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
    yield gw_url
    srv.should_exit = True
    th.join(timeout=3)


def test_stripe_checkout_hmac_replay_sandbox_and_refund_revocation(isolated_env, live_gateway_for_global):
    wh = TestClient(webhook_app)
    paid_payload = json.dumps({
        'id': 'evt_stripe_001',
        'type': 'checkout.session.completed',
        'data': {'object': {
            'id': 'cs_test_1001',
            'payment_intent': 'pi_test_1001',
            'payment_status': 'paid',
            'customer_details': {'email': 'researcher@uni.edu'},
            'metadata': {
                'order_no': 'STR-2026-01',
                'sku_code': 'doc_format_gbt',
                'doc_title': 'Stripe Global GB/T 7714 Formatting',
                'raw_references': json.dumps(['Zhang S, Li M | Non-fused acceptors | Nature Energy | 2025 | 10(4) | 312-324']),
            },
        }},
    }).encode('utf-8')

    # Forged signature & expired timestamp -> 401
    assert wh.post('/webhooks/stripe/event', content=paid_payload, headers={'Stripe-Signature': f't={int(time.time())},v1=deadbeef'}).status_code == 401
    old_sig = sign_stripe_webhook(paid_payload, timestamp=int(time.time()) - 600)
    assert wh.post('/webhooks/stripe/event', content=paid_payload, headers={'Stripe-Signature': old_sig}).status_code == 401

    # Valid signature -> accepted=1, duplicate replay -> ignored=1
    sig = sign_stripe_webhook(paid_payload)
    r1 = wh.post('/webhooks/stripe/event', content=paid_payload, headers={'Stripe-Signature': sig})
    r2 = wh.post('/webhooks/stripe/event', content=paid_payload, headers={'Stripe-Signature': sig})
    assert r1.status_code == 200 and r1.json()['accepted'] == 1
    assert r2.status_code == 200 and r2.json()['ignored'] == 1

    # Sandbox produces deliverable + preview
    wres = worker_mod.process_one_order()
    assert wres and wres['state'] == 'PREVIEW_READY', wres
    with httpx.Client(base_url=live_gateway_for_global) as gw:
        assert gw.get(f'/d/{wres["token_id"]}/preview').status_code == 200
        # Stripe charge.refunded immediately revokes delivery token (410)
        ref_payload = json.dumps({'id': 'evt_stripe_ref_1', 'type': 'charge.refunded', 'data': {'object': {'id': 'ch_1', 'payment_intent': 'pi_test_1001', 'metadata': {'order_no': 'STR-2026-01'}}}}).encode('utf-8')
        r_ref = wh.post('/webhooks/stripe/event', content=ref_payload, headers={'Stripe-Signature': sign_stripe_webhook(ref_payload)})
        assert r_ref.status_code == 200 and r_ref.json()['accepted'] == 1
        assert gw.get(f'/d/{wres["token_id"]}/preview').status_code == 410


def test_lemonsqueezy_hmac_pdf_to_excel_and_refund_revocation(isolated_env, live_gateway_for_global):
    wh = TestClient(webhook_app)
    paid_payload = json.dumps({
        'meta': {
            'event_name': 'order_created',
            'custom_data': {
                'sku_code': 'pdf_to_excel',
                'doc_title': 'LemonSqueezy Financial Clean',
                'raw_text': 'Item,Qty,Revenue\nSolarA,10,$1,200.00\nSolarB,5,$600.00',
            },
        },
        'data': {
            'id': '991001',
            'attributes': {
                'identifier': 'LS-ORD-991001',
                'status': 'paid',
                'user_email': 'buyer@indie.io',
                'first_order_item': {'variant_id': 'ls_var_xls_01', 'product_name': 'PDF to Excel Pro'},
            },
        },
    }).encode('utf-8')

    assert wh.post('/webhooks/lemonsqueezy/event', content=paid_payload, headers={'X-Signature': '00' * 32}).status_code == 401
    r1 = wh.post('/webhooks/lemonsqueezy/event', content=paid_payload, headers={'X-Signature': sign_lemonsqueezy_webhook(paid_payload), 'X-Event-Name': 'order_created'})
    assert r1.status_code == 200 and r1.json()['accepted'] == 1

    wres = worker_mod.process_one_order()
    assert wres and wres['state'] == 'PREVIEW_READY', wres
    with zipfile.ZipFile(isolated_env['artifacts_dir'] / wres['order_id'] / 'deliverable.zip', 'r') as zf:
        qa = json.loads(zf.read('qa_report.json').decode('utf-8'))
        assert qa['sku_code'] == 'pdf_to_excel' and qa['row_count'] == 2

    ref_payload = json.dumps({'meta': {'event_name': 'order_refunded'}, 'data': {'id': '991001', 'attributes': {'identifier': 'LS-ORD-991001'}}}).encode('utf-8')
    r_ref = wh.post('/webhooks/lemonsqueezy/event', content=ref_payload, headers={'X-Signature': sign_lemonsqueezy_webhook(ref_payload), 'X-Event-Name': 'order_refunded'})
    assert r_ref.status_code == 200 and r_ref.json()['accepted'] == 1
    with httpx.Client(base_url=live_gateway_for_global) as gw:
        assert gw.get(f'/d/{wres["token_id"]}').status_code == 410


def test_global_commerce_ignores_unpaid_sessions_and_unknown_events(isolated_env):
    wh = TestClient(webhook_app)
    unpaid_stripe = json.dumps({'id': 'evt_unpaid', 'type': 'checkout.session.completed', 'data': {'object': {'id': 'cs_unpaid', 'payment_status': 'unpaid', 'metadata': {'sku_code': 'doc_format_gbt'}}}}).encode('utf-8')
    r_s = wh.post('/webhooks/stripe/event', content=unpaid_stripe, headers={'Stripe-Signature': sign_stripe_webhook(unpaid_stripe)})
    assert r_s.status_code == 200 and r_s.json()['accepted'] == 0
    pending_ls = json.dumps({'meta': {'event_name': 'order_created', 'custom_data': {'sku_code': 'doc_format_gbt'}}, 'data': {'id': '11', 'attributes': {'identifier': 'LS-PEND', 'status': 'pending'}}}).encode('utf-8')
    r_l = wh.post('/webhooks/lemonsqueezy/event', content=pending_ls, headers={'X-Signature': sign_lemonsqueezy_webhook(pending_ls)})
    assert r_l.status_code == 200 and r_l.json()['accepted'] == 0
    with db_mod.get_conn() as conn:
        assert conn.execute('SELECT COUNT(*) AS c FROM orders').fetchone()['c'] == 0

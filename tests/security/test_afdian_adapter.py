import asyncio
import hashlib
import json
import os
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fastapi.testclient import TestClient

from control_plane import db as db_mod
from control_plane import worker as worker_mod
from control_plane.adapters.afdian import (
    AfdianAdapter,
    build_afdian_webhook_sign_str,
    resolve_afdian_sku,
    sign_afdian_api_params,
)
from control_plane.webhook_server import app as webhook_app
from tests.security.conftest import get_free_port


def _start_mock_afdian_api(orders_by_no: dict[str, dict], expected_uid: str, expected_token: str):
    recorded: dict[str, list] = {'query': [], 'send_msg': []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get('Content-Length', '0') or 0)
            body = json.loads(self.rfile.read(length).decode('utf-8'))
            uid = str(body.get('user_id', ''))
            params_str = str(body.get('params', ''))
            ts = body.get('ts')
            sign = str(body.get('sign', ''))
            expected = hashlib.md5(f'{expected_token}params{params_str}ts{ts}user_id{expected_uid}'.encode('utf-8')).hexdigest()
            if uid != expected_uid or sign != expected:
                resp = {'ec': 400004, 'em': 'invalid sign', 'data': {}}
            elif self.path == '/api/open/query-order':
                params = json.loads(params_str)
                recorded['query'].append(params)
                oid = str(params.get('out_trade_no', ''))
                found = [orders_by_no[oid]] if oid in orders_by_no else []
                resp = {'ec': 200, 'em': 'ok', 'data': {'list': found, 'total_count': len(found)}}
            elif self.path == '/api/open/send-msg':
                params = json.loads(params_str)
                recorded['send_msg'].append(params)
                resp = {'ec': 200, 'em': 'ok', 'data': {}}
            else:
                resp = {'ec': 404, 'em': 'not found', 'data': {}}
            raw = json.dumps(resp, ensure_ascii=False).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    port = get_free_port()
    srv = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return 'http://127.0.0.1:' + str(port), srv, recorded


def test_afdian_openapi_md5_signing_and_sku_resolution(monkeypatch):
    signed = sign_afdian_api_params({'out_trade_no': 'AF20260001', 'page': 1}, user_id='uid_abc', api_token='tok_xyz', ts=1700000000)
    expected_raw = 'tok_xyzparams{"out_trade_no":"AF20260001","page":1}ts1700000000user_iduid_abc'
    assert signed['sign'] == hashlib.md5(expected_raw.encode('utf-8')).hexdigest()
    assert signed['user_id'] == 'uid_abc' and signed['ts'] == 1700000000

    assert build_afdian_webhook_sign_str({'out_trade_no': 'O1', 'user_id': 'U1', 'plan_id': 'P1', 'total_amount': '19.90'}) == 'O1U1P119.90'

    assert resolve_afdian_sku({'plan_id': 'plan_gbt_01'}) == 'doc_format_gbt'
    assert resolve_afdian_sku({'sku_detail': [{'sku_id': 'sku_xls_01', 'count': 1}]}) == 'pdf_to_excel'
    assert resolve_afdian_sku({'custom_order_id': 'pdf_to_excel:custom123'}) == 'pdf_to_excel'
    monkeypatch.setenv('AFDIAN_SKU_MAP_JSON', json.dumps({'a45353328af911eb973052540025c377': 'doc_format_gbt'}))
    assert resolve_afdian_sku({'plan_id': 'a45353328af911eb973052540025c377'}) == 'doc_format_gbt'
    assert resolve_afdian_sku({'plan_id': 'unknown_plan'}) == ''


def test_afdian_webhook_authoritative_query_order_e2e_and_pii_strip(isolated_env, monkeypatch):
    uid = os.environ['AFDIAN_USER_ID']
    api_tok = os.environ['AFDIAN_API_TOKEN']
    wh_tok = os.environ['AFDIAN_WEBHOOK_TOKEN']
    order_gbt = {
        'out_trade_no': 'AF202612090001', 'user_id': 'buyer_afdian_01', 'user_private_id': 'priv_union_999',
        'plan_id': 'plan_gbt_01', 'title': 'GB/T 7714 参考文献规范排版', 'total_amount': '19.90', 'status': 2,
        'remark': 'Zhang S, Li M | Non-fused acceptors | Nature Energy | 2025 | 10(4) | 312-324',
        'address_person': '张三真实姓名', 'address_phone': '13800138000', 'address_address': '北京市海淀区学院路88号',
    }
    order_xls = {
        'out_trade_no': 'AF202612090002', 'user_id': 'buyer_afdian_02', 'plan_id': 'custom_plan_999',
        'sku_detail': [{'sku_id': 'custom_sku_xls', 'count': 1, 'name': 'PDF表格清洗'}],
        'title': '科研财务数据表清洗', 'total_amount': '29.90', 'status': 2,
        'remark': 'SKU,Qty,Sales\nA1,10,¥1200.00\nA1,10,¥1200.00\nB2,5,¥600.00',
    }
    api_url, srv, recorded = _start_mock_afdian_api({'AF202612090001': order_gbt, 'AF202612090002': order_xls}, uid, api_tok)
    monkeypatch.setenv('AFDIAN_API_BASE', api_url)
    monkeypatch.setenv('AFDIAN_VERIFY_ORDER', '1')
    monkeypatch.setenv('AFDIAN_SKU_MAP_JSON', json.dumps({'custom_sku_xls': 'pdf_to_excel'}))
    wh = TestClient(webhook_app)
    try:
        payload1 = {'ec': 200, 'em': 'ok', 'data': {'type': 'order', 'order': order_gbt}}
        r1 = wh.post(f'/webhooks/afdian/event?token={wh_tok}', json=payload1)
        r2 = wh.post(f'/webhooks/afdian/event?token={wh_tok}', json=payload1)
        assert r1.status_code == 200 and r1.json()['ec'] == 200 and r1.json()['accepted'] == 1
        assert r2.status_code == 200 and r2.json()['ec'] == 200 and r2.json()['ignored'] == 1
        assert len(recorded['query']) == 2
        oid1 = r1.json()['order_ids'][0]
        spec_raw = (isolated_env['workspaces_dir'] / oid1 / 'input' / 'spec.json').read_text(encoding='utf-8')
        for pii in ('张三真实姓名', '13800138000', '学院路88号', 'priv_union_999'):
            assert pii not in spec_raw
        wres1 = worker_mod.process_one_order()
        assert wres1 and wres1['state'] == 'PREVIEW_READY', wres1
        with zipfile.ZipFile(isolated_env['artifacts_dir'] / oid1 / 'deliverable.zip', 'r') as zf:
            assert 'references_gbt7714.docx' in zf.namelist()
        payload2 = {'ec': 200, 'em': 'ok', 'data': {'type': 'order', 'order': order_xls}}
        r3 = wh.post('/webhooks/afdian/event', json=payload2, headers={'X-Afdian-Token': wh_tok})
        assert r3.status_code == 200 and r3.json()['accepted'] == 1
        oid2 = r3.json()['order_ids'][0]
        wres2 = worker_mod.process_one_order()
        assert wres2 and wres2['state'] == 'PREVIEW_READY', wres2
        with zipfile.ZipFile(isolated_env['artifacts_dir'] / oid2 / 'deliverable.zip', 'r') as zf:
            qa2 = json.loads(zf.read('qa_report.json').decode('utf-8'))
            assert qa2['sku_code'] == 'pdf_to_excel' and qa2['duplicates_removed'] == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_afdian_redteam_blocks_forged_orders_tampered_amounts_and_bad_tokens(isolated_env, monkeypatch):
    uid = os.environ['AFDIAN_USER_ID']
    api_tok = os.environ['AFDIAN_API_TOKEN']
    wh_tok = os.environ['AFDIAN_WEBHOOK_TOKEN']
    real_order = {
        'out_trade_no': 'AF202612099999', 'user_id': 'real_buyer_1', 'plan_id': 'plan_gbt_01',
        'total_amount': '19.90', 'status': 2, 'remark': 'real ref',
    }
    api_url, srv, _ = _start_mock_afdian_api({'AF202612099999': real_order}, uid, api_tok)
    monkeypatch.setenv('AFDIAN_API_BASE', api_url)
    monkeypatch.setenv('AFDIAN_VERIFY_ORDER', '1')
    wh = TestClient(webhook_app)
    try:
        valid_body = {'ec': 200, 'em': 'ok', 'data': {'type': 'order', 'order': real_order}}
        assert wh.post('/webhooks/afdian/event', json=valid_body).status_code == 401
        assert wh.post('/webhooks/afdian/event?token=wrong-token', json=valid_body).status_code == 401
        forged = {'ec': 200, 'em': 'ok', 'data': {'type': 'order', 'order': {**real_order, 'out_trade_no': 'AF_FORGED_999999'}}}
        assert wh.post(f'/webhooks/afdian/event?token={wh_tok}', json=forged).status_code == 401
        tampered_amt = {'ec': 200, 'em': 'ok', 'data': {'type': 'order', 'order': {**real_order, 'total_amount': '99.90'}}}
        assert wh.post(f'/webhooks/afdian/event?token={wh_tok}', json=tampered_amt).status_code == 401
        tampered_plan = {'ec': 200, 'em': 'ok', 'data': {'type': 'order', 'order': {**real_order, 'plan_id': 'plan_xls_01'}}}
        assert wh.post(f'/webhooks/afdian/event?token={wh_tok}', json=tampered_plan).status_code == 401
        tampered_uid = {'ec': 200, 'em': 'ok', 'data': {'type': 'order', 'order': {**real_order, 'user_id': 'attacker_uid'}}}
        assert wh.post(f'/webhooks/afdian/event?token={wh_tok}', json=tampered_uid).status_code == 401
        monkeypatch.setenv('AFDIAN_WEBHOOK_TOKEN', '')
        monkeypatch.setenv('AFDIAN_VERIFY_ORDER', '0')
        assert wh.post('/webhooks/afdian/event', json=valid_body).status_code == 401
        with db_mod.get_conn() as conn:
            assert conn.execute('SELECT COUNT(*) AS c FROM orders').fetchone()['c'] == 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_afdian_ping_unpaid_status_and_send_buyer_notice(isolated_env, monkeypatch):
    uid = os.environ['AFDIAN_USER_ID']
    api_tok = os.environ['AFDIAN_API_TOKEN']
    wh_tok = os.environ['AFDIAN_WEBHOOK_TOKEN']
    unpaid_order = {'out_trade_no': 'AF202612090088', 'user_id': 'u_unpaid', 'plan_id': 'plan_gbt_01', 'total_amount': '19.90', 'status': 1}
    api_url, srv, recorded = _start_mock_afdian_api({'AF202612090088': unpaid_order}, uid, api_tok)
    monkeypatch.setenv('AFDIAN_API_BASE', api_url)
    monkeypatch.setenv('AFDIAN_VERIFY_ORDER', '1')
    wh = TestClient(webhook_app)
    try:
        r_ping = wh.post(f'/webhooks/afdian/event?token={wh_tok}', json={'ec': 200, 'em': 'ok', 'data': {'type': 'ping'}})
        assert r_ping.status_code == 200 and r_ping.json()['ec'] == 200 and r_ping.json()['accepted'] == 0
        assert len(recorded['query']) == 0
        r_unpaid = wh.post(f'/webhooks/afdian/event?token={wh_tok}', json={'ec': 200, 'em': 'ok', 'data': {'type': 'order', 'order': unpaid_order}})
        assert r_unpaid.status_code == 200 and r_unpaid.json()['ec'] == 200 and r_unpaid.json()['accepted'] == 0
        with db_mod.get_conn() as conn:
            assert conn.execute('SELECT COUNT(*) AS c FROM orders').fetchone()['c'] == 0
        asyncio.run(AfdianAdapter().send_buyer_notice('buyer_afdian_01', 'ord_1', '您的预览图已就绪'))
        assert len(recorded['send_msg']) == 1 and recorded['send_msg'][0]['recipient'] == 'buyer_afdian_01'
    finally:
        srv.shutdown()
        srv.server_close()

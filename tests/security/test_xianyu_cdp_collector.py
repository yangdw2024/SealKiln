import asyncio
import base64
import hashlib
import io
import json
import os
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
import uvicorn
import websockets
from fastapi.testclient import TestClient

from bridges.xianyu_cdp_collector import (
    CDPCollectorConfig,
    SafeInboxWriter,
    XianyuCDPCollector,
    XianyuOrderParser,
    assert_loopback_host,
    mask_buyer_nick,
    mask_pii_text,
)
from bridges.xianyu_local_bridge import (
    BridgeConfig,
    HumanCadenceLimiter,
    JsonFolderTransport,
    XianyuLocalBridge,
    assert_xianyu_compliant_text,
)
from control_plane import worker as worker_mod
from control_plane.adapters import base as adapter_base
from control_plane.webhook_server import app as webhook_app
from delivery_gateway.app import app as gateway_app
from tests.security.conftest import get_free_port


def _start_mock_cdp_http(ws_url: str):
    targets = [
        {'id': 'tab0', 'type': 'page', 'url': 'https://news.ycombinator.com/', 'webSocketDebuggerUrl': 'ws://127.0.0.1:9999/devtools/page/tab0'},
        {'id': 'tab1', 'type': 'page', 'url': 'https://www.goofish.com/im', 'webSocketDebuggerUrl': ws_url},
    ]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass
        def do_GET(self):
            if self.path == '/json/list':
                raw = json.dumps(targets).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()
    port = get_free_port()
    srv = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return port, srv


def test_cdp_loopback_enforcement_and_pii_desensitization():
    for bad_host in ('0.0.0.0', '10.0.0.5', '192.168.1.9', 'remote.attacker.local'):
        with pytest.raises(ValueError, match='non-loopback'):
            assert_loopback_host(bad_host)
    assert_loopback_host('127.0.0.1')
    assert_loopback_host('localhost')

    raw_note = '联系手机13812345678 身份证110101199001011234 邮箱alice.wu@example.org\u200b'
    masked = mask_pii_text(raw_note)
    assert '13812345678' not in masked and '138****5678' in masked
    assert '110101199001011234' not in masked and '1101**********1234' in masked
    assert 'alice.wu@example.org' not in masked and '***@example.org' in masked
    assert '\u200b' not in masked

    parser = XianyuOrderParser(CDPCollectorConfig())
    raw_payload = {
        'cookie': 'secret_session=xyz',
        'data': {
            'orders': [{
                'bizOrderId': 'XY-PII-7788',
                'orderStatus': 'WAIT_SELLER_SEND_GOODS',
                'buyerNick': 'zhangsan_vip',
                'buyerPhone': '13900001111',
                'receiverAddress': '北京市海淀区中关村大街1号',
                'alipayAccount': 'zhangsan@alipay.com',
                'itemTitle': 'PDF表格清洗转Excel定制',
                'buyerMessage': 'Item,Price\nA,100\n手机13900001111',
            }]
        }
    }
    events = parser.parse_payload(raw_payload)
    assert len(events) == 1
    ev = events[0]
    assert ev['event'] == 'paid' and ev['sku_code'] == 'pdf_to_excel'
    dumped = json.dumps(ev, ensure_ascii=False)
    for secret in ('secret_session', '13900001111', '中关村大街', 'alipay.com', 'zhangsan_vip'):
        assert secret not in dumped
    assert ev['buyer_nick'] == mask_buyer_nick('zhangsan_vip')


def test_cdp_mock_server_to_inbox_and_xianyu_local_bridge_full_e2e(isolated_env, monkeypatch, tmp_path: Path):
    gw_port = get_free_port()
    gw_cfg = uvicorn.Config(gateway_app, host='127.0.0.1', port=gw_port, log_level='error')
    gw_srv = uvicorn.Server(gw_cfg)
    gw_th = threading.Thread(target=gw_srv.run, daemon=True)
    gw_th.start()
    gw_url = 'http://127.0.0.1:' + str(gw_port)
    for _ in range(80):
        try:
            httpx.get(f'{gw_url}/health', timeout=0.5)
            break
        except Exception:
            time.sleep(0.05)
    monkeypatch.setattr(adapter_base, 'GATEWAY_INTERNAL_URL', gw_url)

    inbox_file = tmp_path / 'runtime' / 'xianyu_inbox.jsonl'
    outbox_dir = tmp_path / 'runtime' / 'xianyu_outbox'
    mtop_url = 'https://h5api.m.goofish.com/h5/mtop.idle.order.list/1.0/'

    async def run_cdp_phase(phase: str) -> dict:
        ws_port = get_free_port()
        ws_url = 'ws://127.0.0.1:' + f'{ws_port}/devtools/page/tab1'
        paid_body_json = {
            'ret': ['SUCCESS::调用成功'],
            'data': {
                'list': [
                    {'bizOrderId': 'XY-CDP-202601', 'orderStatus': 'WAIT_SELLER_SEND_GOODS', 'buyerNick': 'scholar_real_nick', 'buyerPhone': '13888889999', 'receiverAddress': '上海市浦东新区张江路99号', 'itemTitle': 'GB/T 7714 论文参考文献规范排版', 'buyerMessage': 'Zhang S, Li M | Non-fused acceptors | Nature Energy | 2025 | 10(4) | 312-324'},
                    {'bizOrderId': 'XY-CDP-202601', 'orderStatus': 'WAIT_SELLER_SEND_GOODS', 'buyerNick': 'scholar_real_nick'},
                ]
            },
        }
        jsonp_b64 = base64.b64encode(('mtopjsonp1(' + json.dumps(paid_body_json, ensure_ascii=False) + ')').encode('utf-8')).decode('ascii')
        async def cdp_handler(ws):
            first = json.loads(await ws.recv())
            assert first['method'] == 'Network.enable'
            await ws.send(json.dumps({'id': first['id'], 'result': {}}))
            if phase == 'paid':
                await ws.send(json.dumps({'method': 'Network.responseReceived', 'params': {'requestId': 'req-1', 'response': {'url': mtop_url, 'status': 200}}}))
                await ws.send(json.dumps({'method': 'Network.loadingFinished', 'params': {'requestId': 'req-1'}}))
                rpc = json.loads(await ws.recv())
                assert rpc['method'] == 'Network.getResponseBody' and rpc['params']['requestId'] == 'req-1'
                await ws.send(json.dumps({'id': rpc['id'], 'result': {'body': jsonp_b64, 'base64Encoded': True}}))
            else:
                ws_push = json.dumps({'bizOrderId': 'XY-CDP-202601', 'statusText': '交易成功', 'buyerNick': 'scholar_real_nick'}, ensure_ascii=False)
                await ws.send(json.dumps({'method': 'Network.webSocketFrameReceived', 'params': {'requestId': 'ws-1', 'response': {'payloadData': ws_push}}}))
            await asyncio.sleep(0.1)
        http_port, http_srv = _start_mock_cdp_http(ws_url)
        try:
            async with websockets.serve(cdp_handler, '127.0.0.1', ws_port):
                cfg = CDPCollectorConfig(cdp_host='127.0.0.1', cdp_port=http_port, inbox_file=inbox_file, max_events=1, idle_timeout_sec=3.0)
                return await XianyuCDPCollector(cfg).listen()
        finally:
            http_srv.shutdown()
            http_srv.server_close()

    try:
        st1 = asyncio.run(run_cdp_phase('paid'))
        assert st1['written'] == 1 and st1['halted_by_risk'] is False
        raw_jsonl = inbox_file.read_text(encoding='utf-8')
        for pii in ('13888889999', '张江路99号', 'scholar_real_nick'):
            assert pii not in raw_jsonl

        b_cfg = BridgeConfig(bridge_secret=os.environ['XIANYU_BRIDGE_SECRET'], state_db_path=tmp_path / 'bridge.db', min_delay_sec=0.0, max_delay_sec=0.0, quiet_hours=None)
        transport = JsonFolderTransport(inbox_file, outbox_dir)
        wh_client = TestClient(webhook_app)
        bridge = XianyuLocalBridge(cfg=b_cfg, transport=transport, limiter=HumanCadenceLimiter(b_cfg, sleeper=lambda _: None), http_client=wh_client)

        assert bridge.run_once()['inbound_pushed'] == 1
        wres = worker_mod.process_one_order()
        assert wres and wres['state'] == 'PREVIEW_READY', wres

        assert bridge.run_once()['notices_sent'] == 1
        assert (outbox_dir / 'XY-CDP-202601_preview.png').read_bytes().startswith(b'\x89PNG')
        meta1 = json.loads((outbox_dir / 'XY-CDP-202601_preview.json').read_text(encoding='utf-8'))
        assert_xianyu_compliant_text(meta1['guidance_text'])
        assert wres['pickup_code'] not in meta1['guidance_text']

        with httpx.Client(base_url=gw_url) as gw:
            assert gw.post(f'/d/{wres["token_id"]}/download', data={'pickup_code': wres['pickup_code']}).status_code == 423
            st2 = asyncio.run(run_cdp_phase('confirmed'))
            assert st2['written'] == 1 and st2['halted_by_risk'] is False
            assert len(inbox_file.read_text(encoding='utf-8').splitlines()) == 2
            r3 = bridge.run_once()
            assert r3['inbound_pushed'] == 1 and r3['notices_sent'] == 1
            assert (outbox_dir / 'XY-CDP-202601_final.png').read_bytes().startswith(b'\x89PNG')
            meta2 = json.loads((outbox_dir / 'XY-CDP-202601_final.json').read_text(encoding='utf-8'))
            assert wres['pickup_code'] in meta2['guidance_text']
            assert_xianyu_compliant_text(meta2['guidance_text'])
            dl = gw.post(f'/d/{wres["token_id"]}/download', data={'pickup_code': wres['pickup_code']})
            assert dl.status_code == 200
            assert hashlib.sha256(dl.content).hexdigest() == wres['sha256']
            with zipfile.ZipFile(io.BytesIO(dl.content)) as zf:
                assert 'references_gbt7714.docx' in zf.namelist()
    finally:
        gw_srv.should_exit = True
        gw_th.join(timeout=3)


def test_cdp_collector_halts_cleanly_on_risk_signal_without_poisoning_inbox(tmp_path: Path):
    inbox_file = tmp_path / 'risk_inbox.jsonl'
    mtop_url = 'https://h5api.m.goofish.com/h5/mtop.idle.order.list/1.0/'
    async def run_risk_cdp(mode: str) -> dict:
        ws_port = get_free_port()
        ws_url = 'ws://127.0.0.1:' + f'{ws_port}/devtools/page/tab1'
        async def handler(ws):
            first = json.loads(await ws.recv())
            await ws.send(json.dumps({'id': first['id'], 'result': {}}))
            if mode == 'http_429':
                await ws.send(json.dumps({'method': 'Network.responseReceived', 'params': {'requestId': 'r429', 'response': {'url': mtop_url, 'status': 429}}}))
            else:
                await ws.send(json.dumps({'method': 'Network.webSocketFrameReceived', 'params': {'requestId': 'wsr', 'response': {'payloadData': '{"msg":"请完成滑块验证"}'}}}))
            await asyncio.sleep(0.1)
        async with websockets.serve(handler, '127.0.0.1', ws_port):
            cfg = CDPCollectorConfig(inbox_file=inbox_file, idle_timeout_sec=2.0)
            return await XianyuCDPCollector(cfg).listen(ws_url=ws_url)
    r_429 = asyncio.run(run_risk_cdp('http_429'))
    assert r_429['halted_by_risk'] is True and r_429['risk_reason'] == 'http_429' and r_429['written'] == 0
    r_cap = asyncio.run(run_risk_cdp('captcha'))
    assert r_cap['halted_by_risk'] is True and '滑块' in r_cap['risk_reason'] and r_cap['written'] == 0
    assert not inbox_file.exists()

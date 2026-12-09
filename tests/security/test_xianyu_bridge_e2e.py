import hashlib
import io
import json
import os
import random
import threading
import time
import zipfile
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from bridges.xianyu_local_bridge import (
    BridgeConfig,
    BridgeStateStore,
    HumanCadenceLimiter,
    JsonFolderTransport,
    MockXianyuTransport,
    RateLimitDeferred,
    RiskCircuitBreaker,
    RiskSignalError,
    UnsafeOutboundContentError,
    XianyuLocalBridge,
    assert_xianyu_compliant_text,
    sanitize_xianyu_outbound_text,
)
from control_plane import worker as worker_mod
from control_plane.adapters import base as adapter_base
from control_plane.webhook_server import app as webhook_app
from delivery_gateway.app import app as gateway_app
from tests.security.conftest import get_free_port


class FakeClock:
    def __init__(self, start: float | None = None) -> None:
        self.now = time.time() if start is None else start

    def __call__(self) -> float:
        return self.now

    def sleep(self, sec: float) -> None:
        self.now += sec


@pytest.fixture()
def live_gateway_for_xianyu(isolated_env, monkeypatch):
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


def test_xianyu_full_simulated_lifecycle_and_persistent_dedup(isolated_env, live_gateway_for_xianyu, tmp_path: Path):
    clock = FakeClock()
    state_db = tmp_path / 'bridge_state.db'
    cfg = BridgeConfig(bridge_secret=os.environ['XIANYU_BRIDGE_SECRET'], state_db_path=state_db, min_delay_sec=2.0, max_delay_sec=4.0, quiet_hours=None)
    limiter = HumanCadenceLimiter(cfg, clock=clock, sleeper=clock.sleep, rng=random.Random(42))
    transport = MockXianyuTransport()
    wh_client = TestClient(webhook_app)

    # Unauthorized GET on bridge outbound endpoints must be rejected (401)
    assert wh_client.get('/webhooks/xianyu/pending-notices').status_code == 401
    assert wh_client.get('/webhooks/xianyu/orders/ord_missing/preview-card').status_code == 401

    bridge = XianyuLocalBridge(cfg=cfg, transport=transport, limiter=limiter, http_client=wh_client, clock=clock)
    paid_event = {
        'event': 'paid',
        'order_no': 'XY-E2E-9001',
        'sku_code': 'doc_format_gbt',
        'buyer_nick': 'fish_scholar_01',
        'spec': {'doc_title': '闲鱼自动化国标排版', 'raw_references': ['Zhang S, Li M | Non-fused ring acceptors | Nature Energy | 2025 | 10(4) | 312-324']},
    }
    # 1. Enqueue same paid order twice -> only 1 pushed, 1 deduped
    transport.enqueue(paid_event, paid_event)
    r1 = bridge.run_once()
    assert r1['inbound_pushed'] == 1 and r1['inbound_deduped'] == 1 and r1['notices_sent'] == 0

    # 2. Simulate process restart with new XianyuLocalBridge pointing to same SQLite state DB
    bridge_restarted = XianyuLocalBridge(cfg=cfg, transport=transport, limiter=limiter, http_client=wh_client, clock=clock)
    transport.enqueue(paid_event)
    r_dup = bridge_restarted.run_once()
    assert r_dup['inbound_pushed'] == 0 and r_dup['inbound_deduped'] == 1

    # 3. Worker executes sandbox + hard QA -> PREVIEW_READY
    wres = worker_mod.process_one_order()
    assert wres and wres['state'] == 'PREVIEW_READY', wres

    # 4. Bridge fetches & sends Stage 1 watermarked preview card (no pickup code, no URL/diversion)
    r_stage1 = bridge_restarted.run_once()
    assert r_stage1['notices_sent'] == 1 and len(transport.sent_cards) == 1
    c1 = transport.sent_cards[0]
    assert c1['buyer_nick'] == 'fish_scholar_01' and c1['stage'] == 'preview'
    assert c1['card_png'].startswith(b'\x89PNG') and len(c1['card_png']) > 5000
    assert wres['pickup_code'] not in c1['guidance_text']
    assert_xianyu_compliant_text(c1['guidance_text'])
    assert len(limiter.sleep_history) == 1 and limiter.sleep_history[0] > 0

    # Re-polling must NOT resend Stage 1 card
    assert bridge_restarted.run_once()['notices_sent'] == 0

    # 5. Pre-confirmation download on delivery gateway is still locked (423)
    with httpx.Client(base_url=live_gateway_for_xianyu) as gw:
        assert gw.post(f'/d/{wres["token_id"]}/download', data={'pickup_code': wres['pickup_code']}).status_code == 423

        # 6. Buyer confirms receipt on Xianyu -> bridge pushes confirmed -> sends Stage 2 unlocked card
        transport.enqueue({'event': 'confirmed', 'order_no': 'XY-E2E-9001', 'buyer_nick': 'fish_scholar_01'})
        r_stage2 = bridge_restarted.run_once()
        assert r_stage2['inbound_pushed'] == 1 and r_stage2['notices_sent'] == 1
        assert len(transport.sent_cards) == 2
        c2 = transport.sent_cards[1]
        assert c2['stage'] == 'final' and c2['card_png'].startswith(b'\x89PNG')
        assert wres['token_id'] in c2['guidance_text'] and wres['pickup_code'] in c2['guidance_text']
        assert_xianyu_compliant_text(c2['guidance_text'])

        # 7. Buyer downloads final zip using credentials from Stage 2 card
        dl = gw.post(f'/d/{wres["token_id"]}/download', data={'pickup_code': wres['pickup_code']})
        assert dl.status_code == 200
        assert hashlib.sha256(dl.content).hexdigest() == wres['sha256']
        with zipfile.ZipFile(io.BytesIO(dl.content)) as zf:
            assert 'references_gbt7714.docx' in zf.namelist()


def test_human_cadence_limiter_jitter_quota_and_quiet_hours():
    clock = FakeClock(start=1_700_000_000.0)
    # Active daytime hour (14:00)
    cfg = BridgeConfig(min_delay_sec=3.0, max_delay_sec=5.0, max_msgs_per_min=2, max_msgs_per_hour=10, quiet_hours=(1, 7))
    limiter = HumanCadenceLimiter(cfg, clock=clock, sleeper=clock.sleep, rng=random.Random(7), hour_provider=lambda _: 14)
    w1 = limiter.acquire(message_len=24)
    w2 = limiter.acquire(message_len=24)
    assert w1 > 0 and w2 >= 3.0
    # 3rd message inside 60s window must be deferred
    with pytest.raises(RateLimitDeferred, match='minute_quota_reached'):
        limiter.acquire(message_len=24)
    # After 65s elapses, quota opens again
    clock.sleep(65.0)
    assert limiter.acquire(message_len=24) >= 0
    # During quiet hours (03:00 inside 01:00-07:00), must defer
    night_limiter = HumanCadenceLimiter(cfg, clock=clock, sleeper=clock.sleep, hour_provider=lambda _: 3)
    with pytest.raises(RateLimitDeferred, match='quiet_hours_active'):
        night_limiter.acquire(message_len=20)


def test_anti_risk_circuit_breaker_and_outbound_compliance_guard(isolated_env, tmp_path: Path):
    # 1. Compliance guard blocks external URLs, domains, and diversion keywords
    bad_url = '请访问 https://evil.example.com/x 下载'
    with pytest.raises(UnsafeOutboundContentError):
        assert_xianyu_compliant_text(bad_url)
    with pytest.raises(UnsafeOutboundContentError):
        assert_xianyu_compliant_text('请加微信 abc123 领取百度网盘资料')
    sanitized = sanitize_xianyu_outbound_text(bad_url + ' 加微信')
    assert_xianyu_compliant_text(sanitized)

    # 2. Captcha / slider / 429 risk signal immediately trips persistent circuit breaker
    clock = FakeClock(start=time.time() - 601.0)
    state_db = tmp_path / 'breaker.db'
    cfg = BridgeConfig(bridge_secret=os.environ['XIANYU_BRIDGE_SECRET'], state_db_path=state_db, cooldown_sec=600, max_consecutive_errors=2, quiet_hours=None, min_delay_sec=0.0, max_delay_sec=0.0)
    transport = MockXianyuTransport()
    wh_client = TestClient(webhook_app)
    bridge = XianyuLocalBridge(cfg=cfg, transport=transport, http_client=wh_client, clock=clock)

    transport.next_poll_error = RiskSignalError('risk_keyword:滑块', status_code=429)
    r_trip = bridge.run_once()
    assert r_trip['breaker_tripped'] is True and '滑块' in r_trip['breaker_reason']

    # Subsequent cycle while breaker open must skip without polling or pushing
    transport.enqueue({'event': 'paid', 'order_no': 'XY-BLOCKED-1', 'sku_code': 'doc_format_gbt'})
    r_skip = bridge.run_once()
    assert r_skip['skipped_breaker'] is True and r_skip['inbound_pushed'] == 0
    assert len(transport.inbox) == 1  # untouched while halted

    # After cooldown_sec elapses, breaker auto-closes and resumes cleanly
    clock.sleep(601.0)
    r_resume = bridge.run_once()
    assert r_resume['skipped_breaker'] is False and r_resume['inbound_pushed'] == 1

    # 3. Consecutive transient errors trip breaker once reaching threshold (2)
    transport.next_poll_error = RuntimeError('network blip 1')
    assert bridge.run_once()['breaker_tripped'] is False
    transport.next_poll_error = RuntimeError('network blip 2')
    assert bridge.run_once()['breaker_tripped'] is True
    assert bridge.breaker.check_open()[0] is True
    bridge.breaker.reset()
    assert bridge.breaker.check_open()[0] is False


def test_json_folder_transport_file_bridge_roundtrip(isolated_env, tmp_path: Path):
    clock = FakeClock()
    inbox = tmp_path / 'xianyu_inbox.jsonl'
    outbox = tmp_path / 'xianyu_outbox'
    ev = {'event': 'paid', 'order_no': 'XY-FILE-01', 'sku_code': 'pdf_to_excel', 'buyer_nick': 'file_buyer', 'spec': {'doc_title': '文件桥接测试', 'raw_text': 'Item,Qty,Price\nA,2,100\nB,3,200'}}
    inbox.write_text(json.dumps(ev, ensure_ascii=False) + '\n', encoding='utf-8')

    cfg = BridgeConfig(bridge_secret=os.environ['XIANYU_BRIDGE_SECRET'], state_db_path=tmp_path / 'file_bridge.db', min_delay_sec=0.0, max_delay_sec=0.0, quiet_hours=None)
    limiter = HumanCadenceLimiter(cfg, clock=clock, sleeper=clock.sleep)
    transport = JsonFolderTransport(inbox, outbox)
    bridge = XianyuLocalBridge(cfg=cfg, transport=transport, limiter=limiter, http_client=TestClient(webhook_app), clock=clock)

    r1 = bridge.run_once()
    assert r1['inbound_pushed'] == 1
    wres = worker_mod.process_one_order()
    assert wres and wres['state'] == 'PREVIEW_READY'

    r2 = bridge.run_once()
    assert r2['inbound_pushed'] == 0 and r2['inbound_deduped'] == 1 and r2['notices_sent'] == 1
    png_out = outbox / 'XY-FILE-01_preview.png'
    meta_out = outbox / 'XY-FILE-01_preview.json'
    assert png_out.is_file() and png_out.read_bytes().startswith(b'\x89PNG')
    meta = json.loads(meta_out.read_text(encoding='utf-8'))
    assert meta['buyer_nick'] == 'file_buyer' and meta['stage'] == 'preview'
    assert_xianyu_compliant_text(meta['guidance_text'])

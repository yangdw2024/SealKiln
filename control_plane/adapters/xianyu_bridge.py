import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from control_plane.adapters.base import ChannelAdapter, EventType, NormalizedOrderEvent, OrderEventDispatcher
from control_plane.config import RUNTIME_DIR
from control_plane.db import get_conn
from delivery_gateway.watermark import render_delivery_voucher_card

XIANYU_BRIDGE_SECRET = os.environ.get("XIANYU_BRIDGE_SECRET", "dev-xianyu-bridge-secret")
ARTIFACTS_ROOT = Path(os.environ.get("ARTIFACTS_ROOT", str(RUNTIME_DIR / "artifacts"))).resolve()
WORKSPACES_ROOT = Path(os.environ.get("WORKSPACES_ROOT", str(RUNTIME_DIR / "workspaces"))).resolve()
MAX_SKEW_SECONDS = 300
EVENT_MAP = {"paid": EventType.ORDER_PAID, "confirmed": EventType.ORDER_CONFIRMED, "refunded": EventType.ORDER_REFUNDED, "message": EventType.BUYER_MESSAGE}


def sign_xianyu_payload(raw_body: bytes, timestamp: int | None = None, secret: str | None = None) -> tuple[str, str]:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    sec = (secret if secret is not None else os.environ.get('XIANYU_BRIDGE_SECRET', XIANYU_BRIDGE_SECRET)).encode('utf-8')
    sig = hmac.new(sec, f'{ts}.'.encode('utf-8') + raw_body, hashlib.sha256).hexdigest()
    return str(ts), sig


def verify_bridge_headers(headers: dict[str, str], payload_bytes: bytes) -> int:
    lh = {k.lower(): v for k, v in headers.items()}
    ts_str = lh.get('x-bridge-timestamp', '')
    sig = lh.get('x-bridge-signature', '').lower()
    try:
        ts = int(ts_str)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail='Invalid bridge timestamp') from exc
    if abs(int(time.time()) - ts) > MAX_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail='Bridge timestamp expired')
    sec = os.environ.get('XIANYU_BRIDGE_SECRET', XIANYU_BRIDGE_SECRET).encode('utf-8')
    expected = hmac.new(sec, f'{ts}.'.encode('utf-8') + payload_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise HTTPException(status_code=401, detail='Invalid bridge signature')
    return ts


def _load_handoff_pickup_code(order_id: str) -> str:
    ws_root = WORKSPACES_ROOT.resolve()
    p = (ws_root / order_id / 'handoff_delivery.json').resolve()
    if not p.is_relative_to(ws_root) or not p.is_file():
        return ''
    try:
        data = json.loads(p.read_text(encoding='utf-8'))
        return str(data.get('pickup_code', ''))
    except Exception:
        return ''


def _safe_preview_file(rel_path: str | None) -> Path | None:
    if not rel_path:
        return None
    art_root = ARTIFACTS_ROOT.resolve()
    p = (art_root / rel_path).resolve()
    return p if (p.is_relative_to(art_root) and p.is_file()) else None


class XianyuBridgeAdapter(ChannelAdapter):
    platform = 'xianyu'

    def verify_and_parse(self, headers: dict[str, str], raw_body: bytes) -> list[NormalizedOrderEvent]:
        ts = verify_bridge_headers(headers, raw_body)
        body = json.loads(raw_body.decode('utf-8'))
        ev_type = EVENT_MAP.get(str(body.get('event', '')))
        if not ev_type:
            raise HTTPException(status_code=400, detail='Unsupported xianyu event')
        oid = str(body.get('order_no', '')).strip()
        if not oid:
            raise HTTPException(status_code=400, detail='Missing order_no')
        buyer_nick = str(body.get('buyer_nick', '')).strip()
        spec = dict(body.get('spec')) if isinstance(body.get('spec'), dict) else {}
        if buyer_nick and '_buyer_nick' not in spec:
            spec['_buyer_nick'] = buyer_nick
        return [NormalizedOrderEvent(platform=self.platform, platform_order_id=oid, event_id=str(body.get('event_id') or f'xy_{oid}_{ts}'), event_type=ev_type, sku_code=str(body.get('sku_code', '')), spec=spec, buyer_id=buyer_nick, occurred_at=ts, raw_payload=body)]

    async def send_buyer_notice(self, buyer_id: str, order_id: str, message: str) -> None:
        return None


router = APIRouter(prefix='/webhooks/xianyu', tags=['xianyu-bridge'])
_adapter = XianyuBridgeAdapter()
_dispatcher = OrderEventDispatcher()


@router.post('/event')
async def receive_xianyu_event(request: Request):
    raw_body = await request.body()
    events = _adapter.verify_and_parse(dict(request.headers), raw_body)
    stats = await _dispatcher.dispatch(events)
    return {'ok': True, **stats}


@router.get('/pending-notices')
def list_xianyu_pending_notices(request: Request):
    verify_bridge_headers(dict(request.headers), b'GET:/webhooks/xianyu/pending-notices')
    notices = []
    with get_conn() as conn:
        rows = conn.execute('SELECT o.order_id, o.platform_order_id, o.sku_code, o.state, o.spec_json, t.token_id, t.stage, t.downloads_remaining FROM orders o JOIN delivery_tokens t ON t.order_id = o.order_id WHERE o.platform = ? AND o.state IN (?, ?) AND t.revoked = 0 ORDER BY o.updated_at ASC', ('xianyu', 'PREVIEW_READY', 'UNLOCKED')).fetchall()
        for r in rows:
            try:
                spec = json.loads(r['spec_json']) if r['spec_json'] else {}
            except Exception:
                spec = {}
            is_unlocked = (r['state'] == 'UNLOCKED' and r['stage'] == 'final')
            notices.append({
                'order_id': r['order_id'],
                'platform_order_id': r['platform_order_id'],
                'buyer_nick': str(spec.get('_buyer_nick', '')),
                'sku_code': r['sku_code'],
                'state': r['state'],
                'stage': 'final' if is_unlocked else 'preview',
                'token_id': r['token_id'],
                'downloads_remaining': r['downloads_remaining'],
                'pickup_code': _load_handoff_pickup_code(r['order_id']) if is_unlocked else '',
            })
    return {'ok': True, 'notices': notices}


@router.get('/orders/{order_id}/preview-card')
def get_xianyu_preview_card(order_id: str, request: Request):
    verify_bridge_headers(dict(request.headers), f'GET:/webhooks/xianyu/orders/{order_id}/preview-card'.encode('utf-8'))
    with get_conn() as conn:
        row = conn.execute('SELECT o.order_id, o.platform_order_id, o.sku_code, o.state, t.token_id, t.stage, t.preview_rel_path, t.revoked FROM orders o JOIN delivery_tokens t ON t.order_id = o.order_id WHERE o.order_id = ? AND o.platform = ? ORDER BY t.rowid DESC LIMIT 1', (order_id, 'xianyu')).fetchone()
    if not row or row['revoked']:
        raise HTTPException(status_code=404, detail='Xianyu order card not found')
    is_final = (row['state'] == 'UNLOCKED' and row['stage'] == 'final')
    pickup_code = _load_handoff_pickup_code(order_id) if is_final else ''
    preview_file = _safe_preview_file(row['preview_rel_path'])
    card_bytes = render_delivery_voucher_card(platform_order_id=row['platform_order_id'], order_id=order_id, sku_code=row['sku_code'], stage='final' if is_final else 'preview', token_id=row['token_id'], pickup_code=pickup_code, preview_image_path=preview_file)
    return Response(content=card_bytes, media_type='image/png', headers={'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})

import hashlib
import hmac
import json
import os
import re
import time
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request

from control_plane.adapters.base import ChannelAdapter, EventType, NormalizedOrderEvent, OrderEventDispatcher

AFDIAN_USER_ID = os.environ.get('AFDIAN_USER_ID', '')
AFDIAN_API_TOKEN = os.environ.get('AFDIAN_API_TOKEN', '')
AFDIAN_WEBHOOK_TOKEN = os.environ.get('AFDIAN_WEBHOOK_TOKEN', '')
AFDIAN_API_BASE = os.environ.get('AFDIAN_API_BASE', 'https://afdian.com')
AFDIAN_VERIFY_ORDER = os.environ.get('AFDIAN_VERIFY_ORDER', '1')

OUT_TRADE_NO_RE = re.compile(r'^[A-Za-z0-9_-]{6,64}$')
CTRL_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\ufeff]')

AFDIAN_SKU_MAP: dict[str, str] = {
    'doc_format_gbt': 'doc_format_gbt',
    'pdf_to_excel': 'pdf_to_excel',
    'plan_gbt_01': 'doc_format_gbt',
    'sku_gbt_01': 'doc_format_gbt',
    'plan_xls_01': 'pdf_to_excel',
    'sku_xls_01': 'pdf_to_excel',
}

PII_ORDER_FIELDS = frozenset({'address_person', 'address_phone', 'address_address', 'user_private_id'})


def _clean_text(val: Any, max_len: int = 4000) -> str:
    if val is None:
        return ''
    cleaned = CTRL_RE.sub('', str(val)).replace('\r\n', '\n').replace('\r', '\n').strip()
    return cleaned[:max_len]


def _normalize_amount(raw: Any) -> Decimal | None:
    if raw is None or str(raw).strip() == '':
        return None
    try:
        return Decimal(str(raw).strip()).quantize(Decimal('0.01'))
    except (InvalidOperation, ValueError):
        return None


def get_effective_sku_map() -> dict[str, str]:
    merged = dict(AFDIAN_SKU_MAP)
    raw_override = os.environ.get('AFDIAN_SKU_MAP_JSON', '').strip()
    if raw_override:
        try:
            parsed = json.loads(raw_override)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    ks, vs = str(k).strip(), str(v).strip()
                    if ks and vs:
                        merged[ks] = vs
        except json.JSONDecodeError:
            pass
    return merged


def sign_afdian_api_params(params: dict[str, Any], user_id: str | None = None, api_token: str | None = None, ts: int | None = None) -> dict[str, Any]:
    uid = (user_id if user_id is not None else os.environ.get('AFDIAN_USER_ID', AFDIAN_USER_ID)).strip()
    tok = (api_token if api_token is not None else os.environ.get('AFDIAN_API_TOKEN', AFDIAN_API_TOKEN)).strip()
    timestamp = int(time.time()) if ts is None else int(ts)
    params_json = json.dumps(params, separators=(',', ':'), ensure_ascii=False)
    raw = f'{tok}params{params_json}ts{timestamp}user_id{uid}'
    sign = hashlib.md5(raw.encode('utf-8')).hexdigest()
    return {'user_id': uid, 'params': params_json, 'ts': timestamp, 'sign': sign}


def build_afdian_webhook_sign_str(order: dict[str, Any]) -> str:
    return f"{order.get('out_trade_no', '')}{order.get('user_id', '')}{order.get('plan_id', '')}{order.get('total_amount', '')}"


def resolve_afdian_sku(order: dict[str, Any]) -> str:
    sku_map = get_effective_sku_map()
    sku_detail = order.get('sku_detail')
    if isinstance(sku_detail, list):
        for item in sku_detail:
            if not isinstance(item, dict):
                continue
            sid = str(item.get('sku_id') or '').strip()
            if sid in sku_map:
                return sku_map[sid]
    plan_id = str(order.get('plan_id') or '').strip()
    if plan_id in sku_map:
        return sku_map[plan_id]
    custom_oid = str(order.get('custom_order_id') or '').strip()
    if custom_oid in sku_map:
        return sku_map[custom_oid]
    for prefix, target in sku_map.items():
        if custom_oid.startswith(f'{prefix}:'):
            return target
    return ''


def build_sanitized_spec(order: dict[str, Any], sku_code: str) -> dict[str, Any]:
    safe_order = {k: v for k, v in order.items() if k not in PII_ORDER_FIELDS}
    title = _clean_text(safe_order.get('title') or f"Afdian Order {safe_order.get('out_trade_no', '')}", max_len=160)
    remark = _clean_text(safe_order.get('remark') or '', max_len=4000)
    if sku_code == 'pdf_to_excel':
        spec: dict[str, Any] = {'doc_title': title, 'deduplicate': True}
        if remark:
            spec['raw_text'] = remark
        return spec
    refs: list[str] = []
    if remark:
        if remark.startswith('[') and remark.endswith(']'):
            try:
                parsed = json.loads(remark)
                if isinstance(parsed, list):
                    refs = [_clean_text(r, max_len=500) for r in parsed if _clean_text(r, max_len=500)]
            except json.JSONDecodeError:
                refs = [ln.strip() for ln in remark.splitlines() if ln.strip()]
        else:
            refs = [ln.strip() for ln in remark.splitlines() if ln.strip()]
    return {'doc_title': title, 'raw_references': refs[:200]}


class AfdianAdapter(ChannelAdapter):
    platform = 'afdian'

    def _verify_webhook_token(self, headers: dict[str, str], query_params: dict[str, str] | None = None) -> bool:
        expected = os.environ.get('AFDIAN_WEBHOOK_TOKEN', AFDIAN_WEBHOOK_TOKEN).strip()
        if not expected:
            return False
        lh = {k.lower(): v for k, v in headers.items()}
        provided = lh.get('x-afdian-token', '').strip()
        if not provided and query_params:
            provided = str(query_params.get('token', '')).strip()
        if not provided or not hmac.compare_digest(expected, provided):
            raise HTTPException(status_code=401, detail='Invalid or missing Afdian webhook token')
        return True

    def _should_verify_order_api(self) -> bool:
        val = os.environ.get('AFDIAN_VERIFY_ORDER', AFDIAN_VERIFY_ORDER).strip().lower()
        return val not in ('0', 'false', 'no', 'off')

    def _parse_raw_payload(self, raw_body: bytes) -> dict[str, Any]:
        try:
            payload = json.loads(raw_body.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail='Malformed Afdian JSON body') from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail='Afdian payload must be a JSON object')
        return payload

    def _extract_order_dict(self, payload: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        data = payload.get('data')
        if not isinstance(data, dict):
            return '', None
        ev_type = str(data.get('type', '')).strip().lower()
        if ev_type == 'ping':
            return 'ping', None
        if ev_type != 'order':
            return ev_type, None
        order = data.get('order')
        if not isinstance(order, dict):
            raise HTTPException(status_code=400, detail='Missing data.order object')
        return 'order', order

    def _normalize_verified_order(self, order: dict[str, Any], raw_payload: dict[str, Any]) -> list[NormalizedOrderEvent]:
        out_trade_no = _clean_text(order.get('out_trade_no'), max_len=64)
        if not OUT_TRADE_NO_RE.match(out_trade_no):
            raise HTTPException(status_code=400, detail='Invalid out_trade_no format')
        try:
            status = int(order.get('status', 0))
        except (TypeError, ValueError):
            return []
        if status != 2:
            return []
        sku_code = resolve_afdian_sku(order)
        if not sku_code:
            return []
        spec = build_sanitized_spec(order, sku_code)
        buyer_id = _clean_text(order.get('user_id'), max_len=64)
        return [
            NormalizedOrderEvent(
                platform=self.platform,
                platform_order_id=out_trade_no,
                event_id=f'afdian_{out_trade_no}_paid',
                event_type=EventType.ORDER_PAID,
                sku_code=sku_code,
                spec=spec,
                buyer_id=buyer_id,
                raw_payload={k: v for k, v in raw_payload.items() if k != 'secret'},
            )
        ]

    def verify_and_parse(self, headers: dict[str, str], raw_body: bytes, query_params: dict[str, str] | None = None) -> list[NormalizedOrderEvent]:
        token_checked = self._verify_webhook_token(headers, query_params)
        if not token_checked:
            raise HTTPException(status_code=401, detail='AFDIAN_WEBHOOK_TOKEN required for sync verification')
        payload = self._parse_raw_payload(raw_body)
        ev_type, order = self._extract_order_dict(payload)
        if ev_type != 'order' or not order:
            return []
        return self._normalize_verified_order(order, payload)

    async def query_order_from_api(self, out_trade_no: str) -> dict[str, Any] | None:
        uid = os.environ.get('AFDIAN_USER_ID', AFDIAN_USER_ID).strip()
        tok = os.environ.get('AFDIAN_API_TOKEN', AFDIAN_API_TOKEN).strip()
        if not uid or not tok:
            raise HTTPException(status_code=503, detail='AFDIAN_USER_ID and AFDIAN_API_TOKEN must be configured for order verification')
        api_base = os.environ.get('AFDIAN_API_BASE', AFDIAN_API_BASE).rstrip('/')
        body = sign_afdian_api_params({'out_trade_no': out_trade_no, 'page': 1}, user_id=uid, api_token=tok)
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(f'{api_base}/api/open/query-order', json=body)
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f'Afdian query-order verification failed: {exc}') from exc
        if int(data.get('ec', 0)) != 200:
            raise HTTPException(status_code=401, detail=f"Afdian API rejected query-order (ec={data.get('ec')})")
        order_list = (data.get('data') or {}).get('list') or []
        for item in order_list:
            if isinstance(item, dict) and str(item.get('out_trade_no', '')).strip() == out_trade_no:
                return item
        return None

    async def verify_and_parse_async(self, headers: dict[str, str], raw_body: bytes, query_params: dict[str, str] | None = None) -> list[NormalizedOrderEvent]:
        token_checked = self._verify_webhook_token(headers, query_params)
        verify_api = self._should_verify_order_api()
        if not token_checked and not verify_api:
            raise HTTPException(status_code=401, detail='Afdian webhook authentication not configured (fail-closed)')
        payload = self._parse_raw_payload(raw_body)
        ev_type, webhook_order = self._extract_order_dict(payload)
        if ev_type != 'order' or not webhook_order:
            return []
        out_trade_no = _clean_text(webhook_order.get('out_trade_no'), max_len=64)
        if not OUT_TRADE_NO_RE.match(out_trade_no):
            raise HTTPException(status_code=400, detail='Invalid out_trade_no format')

        authoritative_order = webhook_order
        if verify_api:
            remote_order = await self.query_order_from_api(out_trade_no)
            if not remote_order:
                raise HTTPException(status_code=401, detail='Afdian order not found in authoritative query-order')
            try:
                remote_status = int(remote_order.get('status', 0))
            except (TypeError, ValueError):
                remote_status = 0
            if remote_status != 2:
                return []
            wh_plan = str(webhook_order.get('plan_id') or '').strip()
            rm_plan = str(remote_order.get('plan_id') or '').strip()
            if wh_plan and rm_plan and wh_plan != rm_plan:
                raise HTTPException(status_code=401, detail='Afdian webhook plan_id mismatch against authoritative order')
            wh_uid = str(webhook_order.get('user_id') or '').strip()
            rm_uid = str(remote_order.get('user_id') or '').strip()
            if wh_uid and rm_uid and wh_uid != rm_uid:
                raise HTTPException(status_code=401, detail='Afdian webhook user_id mismatch against authoritative order')
            wh_amt = _normalize_amount(webhook_order.get('total_amount'))
            rm_amt = _normalize_amount(remote_order.get('total_amount'))
            if wh_amt is not None and rm_amt is not None and wh_amt != rm_amt:
                raise HTTPException(status_code=401, detail='Afdian webhook total_amount mismatch against authoritative order')
            authoritative_order = remote_order

        return self._normalize_verified_order(authoritative_order, payload)

    async def send_buyer_notice(self, buyer_id: str, order_id: str, message: str) -> None:
        uid = os.environ.get('AFDIAN_USER_ID', AFDIAN_USER_ID).strip()
        tok = os.environ.get('AFDIAN_API_TOKEN', AFDIAN_API_TOKEN).strip()
        if not uid or not tok or not buyer_id:
            return None
        api_base = os.environ.get('AFDIAN_API_BASE', AFDIAN_API_BASE).rstrip('/')
        body = sign_afdian_api_params({'recipient': buyer_id, 'content': message}, user_id=uid, api_token=tok)
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(f'{api_base}/api/open/send-msg', json=body)
            resp.raise_for_status()


router = APIRouter(tags=['afdian'])
_afdian = AfdianAdapter()
_dispatcher = OrderEventDispatcher()


@router.post('/webhooks/afdian/event')
async def receive_afdian_webhook(request: Request):
    raw_body = await request.body()
    events = await _afdian.verify_and_parse_async(dict(request.headers), raw_body, query_params=dict(request.query_params))
    stats = await _dispatcher.dispatch(events) if events else {'accepted': 0, 'ignored': 0, 'order_ids': []}
    return {'ec': 200, 'em': 'ok', 'ok': True, **stats}

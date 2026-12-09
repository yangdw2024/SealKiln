import hashlib
import hmac
import json
import os
import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from control_plane.adapters.base import ChannelAdapter, EventType, NormalizedOrderEvent, OrderEventDispatcher

STRIPE_WEBHOOK_SECRET = os.environ.get('STRIPE_WEBHOOK_SECRET', 'dev-stripe-webhook-secret')
LEMONSQUEEZY_WEBHOOK_SECRET = os.environ.get('LEMONSQUEEZY_WEBHOOK_SECRET', 'dev-lemonsqueezy-webhook-secret')
MAX_SKEW_SECONDS = 300

GLOBAL_SKU_MAP: dict[str, str] = {
    'doc_format_gbt': 'doc_format_gbt',
    'pdf_to_excel': 'pdf_to_excel',
    'price_gbt_standard': 'doc_format_gbt',
    'price_pdf_excel_pro': 'pdf_to_excel',
    'ls_var_gbt_01': 'doc_format_gbt',
    'ls_var_xls_01': 'pdf_to_excel',
}


def _build_spec_from_meta(sku_code: str, meta: dict[str, Any], fallback_title: str = 'Global Order') -> dict[str, Any]:
    title = str(meta.get('doc_title') or fallback_title).strip()[:160]
    if sku_code == 'pdf_to_excel':
        raw_text = str(meta.get('raw_text') or '').strip()
        spec: dict[str, Any] = {'doc_title': title, 'deduplicate': True}
        if raw_text:
            spec['raw_text'] = raw_text
        return spec
    raw_refs = meta.get('raw_references')
    refs: list[str] = []
    if isinstance(raw_refs, list):
        refs = [str(r).strip() for r in raw_refs if str(r).strip()]
    elif isinstance(raw_refs, str) and raw_refs.strip():
        try:
            parsed = json.loads(raw_refs)
            if isinstance(parsed, list):
                refs = [str(r).strip() for r in parsed if str(r).strip()]
            else:
                refs = [ln.strip() for ln in raw_refs.splitlines() if ln.strip()]
        except json.JSONDecodeError:
            refs = [ln.strip() for ln in raw_refs.splitlines() if ln.strip()]
    elif meta.get('raw_text'):
        refs = [ln.strip() for ln in str(meta['raw_text']).splitlines() if ln.strip()]
    return {'doc_title': title, 'raw_references': refs[:200]}


def sign_stripe_webhook(raw_body: bytes, timestamp: int | None = None, secret: str | None = None) -> str:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    sec = (secret if secret is not None else os.environ.get('STRIPE_WEBHOOK_SECRET', STRIPE_WEBHOOK_SECRET)).encode('utf-8')
    sig = hmac.new(sec, f'{ts}.'.encode('utf-8') + raw_body, hashlib.sha256).hexdigest()
    return f't={ts},v1={sig}'


def sign_lemonsqueezy_webhook(raw_body: bytes, secret: str | None = None) -> str:
    sec = (secret if secret is not None else os.environ.get('LEMONSQUEEZY_WEBHOOK_SECRET', LEMONSQUEEZY_WEBHOOK_SECRET)).encode('utf-8')
    return hmac.new(sec, raw_body, hashlib.sha256).hexdigest()


class StripeCheckoutAdapter(ChannelAdapter):
    platform = 'stripe'

    def verify_and_parse(self, headers: dict[str, str], raw_body: bytes) -> list[NormalizedOrderEvent]:
        lh = {k.lower(): v for k, v in headers.items()}
        sig_header = lh.get('stripe-signature', '').strip()
        if not sig_header:
            raise HTTPException(status_code=401, detail='Missing Stripe-Signature header')
        ts_str = ''
        v1_sigs: list[str] = []
        for part in sig_header.split(','):
            if '=' not in part:
                continue
            k, v = part.strip().split('=', 1)
            if k == 't':
                ts_str = v.strip()
            elif k == 'v1':
                v1_sigs.append(v.strip().lower())
        try:
            ts = int(ts_str)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail='Invalid Stripe timestamp') from exc
        if abs(int(time.time()) - ts) > MAX_SKEW_SECONDS:
            raise HTTPException(status_code=401, detail='Stripe webhook timestamp expired')
        sec = os.environ.get('STRIPE_WEBHOOK_SECRET', STRIPE_WEBHOOK_SECRET).encode('utf-8')
        expected = hmac.new(sec, f'{ts}.'.encode('utf-8') + raw_body, hashlib.sha256).hexdigest()
        if not v1_sigs or not any(hmac.compare_digest(expected, s) for s in v1_sigs):
            raise HTTPException(status_code=401, detail='Invalid Stripe signature')
        try:
            payload = json.loads(raw_body.decode('utf-8'))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail='Malformed JSON body') from exc
        ev_name = str(payload.get('type', ''))
        ev_id = str(payload.get('id', f'stripe_{ts}'))
        obj = (payload.get('data') or {}).get('object') or {}
        meta = obj.get('metadata') if isinstance(obj.get('metadata'), dict) else {}
        if ev_name == 'checkout.session.completed':
            if str(obj.get('payment_status', '')).lower() != 'paid':
                return []
            order_no = str(meta.get('order_no') or obj.get('client_reference_id') or obj.get('payment_intent') or obj.get('id') or '').strip()
            raw_sku = str(meta.get('sku_code') or meta.get('price_id') or '').strip()
            sku_code = GLOBAL_SKU_MAP.get(raw_sku, '')
            if not order_no or not sku_code:
                return []
            buyer = str((obj.get('customer_details') or {}).get('email') or obj.get('customer_email') or '').strip()
            spec = _build_spec_from_meta(sku_code, meta, fallback_title=f'Stripe Order {order_no}')
            return [NormalizedOrderEvent(platform=self.platform, platform_order_id=order_no, event_id=ev_id, event_type=EventType.ORDER_PAID, sku_code=sku_code, spec=spec, buyer_id=buyer, occurred_at=ts, raw_payload=payload)]
        if ev_name == 'charge.refunded':
            order_no = str(meta.get('order_no') or obj.get('payment_intent') or obj.get('id') or '').strip()
            if not order_no:
                return []
            return [NormalizedOrderEvent(platform=self.platform, platform_order_id=order_no, event_id=ev_id, event_type=EventType.ORDER_REFUNDED, occurred_at=ts, raw_payload=payload)]
        return []

    async def send_buyer_notice(self, buyer_id: str, order_id: str, message: str) -> None:
        return None


class LemonSqueezyAdapter(ChannelAdapter):
    platform = 'lemonsqueezy'

    def verify_and_parse(self, headers: dict[str, str], raw_body: bytes) -> list[NormalizedOrderEvent]:
        lh = {k.lower(): v for k, v in headers.items()}
        sig = lh.get('x-signature', '').strip().lower()
        if not sig:
            raise HTTPException(status_code=401, detail='Missing X-Signature header')
        sec = os.environ.get('LEMONSQUEEZY_WEBHOOK_SECRET', LEMONSQUEEZY_WEBHOOK_SECRET).encode('utf-8')
        expected = hmac.new(sec, raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            raise HTTPException(status_code=401, detail='Invalid Lemon Squeezy signature')
        try:
            payload = json.loads(raw_body.decode('utf-8'))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail='Malformed JSON body') from exc
        meta = payload.get('meta') or {}
        ev_name = str(lh.get('x-event-name') or meta.get('event_name') or '').strip()
        data = payload.get('data') or {}
        attrs = data.get('attributes') or {}
        custom = meta.get('custom_data') if isinstance(meta.get('custom_data'), dict) else {}
        order_no = str(attrs.get('identifier') or attrs.get('order_number') or data.get('id') or '').strip()
        if not order_no:
            return []
        ev_id = f'ls_{order_no}_{ev_name}'
        if ev_name == 'order_created':
            if str(attrs.get('status', '')).lower() != 'paid':
                return []
            first_item = attrs.get('first_order_item') or {}
            raw_sku = str(custom.get('sku_code') or first_item.get('variant_id') or '').strip()
            sku_code = GLOBAL_SKU_MAP.get(raw_sku, '')
            if not sku_code:
                return []
            buyer = str(attrs.get('user_email') or '').strip()
            spec = _build_spec_from_meta(sku_code, custom, fallback_title=str(first_item.get('product_name') or f'LemonSqueezy Order {order_no}'))
            return [NormalizedOrderEvent(platform=self.platform, platform_order_id=order_no, event_id=ev_id, event_type=EventType.ORDER_PAID, sku_code=sku_code, spec=spec, buyer_id=buyer, raw_payload=payload)]
        if ev_name == 'order_refunded':
            return [NormalizedOrderEvent(platform=self.platform, platform_order_id=order_no, event_id=ev_id, event_type=EventType.ORDER_REFUNDED, raw_payload=payload)]
        return []

    async def send_buyer_notice(self, buyer_id: str, order_id: str, message: str) -> None:
        return None


router = APIRouter(tags=['global-commerce'])
_stripe = StripeCheckoutAdapter()
_lemon = LemonSqueezyAdapter()
_dispatcher = OrderEventDispatcher()


@router.post('/webhooks/stripe/event')
async def receive_stripe_webhook(request: Request):
    raw_body = await request.body()
    events = _stripe.verify_and_parse(dict(request.headers), raw_body)
    stats = await _dispatcher.dispatch(events) if events else {'accepted': 0, 'ignored': 0, 'order_ids': []}
    return {'ok': True, **stats}


@router.post('/webhooks/lemonsqueezy/event')
async def receive_lemonsqueezy_webhook(request: Request):
    raw_body = await request.body()
    events = _lemon.verify_and_parse(dict(request.headers), raw_body)
    stats = await _dispatcher.dispatch(events) if events else {'accepted': 0, 'ignored': 0, 'order_ids': []}
    return {'ok': True, **stats}

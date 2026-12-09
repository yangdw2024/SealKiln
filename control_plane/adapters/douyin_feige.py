import hashlib
import hmac
import json
import os
import time
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request

from control_plane.adapters.base import ChannelAdapter, EventType, NormalizedOrderEvent, OrderEventDispatcher

DOUDIAN_APP_KEY = os.environ.get("DOUDIAN_APP_KEY", "dev-doudian-app-key")
DOUDIAN_APP_SECRET = os.environ.get("DOUDIAN_APP_SECRET", "dev-doudian-app-secret")
DOUDIAN_API_HOST = 'https://openapi-fxg.jinritemai.com'

DOUDIAN_TAG_MAP: dict[str, EventType] = {
    "101": EventType.ORDER_PAID,
    "doudian_trade_TradePaid": EventType.ORDER_PAID,
    "103": EventType.ORDER_CONFIRMED,
    "doudian_trade_TradeSuccess": EventType.ORDER_CONFIRMED,
    "200": EventType.ORDER_REFUNDED,
    "201": EventType.ORDER_REFUNDED,
}

DOUDIAN_SKU_MAP: dict[str, str] = {
    "SKU_DOC_GBT_01": "doc_format_gbt",
    "SKU_PDF_XLS_01": "pdf_to_excel",
}


def canonicalize_param_json(params: dict[str, Any]) -> str:
    raw = json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return raw.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e").replace(chr(8), "\\u0008")


def sign_doudian_api_request(method: str, params: dict[str, Any], timestamp: str, app_key: str | None = None, app_secret: str | None = None, version: str = "2", sign_method: str = "hmac-sha256") -> tuple[str, str]:
    ak = app_key if app_key is not None else os.environ.get('DOUDIAN_APP_KEY', DOUDIAN_APP_KEY)
    sec = app_secret if app_secret is not None else os.environ.get('DOUDIAN_APP_SECRET', DOUDIAN_APP_SECRET)
    param_json = canonicalize_param_json(params)
    ordered = f"app_key{ak}method{method}param_json{param_json}timestamp{timestamp}v{version}"
    sign_pattern = f"{sec}{ordered}{sec}".encode("utf-8")
    if sign_method == "hmac-sha256":
        sign = hmac.new(sec.encode("utf-8"), sign_pattern, hashlib.sha256).hexdigest()
    elif sign_method == "md5":
        sign = hashlib.md5(sign_pattern).hexdigest()
    else:
        raise ValueError(f"Unsupported sign_method: {sign_method}")
    return param_json, sign


class DouyinFeigeAdapter(ChannelAdapter):
    platform = "douyin"

    def verify_push_signature(self, headers: dict[str, str], raw_body: bytes) -> None:
        ak = os.environ.get('DOUDIAN_APP_KEY', DOUDIAN_APP_KEY)
        sec = os.environ.get('DOUDIAN_APP_SECRET', DOUDIAN_APP_SECRET)
        lower_headers = {k.lower(): v for k, v in headers.items()}
        app_id = lower_headers.get("app-id", "").strip()
        event_sign = lower_headers.get("event-sign", "").strip().lower()
        if not app_id or not event_sign:
            raise HTTPException(status_code=401, detail="Missing app-id or event-sign header")
        if not hmac.compare_digest(app_id, ak):
            raise HTTPException(status_code=403, detail="Unexpected app-id")
        raw_text = raw_body.decode("utf-8")
        calc_sign = hashlib.md5(f"{app_id}{raw_text}{sec}".encode("utf-8")).hexdigest()
        if not hmac.compare_digest(calc_sign, event_sign):
            raise HTTPException(status_code=401, detail="Invalid event-sign")

    def verify_and_parse(self, headers: dict[str, str], raw_body: bytes) -> list[NormalizedOrderEvent]:
        self.verify_push_signature(headers, raw_body)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc
        items = payload if isinstance(payload, list) else [payload]
        normalized: list[NormalizedOrderEvent] = []
        for item in items:
            tag = str(item.get("tag", ""))
            if tag == "0":
                continue
            ev_type = DOUDIAN_TAG_MAP.get(tag)
            if not ev_type:
                continue
            raw_data = item.get("data", "{}")
            data = json.loads(raw_data) if isinstance(raw_data, str) else (raw_data or {})
            platform_order_id = str(data.get("p_id") or data.get("order_id") or "").strip()
            if not platform_order_id:
                continue
            outer_sku = str(data.get("out_sku_id") or data.get("biz_sku_code") or "")
            sku_code = DOUDIAN_SKU_MAP.get(outer_sku, "")
            normalized.append(NormalizedOrderEvent(platform=self.platform, platform_order_id=platform_order_id, event_id=str(item.get("msgId") or f"dy_{platform_order_id}_{tag}"), event_type=ev_type, sku_code=sku_code, spec={"buyer_words": data.get("buyer_words", ""), "shop_id": data.get("shop_id"), "raw_references": data.get("raw_references", [])}, buyer_id=str(data.get("open_id") or data.get("buyer_id") or ""), raw_payload=data))
        return normalized

    async def send_buyer_notice(self, buyer_id: str, order_id: str, message: str, access_token: str = "", pigeon_cid: str = "") -> None:
        if not access_token or not pigeon_cid:
            return
        method = "pigeon.sendMsg"
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        biz_params = {"pigeon_cid": pigeon_cid, "content": message, "msg_type": 1}
        param_json, sign = sign_doudian_api_request(method=method, params=biz_params, timestamp=ts)
        url_path = method.replace(".", "/")
        ak = os.environ.get('DOUDIAN_APP_KEY', DOUDIAN_APP_KEY)
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(f"{DOUDIAN_API_HOST}/{url_path}", params={"app_key": ak, "method": method, "v": "2", "sign": sign, "timestamp": ts, "access_token": access_token, "sign_method": "hmac-sha256"}, content=param_json.encode("utf-8"), headers={"Content-Type": "application/json; charset=utf-8"})
            resp.raise_for_status()


router = APIRouter(prefix="/webhooks/douyin", tags=["douyin-feige"])
_adapter = DouyinFeigeAdapter()
_dispatcher = OrderEventDispatcher()


@router.post("/push")
async def receive_douyin_push(request: Request):
    raw_body = await request.body()
    events = _adapter.verify_and_parse(dict(request.headers), raw_body)
    if events:
        await _dispatcher.dispatch(events)
    return {"code": 0, "msg": "success"}

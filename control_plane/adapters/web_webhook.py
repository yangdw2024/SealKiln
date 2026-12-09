import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse

from control_plane.adapters.base import ChannelAdapter, EventType, NormalizedOrderEvent, OrderEventDispatcher

WEB_WEBHOOK_SECRET = os.environ.get("WEB_WEBHOOK_SECRET", "dev-web-webhook-secret")
MAX_SKEW_SECONDS = 300
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
ALLOWED_UPLOAD_EXTS = {'.pdf', '.txt', '.csv'}

EVENT_MAP = {
    "paid": EventType.ORDER_PAID,
    "confirmed": EventType.ORDER_CONFIRMED,
    "refunded": EventType.ORDER_REFUNDED,
}


def sign_web_webhook(raw_body: bytes, timestamp: int | None = None, secret: str | None = None) -> tuple[str, str]:
    ts = int(time.time()) if timestamp is None else int(timestamp)
    sec = (secret if secret is not None else os.environ.get('WEB_WEBHOOK_SECRET', WEB_WEBHOOK_SECRET)).encode('utf-8')
    sig = hmac.new(sec, f'{ts}.'.encode('utf-8') + raw_body, hashlib.sha256).hexdigest()
    return str(ts), sig


class WebWebhookAdapter(ChannelAdapter):
    platform = "web"

    def verify_and_parse(self, headers: dict[str, str], raw_body: bytes) -> list[NormalizedOrderEvent]:
        lower_headers = {k.lower(): v for k, v in headers.items()}
        ts_str = lower_headers.get("x-webhook-timestamp", "")
        sig_hex = lower_headers.get("x-webhook-signature", "")
        try:
            ts = int(ts_str)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail="Invalid timestamp header") from exc
        if abs(int(time.time()) - ts) > MAX_SKEW_SECONDS:
            raise HTTPException(status_code=401, detail="Webhook timestamp expired")
        sec = os.environ.get('WEB_WEBHOOK_SECRET', WEB_WEBHOOK_SECRET).encode('utf-8')
        expected_sig = hmac.new(sec, f'{ts}.'.encode('utf-8') + raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, sig_hex.lower()):
            raise HTTPException(status_code=401, detail="Invalid webhook signature")
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Malformed JSON body") from exc
        ev_type = EVENT_MAP.get(str(body.get("event", "")))
        if not ev_type:
            raise HTTPException(status_code=400, detail="Unsupported event type")
        platform_order_id = str(body.get("order_no", "")).strip()
        if not platform_order_id:
            raise HTTPException(status_code=400, detail="Missing order_no")
        return [NormalizedOrderEvent(platform=self.platform, platform_order_id=platform_order_id, event_id=str(body.get("event_id") or f"web_{platform_order_id}_{ts}"), event_type=ev_type, sku_code=str(body.get("sku_code", "")), spec=body.get("spec") if isinstance(body.get("spec"), dict) else {}, buyer_id=str(body.get("buyer_contact", "")), occurred_at=ts, raw_payload=body)]

    async def send_buyer_notice(self, buyer_id: str, order_id: str, message: str) -> None:
        return None


router = APIRouter(tags=["web-webhook"])
_adapter = WebWebhookAdapter()
_dispatcher = OrderEventDispatcher()


@router.post("/webhooks/web/order")
async def receive_web_order_webhook(request: Request):
    raw_body = await request.body()
    events = _adapter.verify_and_parse(dict(request.headers), raw_body)
    stats = await _dispatcher.dispatch(events)
    return {"ok": True, **stats}


@router.get("/intake", response_class=HTMLResponse)
def intake_form_page():
    return (
        '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>自助接单台</title>'
        '<body style="font-family:sans-serif;max-width:780px;margin:36px auto;padding:0 16px;">'
        '<h2>自动化定制自助接单台（一单一沙箱）</h2>'
        '<form method="post" action="/intake/submit" enctype="multipart/form-data">'
        '<p>选择服务 SKU：<select name="sku_code"><option value="doc_format_gbt">doc_format_gbt - GB/T 7714 参考文献规范排版</option><option value="pdf_to_excel">pdf_to_excel - 复杂 PDF / 文本表格清洗与 Excel 生成</option></select></p>'
        '<p>项目/文档标题：<input name="doc_title" value="结构化数据清洗与规范交付" style="width:420px;" required></p>'
        '<p>联系邮箱/微信号：<input name="buyer_contact" placeholder="可选" style="width:320px;"></p>'
        '<p>上传文件（pdf_to_excel 可选，支持 .pdf / .csv / .txt，最大 5MB）：<input type="file" name="upload_file" accept=".pdf,.csv,.txt"></p>'
        '<p>文本内容（参考文献每行一条，或粘贴原始表格文本）：<br><textarea name="raw_refs" rows="8" cols="78"></textarea></p>'
        '<button type="submit">模拟付款并进入隔离沙箱生产</button></form></body></html>'
    )


@router.post("/intake/submit")
async def intake_submit(doc_title: str = Form(...), raw_refs: str = Form(default=""), buyer_contact: str = Form(default=""), sku_code: str = Form(default="doc_format_gbt"), upload_file: UploadFile | None = File(default=None)):
    sku = sku_code.strip()
    if sku not in ('doc_format_gbt', 'pdf_to_excel'):
        raise HTTPException(status_code=400, detail="Unsupported sku_code")
    input_files: dict[str, bytes] = {}
    if upload_file is not None and upload_file.filename:
        ext = Path(upload_file.filename).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTS:
            raise HTTPException(status_code=400, detail=f"Disallowed file extension: {ext}")
        raw_bytes = await upload_file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds 5MB limit")
        if ext == '.pdf' and not raw_bytes.startswith(b'%PDF-'):
            raise HTTPException(status_code=400, detail="Invalid PDF magic header")
        safe_target = 'source' + ext
        input_files[safe_target] = raw_bytes
    if sku == 'doc_format_gbt':
        refs = [ln.strip() for ln in raw_refs.splitlines() if ln.strip()]
        if not refs and not input_files:
            raise HTTPException(status_code=400, detail="raw_refs is required for doc_format_gbt")
        spec = {'doc_title': doc_title.strip(), 'raw_references': refs}
    else:
        if not raw_refs.strip() and not input_files:
            raise HTTPException(status_code=400, detail="Provide raw table text or upload a .pdf/.csv/.txt file")
        spec = {'doc_title': doc_title.strip(), 'raw_text': raw_refs.strip(), 'deduplicate': True}
    order_no = f"WEB{int(time.time())}{secrets.token_hex(2).upper()}"
    ev = NormalizedOrderEvent(platform="web", platform_order_id=order_no, event_id=f"intake_{order_no}", event_type=EventType.ORDER_PAID, sku_code=sku, spec=spec, buyer_id=buyer_contact.strip(), input_files=input_files)
    stats = await _dispatcher.dispatch([ev])
    return {"ok": True, "sku_code": sku, "platform_order_id": order_no, **stats}

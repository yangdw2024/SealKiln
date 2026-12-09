import argparse
import asyncio
import base64
import dataclasses
import hashlib
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import websockets

from bridges.xianyu_local_bridge import RiskSignalError, detect_risk_signal
from control_plane.config import RUNTIME_DIR

logger = logging.getLogger('auto_order_factory.xianyu_cdp')

LOOPBACK_HOSTS = {'127.0.0.1', 'localhost', '::1'}
CTRL_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\ufeff]')
PHONE_RE = re.compile(r'(?<!\d)(1[3-9]\d)\d{4}(\d{4})(?!\d)')
IDCARD_RE = re.compile(r'(?<!\d)(\d{4})\d{10}(\d{3}[0-9Xx])(?!\d)')
EMAIL_RE = re.compile(r'\b([A-Za-z0-9._%+-]{1,2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b')
ORDER_NO_RE = re.compile(r'^[A-Za-z0-9_-]{4,64}$')

SENSITIVE_KEY_FRAGMENTS = (
    'cookie', 'token', 'auth', 'session', 'secret', 'password', 'passwd',
    'phone', 'mobile', 'tel', 'address', 'addr', 'idcard', 'id_card', 'identity',
    'alipay', 'bank', 'realname', 'real_name', 'receiver', 'consignee', 'ip',
)

DEFAULT_API_URL_KEYWORDS = (
    'mtop.idle.order', 'mtop.taobao.idle', 'trade/order', 'order/list', 'order/detail', 'idlefish', 'goofish',
)

DEFAULT_TARGET_URL_KEYWORDS = ('goofish', 'idlefish', '2.taobao', 'xianyu')

PAID_STATUS_TOKENS = {'paid', 'wait_seller_send_goods', 'buyer_paid', '已付款', '买家已付款', '待发货'}
CONFIRMED_STATUS_TOKENS = {'confirmed', 'trade_success', 'trade_finished', 'success', '交易成功', '已确认收货', '确认收货'}
REFUNDED_STATUS_TOKENS = {'refunded', 'refund_success', 'refunding', '已退款', '退款成功', '申请退款'}


def assert_loopback_host(host: str) -> None:
    h = (host or '').strip().lower().strip('[]')
    if h not in LOOPBACK_HOSTS:
        raise ValueError(f'Refusing non-loopback CDP host: {host!r} (only localhost/127.0.0.1 allowed)')


def assert_loopback_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'ws'):
        raise ValueError(f'Unsupported CDP URL scheme: {parsed.scheme!r}')
    assert_loopback_host(parsed.hostname or '')


def clean_text(val: Any, max_len: int = 2000) -> str:
    if val is None:
        return ''
    text = CTRL_RE.sub('', str(val))
    text = text.replace('\r\n', '\n').replace('\r', '\n').strip()
    return text[:max_len]


def mask_pii_text(text: str) -> str:
    cleaned = clean_text(text)
    cleaned = PHONE_RE.sub(r'\1****\2', cleaned)
    cleaned = IDCARD_RE.sub(r'\1**********\2', cleaned)
    cleaned = EMAIL_RE.sub(r'\1***@\2', cleaned)
    return cleaned


def mask_buyer_nick(nick: str) -> str:
    cleaned = mask_pii_text(nick).replace('\n', ' ').strip()
    if not cleaned:
        return 'buyer_anon'
    digest = hashlib.sha256(cleaned.encode('utf-8')).hexdigest()[:6]
    if len(cleaned) <= 2:
        return f'{cleaned[0]}*_{digest}'
    return f'{cleaned[0]}***{cleaned[-1]}_{digest}'


def strip_sensitive_dict(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(frag in kl for frag in SENSITIVE_KEY_FRAGMENTS):
                continue
            out[str(k)] = strip_sensitive_dict(v)
        return out
    if isinstance(obj, list):
        return [strip_sensitive_dict(x) for x in obj]
    if isinstance(obj, str):
        return mask_pii_text(obj)
    return obj


@dataclasses.dataclass
class CDPCollectorConfig:
    cdp_host: str = '127.0.0.1'
    cdp_port: int = 9222
    inbox_file: Path = dataclasses.field(default_factory=lambda: RUNTIME_DIR / 'xianyu_inbox.jsonl')
    target_url_keywords: tuple[str, ...] = DEFAULT_TARGET_URL_KEYWORDS
    api_url_keywords: tuple[str, ...] = DEFAULT_API_URL_KEYWORDS
    default_sku_code: str = 'doc_format_gbt'
    sku_keyword_map: dict[str, str] = dataclasses.field(default_factory=lambda: {
        'excel': 'pdf_to_excel',
        '表格': 'pdf_to_excel',
        'pdf': 'pdf_to_excel',
        '清洗': 'pdf_to_excel',
        '文献': 'doc_format_gbt',
        '7714': 'doc_format_gbt',
        '排版': 'doc_format_gbt',
        '论文': 'doc_format_gbt',
    })
    mask_nick: bool = True
    include_refunded: bool = True
    max_events: int | None = None
    idle_timeout_sec: float | None = None


class XianyuOrderParser:
    def __init__(self, cfg: CDPCollectorConfig) -> None:
        self.cfg = cfg

    def _classify_event(self, record: dict[str, Any]) -> str | None:
        candidates = [record.get('event'), record.get('orderStatus'), record.get('status'), record.get('statusText'), record.get('tradeStatus'), record.get('action'), record.get('bizStatus')]
        for raw in candidates:
            if raw is None:
                continue
            val = clean_text(raw, max_len=64)
            low = val.lower()
            if low in CONFIRMED_STATUS_TOKENS or val in CONFIRMED_STATUS_TOKENS or '确认收货' in val or '交易成功' in val:
                return 'confirmed'
            if low in PAID_STATUS_TOKENS or val in PAID_STATUS_TOKENS or '已付款' in val or '待发货' in val:
                return 'paid'
            if self.cfg.include_refunded and (low in REFUNDED_STATUS_TOKENS or val in REFUNDED_STATUS_TOKENS or '退款' in val):
                return 'refunded'
        return None

    def _resolve_sku(self, record: dict[str, Any]) -> str:
        explicit = clean_text(record.get('sku_code') or record.get('outSkuId') or '', max_len=64)
        if explicit in ('doc_format_gbt', 'pdf_to_excel'):
            return explicit
        haystack = ' '.join(clean_text(record.get(k) or '', max_len=200) for k in ('itemTitle', 'title', 'skuName', 'goodsTitle', 'doc_title')).lower()
        for kw, sku in self.cfg.sku_keyword_map.items():
            if kw.lower() in haystack:
                return sku
        return self.cfg.default_sku_code

    def _extract_candidate_dicts(self, payload: Any) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        def walk(node: Any, depth: int = 0) -> None:
            if depth > 8:
                return
            if isinstance(node, str):
                s = node.strip()
                if (s.startswith('{') and s.endswith('}')) or (s.startswith('[') and s.endswith(']')):
                    try:
                        walk(json.loads(s), depth + 1)
                    except Exception:
                        pass
                return
            if isinstance(node, list):
                for item in node:
                    walk(item, depth + 1)
                return
            if isinstance(node, dict):
                if any(k in node for k in ('bizOrderId', 'orderId', 'order_no', 'orderNo', 'tradeId')):
                    found.append(node)
                for v in node.values():
                    if isinstance(v, (dict, list, str)):
                        walk(v, depth + 1)
        walk(payload)
        return found

    def _build_safe_spec(self, record: dict[str, Any], sku_code: str) -> dict[str, Any]:
        title = mask_pii_text(clean_text(record.get('doc_title') or record.get('itemTitle') or record.get('title') or '闲鱼自动化定制订单', max_len=120))
        spec_in = strip_sensitive_dict(record.get('spec')) if isinstance(record.get('spec'), dict) else {}
        note = mask_pii_text(clean_text(record.get('buyerMessage') or record.get('buyer_words') or record.get('remark') or spec_in.get('raw_text') or '', max_len=4000))
        if sku_code == 'pdf_to_excel':
            out: dict[str, Any] = {'doc_title': title, 'deduplicate': True}
            if note:
                out['raw_text'] = note
            if isinstance(spec_in.get('rows'), list):
                out['rows'] = spec_in['rows'][:500]
            return out
        raw_refs = spec_in.get('raw_references') if isinstance(spec_in.get('raw_references'), list) else []
        refs = [mask_pii_text(r) for r in raw_refs if clean_text(r)]
        if not refs and note:
            refs = [ln.strip() for ln in note.splitlines() if ln.strip()]
        return {'doc_title': title, 'raw_references': refs[:200]}

    def parse_payload(self, payload: Any, source: str = 'cdp_http') -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        seen_local: set[tuple[str, str]] = set()
        for rec in self._extract_candidate_dicts(payload):
            ev_type = self._classify_event(rec)
            if not ev_type:
                continue
            raw_oid = rec.get('bizOrderId') or rec.get('orderId') or rec.get('order_no') or rec.get('orderNo') or rec.get('tradeId')
            order_no = clean_text(raw_oid, max_len=64)
            if not ORDER_NO_RE.match(order_no):
                continue
            if (ev_type, order_no) in seen_local:
                continue
            seen_local.add((ev_type, order_no))
            raw_nick = clean_text(rec.get('buyerNick') or rec.get('buyer_nick') or rec.get('peerUserNick') or rec.get('nick') or '', max_len=64)
            buyer_nick = mask_buyer_nick(raw_nick) if self.cfg.mask_nick else (mask_pii_text(raw_nick) or 'buyer_anon')
            sku_code = self._resolve_sku(rec)
            item: dict[str, Any] = {
                'event': ev_type,
                'order_no': order_no,
                'buyer_nick': buyer_nick,
                'source': source,
                'captured_at': int(time.time()),
            }
            if ev_type == 'paid':
                item['sku_code'] = sku_code
                item['spec'] = self._build_safe_spec(rec, sku_code)
            events.append(item)
        return events


class SafeInboxWriter:
    def __init__(self, inbox_file: Path) -> None:
        self.inbox_file = Path(inbox_file)
        self.inbox_file.parent.mkdir(parents=True, exist_ok=True)
        self._seen: set[tuple[str, str]] = set()
        self._load_existing()

    def _load_existing(self) -> None:
        if not self.inbox_file.is_file():
            return
        for raw in self.inbox_file.read_text(encoding='utf-8', errors='replace').splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                ev = str(obj.get('event', ''))
                oid = str(obj.get('order_no', ''))
                if ev and oid:
                    self._seen.add((ev, oid))
            except Exception:
                continue

    def append_event(self, event: dict[str, Any]) -> bool:
        ev = str(event.get('event', '')).strip()
        oid = str(event.get('order_no', '')).strip()
        if not ev or not ORDER_NO_RE.match(oid):
            return False
        if (ev, oid) in self._seen:
            return False
        serialized = json.dumps(event, ensure_ascii=False, separators=(',', ':'))
        if '\n' in serialized or '\r' in serialized:
            raise ValueError('Serialized JSONL line must not contain raw newlines')
        if detect_risk_signal(serialized):
            raise RiskSignalError('risk_keyword_in_desensitized_event')
        existed = self.inbox_file.exists()
        with self.inbox_file.open('a', encoding='utf-8', newline='\n') as fh:
            fh.write(serialized + '\n')
            fh.flush()
            os.fsync(fh.fileno())
        if not existed:
            try:
                os.chmod(self.inbox_file, 0o600)
            except OSError:
                pass
        self._seen.add((ev, oid))
        return True

    def append_many(self, events: list[dict[str, Any]]) -> tuple[int, int]:
        written, skipped = 0, 0
        for ev in events:
            if self.append_event(ev):
                written += 1
            else:
                skipped += 1
        return written, skipped


class XianyuCDPCollector:
    def __init__(self, cfg: CDPCollectorConfig, writer: SafeInboxWriter | None = None, parser: XianyuOrderParser | None = None) -> None:
        assert_loopback_host(cfg.cdp_host)
        self.cfg = cfg
        self.writer = writer or SafeInboxWriter(cfg.inbox_file)
        self.parser = parser or XianyuOrderParser(cfg)
        self._cmd_seq = 0

    def _next_id(self) -> int:
        self._cmd_seq += 1
        return self._cmd_seq

    def discover_target_ws_url(self) -> str:
        base = 'http://' + f'{self.cfg.cdp_host}:{self.cfg.cdp_port}'
        assert_loopback_url(base)
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(f'{base}/json/list')
            resp.raise_for_status()
            targets = resp.json()
        kws = tuple(k.lower() for k in self.cfg.target_url_keywords)
        for t in targets:
            if t.get('type') != 'page':
                continue
            page_url = str(t.get('url', '')).lower()
            ws_url = str(t.get('webSocketDebuggerUrl', ''))
            if ws_url and (not kws or any(k in page_url for k in kws)):
                assert_loopback_url(ws_url)
                return ws_url
        raise RuntimeError(f'No matching Xianyu page target found on {base}/json/list')

    def _matches_api_url(self, url: str) -> bool:
        low = (url or '').lower()
        return any(kw.lower() in low for kw in self.cfg.api_url_keywords)

    @staticmethod
    def _extract_json_from_text(text: str) -> Any | None:
        s = (text or '').strip()
        if not s:
            return None
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            pass
        m = re.search(r'(\{.*\}|\[.*\])', s, re.DOTALL)
        if m:
            try:
                return json.loads(m.group(1))
            except json.JSONDecodeError:
                return None
        return None

    def _process_raw_text(self, raw_text: str, source: str) -> tuple[int, int]:
        risk = detect_risk_signal(raw_text)
        if risk:
            raise RiskSignalError(risk)
        payload = self._extract_json_from_text(raw_text)
        if payload is None:
            return 0, 0
        events = self.parser.parse_payload(payload, source=source)
        return self.writer.append_many(events) if events else (0, 0)

    async def listen(self, ws_url: str | None = None) -> dict[str, Any]:
        target_ws = ws_url or self.discover_target_ws_url()
        assert_loopback_url(target_ws)
        stats: dict[str, Any] = {'written': 0, 'deduped': 0, 'halted_by_risk': False, 'risk_reason': '', 'frames_seen': 0}
        tracked_reqs: dict[str, str] = {}
        pending_body_cmds: dict[int, str] = {}
        async with websockets.connect(target_ws, max_size=8 * 1024 * 1024) as ws:
            await ws.send(json.dumps({'id': self._next_id(), 'method': 'Network.enable', 'params': {}}))
            while True:
                if self.cfg.max_events is not None and stats['written'] >= self.cfg.max_events:
                    break
                try:
                    if self.cfg.idle_timeout_sec is not None:
                        raw_msg = await asyncio.wait_for(ws.recv(), timeout=self.cfg.idle_timeout_sec)
                    else:
                        raw_msg = await ws.recv()
                except (asyncio.TimeoutError, websockets.exceptions.ConnectionClosed):
                    break
                stats['frames_seen'] += 1
                msg = json.loads(raw_msg)
                try:
                    if 'id' in msg and msg['id'] in pending_body_cmds:
                        req_url = pending_body_cmds.pop(msg['id'])
                        result = msg.get('result') or {}
                        body = str(result.get('body', ''))
                        if result.get('base64Encoded') and body:
                            body = base64.b64decode(body).decode('utf-8', errors='replace')
                        w, d = self._process_raw_text(body, source=f'cdp_http:{req_url[:80]}')
                        stats['written'] += w
                        stats['deduped'] += d
                        continue
                    method = msg.get('method', '')
                    params = msg.get('params') or {}
                    if method == 'Network.responseReceived':
                        resp_obj = params.get('response') or {}
                        url = str(resp_obj.get('url', ''))
                        status = int(resp_obj.get('status', 200) or 200)
                        if self._matches_api_url(url):
                            risk = detect_risk_signal(status_code=status)
                            if risk:
                                raise RiskSignalError(risk, status_code=status)
                            req_id = str(params.get('requestId', ''))
                            if req_id:
                                tracked_reqs[req_id] = url
                    elif method == 'Network.loadingFinished':
                        req_id = str(params.get('requestId', ''))
                        url = tracked_reqs.pop(req_id, None)
                        if url:
                            cmd_id = self._next_id()
                            pending_body_cmds[cmd_id] = url
                            await ws.send(json.dumps({'id': cmd_id, 'method': 'Network.getResponseBody', 'params': {'requestId': req_id}}))
                    elif method == 'Network.webSocketFrameReceived':
                        frame = params.get('response') or {}
                        payload_data = str(frame.get('payloadData', ''))
                        w, d = self._process_raw_text(payload_data, source='cdp_ws')
                        stats['written'] += w
                        stats['deduped'] += d
                except RiskSignalError as rse:
                    stats['halted_by_risk'] = True
                    stats['risk_reason'] = rse.reason
                    logger.error('CDP collector halted by risk signal: %s', rse.reason)
                    break
        return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Passive Local Chrome CDP Xianyu Order Collector')
    parser.add_argument('--cdp-host', default='127.0.0.1', help='Local Chrome debug host (loopback only)')
    parser.add_argument('--cdp-port', type=int, default=9222, help='Local Chrome remote debugging port')
    parser.add_argument('--inbox', type=Path, default=RUNTIME_DIR / 'xianyu_inbox.jsonl')
    parser.add_argument('--no-mask-nick', action='store_true', help='Keep raw buyer_nick (still masks phone/email/ID)')
    parser.add_argument('--max-events', type=int, default=None)
    parser.add_argument('--idle-timeout', type=float, default=None)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [xianyu-cdp] %(message)s')
    cfg = CDPCollectorConfig(cdp_host=args.cdp_host, cdp_port=args.cdp_port, inbox_file=args.inbox, mask_nick=not args.no_mask_nick, max_events=args.max_events, idle_timeout_sec=args.idle_timeout)
    collector = XianyuCDPCollector(cfg)
    stats = asyncio.run(collector.listen())
    print(json.dumps(stats, ensure_ascii=False))
    return 2 if stats['halted_by_risk'] else 0


if __name__ == '__main__':
    raise SystemExit(main())

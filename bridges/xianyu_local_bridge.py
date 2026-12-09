import abc
import argparse
import collections
import dataclasses
import hashlib
import json
import logging
import os
import random
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

import httpx

from control_plane.adapters.xianyu_bridge import sign_xianyu_payload
from control_plane.config import RUNTIME_DIR

logger = logging.getLogger('auto_order_factory.xianyu_bridge')

DEFAULT_WEBHOOK_BASE = 'http://127.0.0.1:8083'

RISK_KEYWORDS = (
    '滑块', '验证码', 'captcha', '风控', '限制发言', '账号异常', '违规', '安全验证', '操作频繁', '请完成验证', 'access denied',
)

URL_RE = re.compile(r'(?:https?' + ':' + r'//|www\.)\S+', re.IGNORECASE)
DOMAIN_RE = re.compile(r'\b[a-z0-9-]+\.(?:com|cn|net|org|top|vip|xyz|cc)(?:/\S*)?\b', re.IGNORECASE)
DIVERSION_RE = re.compile(r'(加微信|加\s*v|vx|微信号|微信|qq群|加qq|二维码|扫码|百度网盘|夸克网盘|点此链接)', re.IGNORECASE)


class RiskSignalError(RuntimeError):
    def __init__(self, reason: str, status_code: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status_code = status_code


class RateLimitDeferred(RuntimeError):
    pass


class UnsafeOutboundContentError(ValueError):
    pass


def detect_risk_signal(text: str = '', status_code: int | None = None) -> str | None:
    if status_code in (403, 429):
        return f'http_{status_code}'
    low = (text or '').lower()
    for kw in RISK_KEYWORDS:
        if kw in low:
            return f'risk_keyword:{kw}'
    return None


def assert_xianyu_compliant_text(text: str) -> None:
    if URL_RE.search(text) or DOMAIN_RE.search(text):
        raise UnsafeOutboundContentError('Outbound Xianyu message contains external URL or domain')
    m = DIVERSION_RE.search(text)
    if m:
        raise UnsafeOutboundContentError(f'Outbound Xianyu message contains diversion keyword: {m.group(0)}')


def sanitize_xianyu_outbound_text(text: str) -> str:
    cleaned = URL_RE.sub('[已隐藏外链]', text)
    cleaned = DOMAIN_RE.sub('[已隐藏域名]', cleaned)
    cleaned = DIVERSION_RE.sub('[合规提示]', cleaned)
    cleaned = re.sub(r'\s+', ' ', cleaned).strip()
    assert_xianyu_compliant_text(cleaned)
    return cleaned


@dataclasses.dataclass
class BridgeConfig:
    webhook_base_url: str = dataclasses.field(default_factory=lambda: os.environ.get('WEBHOOK_BASE_URL', DEFAULT_WEBHOOK_BASE))
    bridge_secret: str = dataclasses.field(default_factory=lambda: os.environ.get('XIANYU_BRIDGE_SECRET', 'dev-xianyu-bridge-secret'))
    state_db_path: Path = dataclasses.field(default_factory=lambda: RUNTIME_DIR / 'xianyu_bridge_state.db')
    min_delay_sec: float = 4.0
    max_delay_sec: float = 11.0
    typing_chars_per_sec: float = 12.0
    max_typing_delay_sec: float = 4.0
    max_msgs_per_min: int = 5
    max_msgs_per_hour: int = 35
    quiet_hours: tuple[int, int] | None = (1, 7)
    max_consecutive_errors: int = 3
    cooldown_sec: int = 1800
    poll_interval_sec: float = 8.0
    request_timeout_sec: float = 10.0


class BridgeStateStore:
    """Persistent SQLite WAL dedup cache + sent notice ledger + risk breaker state."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute('PRAGMA busy_timeout = 5000;')
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                'PRAGMA journal_mode = WAL;'
                'CREATE TABLE IF NOT EXISTS seen_inbound (dedup_key TEXT PRIMARY KEY, event_type TEXT NOT NULL, order_no TEXT NOT NULL, seen_at INTEGER NOT NULL);'
                'CREATE TABLE IF NOT EXISTS sent_notices (order_id TEXT NOT NULL, stage TEXT NOT NULL, platform_order_id TEXT NOT NULL, sent_at INTEGER NOT NULL, PRIMARY KEY (order_id, stage));'
                'CREATE TABLE IF NOT EXISTS breaker_state (id INTEGER PRIMARY KEY CHECK (id = 1), is_open INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT "", tripped_at INTEGER NOT NULL DEFAULT 0, consecutive_errors INTEGER NOT NULL DEFAULT 0);'
                'INSERT OR IGNORE INTO breaker_state (id, is_open, reason, tripped_at, consecutive_errors) VALUES (1, 0, "", 0, 0);'
            )

    @staticmethod
    def make_inbound_key(event: dict[str, Any]) -> str:
        ev_type = str(event.get('event', '')).strip().lower()
        order_no = str(event.get('order_no', '')).strip()
        ev_id = str(event.get('event_id', '')).strip()
        if ev_type in ('paid', 'confirmed', 'refunded'):
            return f'{ev_type}:{order_no}'
        if ev_id:
            return f'{ev_type}:{order_no}:{ev_id}'
        digest = hashlib.sha256(json.dumps(event, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()[:16]
        return f'{ev_type}:{order_no}:{digest}'

    def is_inbound_seen(self, dedup_key: str) -> bool:
        with self._conn() as conn:
            row = conn.execute('SELECT 1 FROM seen_inbound WHERE dedup_key = ?', (dedup_key,)).fetchone()
            return row is not None

    def mark_inbound_seen(self, dedup_key: str, event_type: str, order_no: str, now: int | None = None) -> None:
        ts = int(time.time()) if now is None else int(now)
        with self._conn() as conn:
            conn.execute('INSERT OR IGNORE INTO seen_inbound (dedup_key, event_type, order_no, seen_at) VALUES (?, ?, ?, ?)', (dedup_key, event_type, order_no, ts))

    def is_notice_sent(self, order_id: str, stage: str) -> bool:
        with self._conn() as conn:
            row = conn.execute('SELECT 1 FROM sent_notices WHERE order_id = ? AND stage = ?', (order_id, stage)).fetchone()
            return row is not None

    def mark_notice_sent(self, order_id: str, stage: str, platform_order_id: str, now: int | None = None) -> None:
        ts = int(time.time()) if now is None else int(now)
        with self._conn() as conn:
            conn.execute('INSERT OR IGNORE INTO sent_notices (order_id, stage, platform_order_id, sent_at) VALUES (?, ?, ?, ?)', (order_id, stage, platform_order_id, ts))

    def get_breaker(self) -> dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute('SELECT is_open, reason, tripped_at, consecutive_errors FROM breaker_state WHERE id = 1').fetchone()
            return dict(row)

    def set_breaker(self, is_open: bool, reason: str, tripped_at: int, consecutive_errors: int) -> None:
        with self._conn() as conn:
            conn.execute('UPDATE breaker_state SET is_open = ?, reason = ?, tripped_at = ?, consecutive_errors = ? WHERE id = 1', (1 if is_open else 0, reason, int(tripped_at), int(consecutive_errors)))


class HumanCadenceLimiter:
    def __init__(
        self,
        cfg: BridgeConfig,
        clock: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
        hour_provider: Callable[[float], int] | None = None,
    ) -> None:
        self.cfg = cfg
        self.clock = clock
        self.sleeper = sleeper
        self.rng = rng or random.Random()
        self.hour_provider = hour_provider or (lambda ts: time.localtime(ts).tm_hour)
        self._recent_ts: collections.deque[float] = collections.deque()
        self._last_sent_at: float | None = None
        self.sleep_history: list[float] = []

    def _is_quiet_hour(self, now: float) -> bool:
        qh = self.cfg.quiet_hours
        if not qh:
            return False
        start_h, end_h = qh
        cur_h = self.hour_provider(now)
        if start_h < end_h:
            return start_h <= cur_h < end_h
        return cur_h >= start_h or cur_h < end_h

    def _prune(self, now: float) -> None:
        while self._recent_ts and (now - self._recent_ts[0]) >= 3600.0:
            self._recent_ts.popleft()

    def acquire(self, message_len: int = 40) -> float:
        now = self.clock()
        if self._is_quiet_hour(now):
            raise RateLimitDeferred('quiet_hours_active')
        self._prune(now)
        if len(self._recent_ts) >= self.cfg.max_msgs_per_hour:
            raise RateLimitDeferred('hourly_quota_reached')
        in_last_min = sum(1 for t in self._recent_ts if (now - t) < 60.0)
        if in_last_min >= self.cfg.max_msgs_per_min:
            raise RateLimitDeferred('minute_quota_reached')

        typing_delay = 0.0
        if self.cfg.typing_chars_per_sec > 0:
            typing_delay = min(self.cfg.max_typing_delay_sec, max(0.0, message_len / self.cfg.typing_chars_per_sec))
        jitter = self.rng.uniform(self.cfg.min_delay_sec, self.cfg.max_delay_sec) if self.cfg.max_delay_sec > 0 else 0.0
        wait_sec = typing_delay
        if self._last_sent_at is not None:
            elapsed = now - self._last_sent_at
            if elapsed < jitter:
                wait_sec = max(wait_sec, jitter - elapsed)
        else:
            wait_sec = max(wait_sec, jitter * 0.35)
        if wait_sec > 0:
            self.sleeper(wait_sec)
            self.sleep_history.append(wait_sec)
        sent_ts = self.clock()
        self._recent_ts.append(sent_ts)
        self._last_sent_at = sent_ts
        return wait_sec


class RiskCircuitBreaker:
    def __init__(self, store: BridgeStateStore, cfg: BridgeConfig, clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.cfg = cfg
        self.clock = clock

    def check_open(self) -> tuple[bool, str]:
        st = self.store.get_breaker()
        if not st['is_open']:
            return False, ''
        now = int(self.clock())
        if self.cfg.cooldown_sec > 0 and (now - st['tripped_at']) >= self.cfg.cooldown_sec:
            self.store.set_breaker(False, '', 0, 0)
            return False, ''
        return True, st['reason']

    def trip(self, reason: str) -> None:
        now = int(self.clock())
        st = self.store.get_breaker()
        self.store.set_breaker(True, reason, now, st['consecutive_errors'] + 1)
        logger.error('Xianyu anti-risk circuit breaker TRIPPED: %s', reason)

    def record_success(self) -> None:
        st = self.store.get_breaker()
        if st['consecutive_errors'] != 0 or st['is_open']:
            self.store.set_breaker(False, '', 0, 0)

    def record_error(self, reason: str) -> bool:
        st = self.store.get_breaker()
        errs = st['consecutive_errors'] + 1
        if errs >= self.cfg.max_consecutive_errors:
            self.store.set_breaker(True, f'consecutive_errors:{errs}:{reason}', int(self.clock()), errs)
            return True
        self.store.set_breaker(False, '', 0, errs)
        return False

    def reset(self) -> None:
        self.store.set_breaker(False, '', 0, 0)


class XianyuTransport(abc.ABC):
    @abc.abstractmethod
    def poll_events(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    @abc.abstractmethod
    def send_preview_card(self, buyer_nick: str, order_no: str, stage: str, card_png: bytes, guidance_text: str) -> None:
        raise NotImplementedError


class MockXianyuTransport(XianyuTransport):
    def __init__(self) -> None:
        self.inbox: list[dict[str, Any]] = []
        self.sent_cards: list[dict[str, Any]] = []
        self.next_poll_error: Exception | None = None
        self.next_send_error: Exception | None = None

    def enqueue(self, *events: dict[str, Any]) -> None:
        self.inbox.extend(events)

    def poll_events(self) -> list[dict[str, Any]]:
        if self.next_poll_error is not None:
            err = self.next_poll_error
            self.next_poll_error = None
            raise err
        batch = list(self.inbox)
        self.inbox.clear()
        return batch

    def send_preview_card(self, buyer_nick: str, order_no: str, stage: str, card_png: bytes, guidance_text: str) -> None:
        if self.next_send_error is not None:
            err = self.next_send_error
            self.next_send_error = None
            raise err
        self.sent_cards.append({'buyer_nick': buyer_nick, 'order_no': order_no, 'stage': stage, 'card_png': card_png, 'guidance_text': guidance_text})


class JsonFolderTransport(XianyuTransport):
    def __init__(self, inbox_file: Path, outbox_dir: Path) -> None:
        self.inbox_file = Path(inbox_file)
        self.outbox_dir = Path(outbox_dir)
        self.outbox_dir.mkdir(parents=True, exist_ok=True)

    def poll_events(self) -> list[dict[str, Any]]:
        if not self.inbox_file.is_file():
            return []
        events: list[dict[str, Any]] = []
        for raw in self.inbox_file.read_text(encoding='utf-8').splitlines():
            line = raw.strip()
            if not line:
                continue
            risk = detect_risk_signal(line)
            if risk:
                raise RiskSignalError(risk)
            events.append(json.loads(line))
        return events

    def send_preview_card(self, buyer_nick: str, order_no: str, stage: str, card_png: bytes, guidance_text: str) -> None:
        safe_oid = re.sub(r'[^A-Za-z0-9_-]', '_', order_no)
        png_path = self.outbox_dir / f'{safe_oid}_{stage}.png'
        meta_path = self.outbox_dir / f'{safe_oid}_{stage}.json'
        png_path.write_bytes(card_png)
        meta_path.write_text(json.dumps({'buyer_nick': buyer_nick, 'order_no': order_no, 'stage': stage, 'card_file': png_path.name, 'guidance_text': guidance_text}, ensure_ascii=False, indent=2), encoding='utf-8')


class XianyuLocalBridge:
    def __init__(
        self,
        cfg: BridgeConfig,
        transport: XianyuTransport,
        store: BridgeStateStore | None = None,
        limiter: HumanCadenceLimiter | None = None,
        breaker: RiskCircuitBreaker | None = None,
        http_client: Any | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.cfg = cfg
        self.transport = transport
        self.clock = clock
        self.store = store or BridgeStateStore(cfg.state_db_path)
        self.limiter = limiter or HumanCadenceLimiter(cfg, clock=clock)
        self.breaker = breaker or RiskCircuitBreaker(self.store, cfg, clock=clock)
        self._external_client = http_client

    @contextmanager
    def _client(self):
        if self._external_client is not None:
            yield self._external_client
            return
        with httpx.Client(base_url=self.cfg.webhook_base_url, timeout=self.cfg.request_timeout_sec) as c:
            yield c

    def _signed_headers(self, payload: bytes) -> dict[str, str]:
        ts, sig = sign_xianyu_payload(payload, timestamp=int(self.clock()), secret=self.cfg.bridge_secret)
        return {'X-Bridge-Timestamp': ts, 'X-Bridge-Signature': sig, 'Content-Type': 'application/json'}

    @staticmethod
    def build_guidance_text(notice: dict[str, Any]) -> str:
        oid = str(notice.get('platform_order_id', '')).strip()
        token_id = str(notice.get('token_id', '')).strip()
        stage = str(notice.get('stage', 'preview'))
        if stage == 'final':
            code = str(notice.get('pickup_code', '')).strip()
            rem = int(notice.get('downloads_remaining', 3))
            raw = f'感谢确认收货！订单 {oid} 原件已解锁，请保存上方交付凭证卡片，凭交付单号 {token_id} 与6位提取码 {code} 获取完整原件（48小时内限下载{rem}次）。'
        else:
            raw = f'您好，订单 {oid} 已制作完成，请查看上方带水印预览卡片核对效果。满意后请在订单页点击确认收货，系统将自动发送原件提取码（核验编号 {token_id}）。'
        return sanitize_xianyu_outbound_text(raw)

    def _push_inbound(self, client: Any, events: list[dict[str, Any]]) -> tuple[int, int]:
        pushed, deduped = 0, 0
        for ev in events:
            key = self.store.make_inbound_key(ev)
            if self.store.is_inbound_seen(key):
                deduped += 1
                continue
            raw_body = json.dumps(ev, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            resp = client.post('/webhooks/xianyu/event', content=raw_body, headers=self._signed_headers(raw_body))
            if resp.status_code != 200:
                raise RuntimeError(f'Webhook push failed ({resp.status_code}): {resp.text[:200]}')
            self.store.mark_inbound_seen(key, str(ev.get('event', '')), str(ev.get('order_no', '')), now=int(self.clock()))
            pushed += 1
        return pushed, deduped

    def _sync_outbound(self, client: Any) -> tuple[int, int, bool]:
        sent, deferred, tripped = 0, 0, False
        hdrs = self._signed_headers(b'GET:/webhooks/xianyu/pending-notices')
        resp = client.get('/webhooks/xianyu/pending-notices', headers=hdrs)
        if resp.status_code != 200:
            raise RuntimeError(f'Failed fetching pending notices: {resp.status_code}')
        notices = resp.json().get('notices', [])
        for notice in notices:
            oid = str(notice['order_id'])
            stage = str(notice['stage'])
            if self.store.is_notice_sent(oid, stage):
                continue
            guidance = self.build_guidance_text(notice)
            try:
                self.limiter.acquire(message_len=len(guidance))
            except RateLimitDeferred:
                deferred += 1
                continue
            card_path = f'/webhooks/xianyu/orders/{oid}/preview-card'
            card_hdrs = self._signed_headers(f'GET:{card_path}'.encode('utf-8'))
            card_resp = client.get(card_path, headers=card_hdrs)
            if card_resp.status_code != 200 or not card_resp.content.startswith(b'\x89PNG'):
                raise RuntimeError(f'Failed fetching preview card for {oid}: {card_resp.status_code}')
            try:
                self.transport.send_preview_card(buyer_nick=str(notice.get('buyer_nick', '')), order_no=str(notice['platform_order_id']), stage=stage, card_png=card_resp.content, guidance_text=guidance)
            except RiskSignalError as rse:
                self.breaker.trip(rse.reason)
                tripped = True
                break
            except Exception as exc:
                risk = detect_risk_signal(str(exc))
                if risk:
                    self.breaker.trip(risk)
                    tripped = True
                    break
                if self.breaker.record_error(str(exc)):
                    tripped = True
                    break
                continue
            self.store.mark_notice_sent(oid, stage, str(notice['platform_order_id']), now=int(self.clock()))
            self.breaker.record_success()
            sent += 1
        return sent, deferred, tripped

    def run_once(self) -> dict[str, Any]:
        is_open, reason = self.breaker.check_open()
        if is_open:
            return {'skipped_breaker': True, 'breaker_reason': reason, 'inbound_pushed': 0, 'inbound_deduped': 0, 'notices_sent': 0, 'notices_deferred': 0, 'breaker_tripped': False}
        try:
            inbound_events = self.transport.poll_events()
        except RiskSignalError as rse:
            self.breaker.trip(rse.reason)
            return {'skipped_breaker': False, 'breaker_reason': rse.reason, 'inbound_pushed': 0, 'inbound_deduped': 0, 'notices_sent': 0, 'notices_deferred': 0, 'breaker_tripped': True}
        except Exception as exc:
            risk = detect_risk_signal(str(exc))
            tripped = True if risk else self.breaker.record_error(str(exc))
            if risk:
                self.breaker.trip(risk)
            return {'skipped_breaker': False, 'breaker_reason': str(exc), 'inbound_pushed': 0, 'inbound_deduped': 0, 'notices_sent': 0, 'notices_deferred': 0, 'breaker_tripped': tripped}
        with self._client() as client:
            pushed, deduped = self._push_inbound(client, inbound_events)
            sent, deferred, tripped = self._sync_outbound(client)
        if not tripped:
            self.breaker.record_success()
        return {'skipped_breaker': False, 'breaker_reason': '', 'inbound_pushed': pushed, 'inbound_deduped': deduped, 'notices_sent': sent, 'notices_deferred': deferred, 'breaker_tripped': tripped}


def main() -> None:
    parser = argparse.ArgumentParser(description='Xianyu Local Bridge Runner')
    parser.add_argument('--once', action='store_true', help='Run a single poll+sync cycle')
    parser.add_argument('--reset-breaker', action='store_true', help='Reset anti-risk circuit breaker')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [xianyu-bridge] %(message)s')
    cfg = BridgeConfig()
    transport = JsonFolderTransport(RUNTIME_DIR / 'xianyu_inbox.jsonl', RUNTIME_DIR / 'xianyu_outbox')
    bridge = XianyuLocalBridge(cfg=cfg, transport=transport)
    if args.reset_breaker:
        bridge.breaker.reset()
        print('Circuit breaker reset.')
        return
    if args.once:
        print(json.dumps(bridge.run_once(), ensure_ascii=False))
        return
    while True:
        res = bridge.run_once()
        logger.info('cycle=%s', res)
        time.sleep(cfg.poll_interval_sec)


if __name__ == '__main__':
    main()

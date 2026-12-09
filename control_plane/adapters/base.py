import abc
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import httpx

from control_plane.config import DEFAULT_GATEWAY_URL, RUNTIME_DIR
from control_plane.db import get_conn, transition_state

WORKSPACES_ROOT = Path(os.environ.get("WORKSPACES_ROOT", str(RUNTIME_DIR / "workspaces"))).resolve()
GATEWAY_INTERNAL_URL = os.environ.get("GATEWAY_INTERNAL_URL", DEFAULT_GATEWAY_URL)
INTERNAL_API_SECRET = os.environ.get("INTERNAL_API_SECRET", "dev-internal-secret")

SKU_BUDGET_CENTS: dict[str, int] = {
    "doc_format_gbt": 150,
    "pdf_to_excel": 200,
    "script_custom_lite": 300,
}


class EventType(str, Enum):
    ORDER_PAID = "order_paid"
    ORDER_CONFIRMED = "order_confirmed"
    ORDER_REFUNDED = "order_refunded"
    BUYER_MESSAGE = "buyer_message"


@dataclass(frozen=True)
class NormalizedOrderEvent:
    platform: str
    platform_order_id: str
    event_id: str
    event_type: EventType
    sku_code: str = ""
    spec: dict[str, Any] = field(default_factory=dict)
    buyer_id: str = ""
    occurred_at: int = field(default_factory=lambda: int(time.time()))
    raw_payload: dict[str, Any] = field(default_factory=dict)
    input_files: dict[str, bytes] = field(default_factory=dict)


class ChannelAdapter(abc.ABC):
    platform: str

    @abc.abstractmethod
    def verify_and_parse(self, headers: dict[str, str], raw_body: bytes) -> list[NormalizedOrderEvent]:
        raise NotImplementedError

    @abc.abstractmethod
    async def send_buyer_notice(self, buyer_id: str, order_id: str, message: str) -> None:
        raise NotImplementedError


class OrderEventDispatcher:
    async def dispatch(self, events: list[NormalizedOrderEvent]) -> dict[str, Any]:
        stats: dict[str, Any] = {"accepted": 0, "ignored": 0, "order_ids": []}
        for ev in events:
            if ev.event_type == EventType.ORDER_PAID:
                oid = self._handle_order_paid(ev)
                if oid:
                    stats["accepted"] += 1
                    stats["order_ids"].append(oid)
                else:
                    stats["ignored"] += 1
            elif ev.event_type == EventType.ORDER_CONFIRMED:
                ok = await self._handle_order_confirmed(ev)
                stats["accepted" if ok else "ignored"] += 1
            elif ev.event_type == EventType.ORDER_REFUNDED:
                ok = await self._handle_order_refunded(ev)
                stats["accepted" if ok else "ignored"] += 1
            else:
                stats["accepted"] += 1
        return stats

    def _handle_order_paid(self, ev: NormalizedOrderEvent) -> str | None:
        if ev.sku_code not in SKU_BUDGET_CENTS:
            return None
        now = int(time.time())
        order_id = f"ord_{now}_{secrets.token_hex(4)}"
        max_cost = SKU_BUDGET_CENTS[ev.sku_code]
        spec_str = json.dumps(ev.spec, ensure_ascii=False)
        with get_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute("INSERT OR IGNORE INTO orders (order_id, platform, platform_order_id, sku_code, state, version, spec_json, max_cost_cents, spent_cost_cents, retry_count, lease_until, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?, 0, 0, 0, ?, ?)", (order_id, ev.platform, ev.platform_order_id, ev.sku_code, "QUEUED", spec_str, max_cost, now, now))
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    return None
                conn.execute("INSERT INTO order_events (order_id, from_state, to_state, actor, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?)", (order_id, "NONE", "QUEUED", f"adapter:{ev.platform}", json.dumps({"event_id": ev.event_id}), now))
                # Write spec.json and validated attachments BEFORE committing QUEUED so worker never races
                in_dir = (WORKSPACES_ROOT / order_id / "input").resolve()
                in_dir.mkdir(parents=True, exist_ok=True)
                (in_dir / "spec.json").write_text(spec_str, encoding="utf-8")
                for fname, raw_bytes in (ev.input_files or {}).items():
                    safe_name = Path(fname).name
                    if safe_name != fname or safe_name in ("", ".", "..", "spec.json"):
                        raise ValueError(f"Unsafe attachment filename: {fname}")
                    (in_dir / safe_name).write_bytes(raw_bytes)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return order_id

    async def _handle_order_confirmed(self, ev: NormalizedOrderEvent) -> bool:
        with get_conn() as conn:
            row = conn.execute("SELECT order_id, state, version FROM orders WHERE platform = ? AND platform_order_id = ?", (ev.platform, ev.platform_order_id)).fetchone()
            if not row or row["state"] != "PREVIEW_READY":
                return False
            updated = transition_state(conn, row["order_id"], "PREVIEW_READY", "UNLOCKED", row["version"], actor=f"adapter:{ev.platform}", payload={"event_id": ev.event_id})
            if not updated:
                return False
            order_id = row["order_id"]
        secret = os.environ.get('INTERNAL_API_SECRET', INTERNAL_API_SECRET)
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(f"{GATEWAY_INTERNAL_URL}/internal/orders/{order_id}/unlock", headers={"X-Internal-Secret": secret})
            resp.raise_for_status()
        return True

    async def _handle_order_refunded(self, ev: NormalizedOrderEvent) -> bool:
        with get_conn() as conn:
            row = conn.execute("SELECT order_id, state, version FROM orders WHERE platform = ? AND platform_order_id = ?", (ev.platform, ev.platform_order_id)).fetchone()
            if not row or row["state"] in ("REVOKED", "ARCHIVED"):
                return False
            transition_state(conn, row["order_id"], row["state"], "REVOKED", row["version"], actor=f"adapter:{ev.platform}", payload={"event_id": ev.event_id, "reason": "refund"})
            order_id = row["order_id"]
        secret = os.environ.get('INTERNAL_API_SECRET', INTERNAL_API_SECRET)
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(f"{GATEWAY_INTERNAL_URL}/internal/orders/{order_id}/revoke", headers={"X-Internal-Secret": secret})
            resp.raise_for_status()
        return True

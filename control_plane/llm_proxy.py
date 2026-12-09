import asyncio
import hashlib
import hmac
import math
import os
import time
from collections import defaultdict

import httpx
from fastapi import FastAPI, Header, HTTPException, Request

from control_plane.config import DEFAULT_UPSTREAM_URL
from control_plane.db import get_conn

app = FastAPI(title="Host LLM Budget Proxy")

PROXY_HMAC_SECRET = os.environ.get("PROXY_HMAC_SECRET", "dev-proxy-hmac-secret").encode("utf-8")
UPSTREAM_BASE_URL = os.environ.get("UPSTREAM_LLM_BASE_URL", DEFAULT_UPSTREAM_URL)
UPSTREAM_API_KEY = os.environ.get("UPSTREAM_LLM_API_KEY", "sk-dev-placeholder")

MODEL_PRICING_CENTS_PER_1M: dict[str, tuple[int, int]] = {
    "gpt-4o-mini": (15, 60),
    "deepseek-chat": (20, 80),
}
MAX_TOKENS_CAP = 4096
ORDER_LOCKS: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)


def mint_order_token(order_id: str, ttl_seconds: int = 240) -> str:
    exp = int(time.time()) + ttl_seconds
    msg = f"{order_id}:{exp}".encode("utf-8")
    sig = hmac.new(PROXY_HMAC_SECRET, msg, hashlib.sha256).hexdigest()
    return f"{order_id}:{exp}:{sig}"


def verify_order_token(auth_header: str) -> str:
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    raw = auth_header.removeprefix("Bearer ").strip()
    parts = raw.split(":")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Malformed order token")
    order_id, exp_str, sig = parts
    try:
        exp = int(exp_str)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid expiry") from exc
    if time.time() > exp:
        raise HTTPException(status_code=401, detail="Order token expired")
    expected = hmac.new(PROXY_HMAC_SECRET, f"{order_id}:{exp}".encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise HTTPException(status_code=401, detail="Invalid signature")
    return order_id


def estimate_cost_cents(model: str, prompt_tokens: int, completion_tokens: int) -> int:
    in_price, out_price = MODEL_PRICING_CENTS_PER_1M[model]
    cents = (prompt_tokens * in_price + completion_tokens * out_price) / 1_000_000
    return max(1, math.ceil(cents))


@app.get("/health")
def health():
    return {"ok": True, "service": "llm_proxy"}


@app.post("/v1/chat/completions")
async def proxy_chat_completions(request: Request, authorization: str = Header(default="")):
    order_id = verify_order_token(authorization)
    body = await request.json()
    model = str(body.get("model", ""))
    if model not in MODEL_PRICING_CENTS_PER_1M:
        raise HTTPException(status_code=403, detail=f"Model {model!r} not allowed")
    body["stream"] = False
    try:
        req_max = max(1, int(body.get("max_tokens", 2048)))
    except (TypeError, ValueError):
        req_max = 2048
    body["max_tokens"] = min(req_max, MAX_TOKENS_CAP)

    async with ORDER_LOCKS[order_id]:
        with get_conn() as conn:
            row = conn.execute("SELECT state, max_cost_cents, spent_cost_cents FROM orders WHERE order_id = ?", (order_id,)).fetchone()
            if not row or row["state"] != "RUNNING":
                raise HTTPException(status_code=403, detail="Order is not in RUNNING state")
            if row["spent_cost_cents"] >= row["max_cost_cents"]:
                raise HTTPException(status_code=402, detail="Order LLM budget exhausted")

        async with httpx.AsyncClient(timeout=60.0) as client:
            upstream_resp = await client.post(f"{UPSTREAM_BASE_URL}/chat/completions", headers={"Authorization": f"Bearer {UPSTREAM_API_KEY}", "Content-Type": "application/json"}, json=body)
        if upstream_resp.status_code != 200:
            raise HTTPException(status_code=502, detail="Upstream LLM error")
        data = upstream_resp.json()
        usage = data.get("usage") or {}
        cost = estimate_cost_cents(model, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0)))
        with get_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE orders SET spent_cost_cents = spent_cost_cents + ?, updated_at = ? WHERE order_id = ?", (cost, int(time.time()), order_id))
            updated = conn.execute("SELECT spent_cost_cents, max_cost_cents FROM orders WHERE order_id = ?", (order_id,)).fetchone()
            conn.execute("COMMIT")
        if updated["spent_cost_cents"] > updated["max_cost_cents"]:
            raise HTTPException(status_code=402, detail="Budget exceeded during call")
        return data

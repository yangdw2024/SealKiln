import base64
import hmac
import html
import json
import os
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, Form, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse

from control_plane.config import DEFAULT_GATEWAY_URL, RUNTIME_DIR
from control_plane.db import get_conn, transition_state

ADMIN_API_TOKEN = os.environ.get("ADMIN_API_TOKEN", "dev-admin-token")
ARTIFACTS_ROOT = Path(os.environ.get("ARTIFACTS_ROOT", str(RUNTIME_DIR / "artifacts"))).resolve()
WORKSPACES_ROOT = Path(os.environ.get("WORKSPACES_ROOT", str(RUNTIME_DIR / "workspaces"))).resolve()
GATEWAY_INTERNAL_URL = os.environ.get("GATEWAY_INTERNAL_URL", DEFAULT_GATEWAY_URL)
INTERNAL_API_SECRET = os.environ.get("INTERNAL_API_SECRET", "dev-internal-secret")

router = APIRouter(prefix="/admin", tags=["admin"])


def _extract_presented_secret(authorization: str, x_admin_token: str) -> str:
    if x_admin_token:
        return x_admin_token.strip()
    if authorization.startswith("Bearer "):
        return authorization.removeprefix("Bearer ").strip()
    if authorization.startswith("Basic "):
        b64 = authorization.removeprefix("Basic ").strip()
        try:
            decoded = base64.b64decode(b64).decode("utf-8")
        except Exception:
            return ""
        if ":" in decoded:
            _, pwd = decoded.split(":", 1)
            return pwd
    return ""


def require_admin(authorization: str = Header(default=""), x_admin_token: str = Header(default="")) -> None:
    expected = os.environ.get('ADMIN_API_TOKEN', ADMIN_API_TOKEN)
    presented = _extract_presented_secret(authorization, x_admin_token)
    if not expected or not presented or not hmac.compare_digest(presented, expected):
        raise HTTPException(status_code=401, detail="Admin authentication required", headers={"WWW-Authenticate": "Basic realm=admin"})


def _safe_preview_path(order_id: str, rel_path: str | None = None) -> Path:
    root = ARTIFACTS_ROOT.resolve()
    candidate = (root / rel_path).resolve() if rel_path else (root / order_id / 'preview_watermarked.png').resolve()
    if not candidate.is_relative_to(root) or not candidate.is_file():
        raise HTTPException(status_code=404, detail="Preview image not found")
    return candidate


def _load_handoff_code(order_id: str) -> str:
    ws_root = WORKSPACES_ROOT.resolve()
    p = (ws_root / order_id / 'handoff_delivery.json').resolve()
    if not p.is_relative_to(ws_root) or not p.is_file():
        return ""
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return str(data.get("pickup_code", ""))
    except Exception:
        return ""


def _wants_html(request: Request) -> bool:
    accept = request.headers.get("accept", "").lower()
    return "text/html" in accept and "application/json" not in accept


def _fetch_orders(state_filter: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    with get_conn() as conn:
        if state_filter:
            rows = conn.execute("SELECT * FROM orders WHERE state = ? ORDER BY created_at DESC", (state_filter,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM orders ORDER BY created_at DESC").fetchall()
        all_stats = conn.execute("SELECT state, COUNT(*) AS cnt, COALESCE(SUM(spent_cost_cents), 0) AS spent, COALESCE(SUM(max_cost_cents), 0) AS cap FROM orders GROUP BY state").fetchall()
        by_state = {r['state']: r['cnt'] for r in all_stats}
        total_orders = sum(by_state.values())
        total_spent = sum(r['spent'] for r in all_stats)
        total_cap = sum(r['cap'] for r in all_stats)
        items: list[dict[str, Any]] = []
        for r in rows:
            oid = r['order_id']
            tok = conn.execute("SELECT token_id, stage, preview_rel_path, downloads_remaining, revoked FROM delivery_tokens WHERE order_id = ? ORDER BY rowid DESC LIMIT 1", (oid,)).fetchone()
            ev = conn.execute("SELECT from_state, to_state, actor, payload_json, created_at FROM order_events WHERE order_id = ? ORDER BY id DESC LIMIT 1", (oid,)).fetchone()
            has_preview = False
            if tok and tok['preview_rel_path']:
                try:
                    _safe_preview_path(oid, tok['preview_rel_path'])
                    has_preview = True
                except HTTPException:
                    has_preview = False
            items.append({
                'order_id': oid,
                'platform': r['platform'],
                'platform_order_id': r['platform_order_id'],
                'sku_code': r['sku_code'],
                'state': r['state'],
                'version': r['version'],
                'spent_cost_cents': r['spent_cost_cents'],
                'max_cost_cents': r['max_cost_cents'],
                'retry_count': r['retry_count'],
                'created_at': r['created_at'],
                'updated_at': r['updated_at'],
                'token_id': tok['token_id'] if tok else None,
                'token_stage': tok['stage'] if tok else None,
                'downloads_remaining': tok['downloads_remaining'] if tok else None,
                'token_revoked': bool(tok['revoked']) if tok else False,
                'pickup_code': _load_handoff_code(oid),
                'has_preview': has_preview,
                'last_event': dict(ev) if ev else None,
            })
    summary = {'total_orders': total_orders, 'by_state': by_state, 'total_spent_cents': total_spent, 'total_max_cost_cents': total_cap}
    return items, summary


def _render_dashboard_html(items: list[dict[str, Any]], summary: dict[str, Any], active_state: str | None) -> str:
    esc = html.escape
    by_state = summary['by_state']
    states_nav = ['', 'QUEUED', 'RUNNING', 'PREVIEW_READY', 'UNLOCKED', 'ESCALATED', 'REVOKED']
    nav_links = []
    for st in states_nav:
        label = 'ALL' if not st else st
        href = '/admin' if not st else f'/admin?state={st}'
        style = 'font-weight:bold;text-decoration:underline;' if (active_state or '') == st else ''
        cnt = summary['total_orders'] if not st else by_state.get(st, 0)
        nav_links.append(f'<a href="{href}" style="margin-right:12px;{style}">{label} ({cnt})</a>')

    rows_html = []
    for it in items:
        oid = esc(it['order_id'])
        st = esc(it['state'])
        cost_txt = f'{it["spent_cost_cents"]} / {it["max_cost_cents"]} 分'
        token_txt = '-'
        if it['token_id']:
            code_part = f' | 取件码: <code>{esc(it["pickup_code"])}</code>' if it['pickup_code'] else ''
            token_txt = f'<code>{esc(it["token_id"])}</code> ({esc(str(it["token_stage"]))}, 余{it["downloads_remaining"]}次){code_part}'
        prev_cell = '-'
        if it['has_preview']:
            prev_cell = f'<a href="/admin/orders/{oid}/preview" target="_blank"><img src="/admin/orders/{oid}/preview" alt="preview" style="width:120px;border:1px solid #ccc;"></a>'
        err_txt = '-'
        if it['last_event'] and it['last_event'].get('payload_json'):
            err_txt = f'<small>{esc(str(it["last_event"]["payload_json"])[:140])}</small>'
        actions = []
        if it['state'] == 'PREVIEW_READY':
            actions.append(f'<form method="post" action="/admin/orders/{oid}/approve" style="display:inline;"><button type="submit">批准放行</button></form>')
        if it['state'] == 'ESCALATED':
            actions.append(f'<form method="post" action="/admin/orders/{oid}/retry" style="display:inline;"><input type="hidden" name="add_budget_cents" value="0"><button type="submit">重置重试</button></form>')
        if it['state'] not in ('REVOKED', 'ARCHIVED'):
            actions.append(f'<form method="post" action="/admin/orders/{oid}/revoke" style="display:inline;margin-left:4px;"><button type="submit">吊销退款</button></form>')
        rows_html.append(
            f'<tr><td><code>{oid}</code><br><small>{esc(it["platform"])}:{esc(it["platform_order_id"])}</small></td>'
            f'<td>{esc(it["sku_code"])}</td>'
            f'<td><strong>{st}</strong><br><small>retry={it["retry_count"]}</small></td>'
            f'<td>{cost_txt}</td>'
            f'<td>{prev_cell}</td>'
            f'<td>{token_txt}<br>{err_txt}</td>'
            f'<td>{"".join(actions) or "-"}</td></tr>'
        )

    body_rows = ''.join(rows_html) or '<tr><td colspan="7">暂无订单</td></tr>'
    nav_str = ''.join(nav_links)
    return (
        '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>店长审批控制台</title>'
        '<body style="font-family:sans-serif;max-width:1280px;margin:24px auto;padding:0 16px;">'
        '<h2>店长审批控制台（One-Order-One-Sandbox）</h2>'
        f'<p>总订单: <strong>{summary["total_orders"]}</strong> | 待放行: <strong>{by_state.get("PREVIEW_READY", 0)}</strong> | 异常待人工: <strong>{by_state.get("ESCALATED", 0)}</strong> | 累计推理成本: <strong>{summary["total_spent_cents"]} / {summary["total_max_cost_cents"]} 分</strong></p>'
        f'<nav style="margin:12px 0;">{nav_str}</nav>'
        '<table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;font-size:14px;">'
        '<thead><tr><th>订单号 / 渠道</th><th>SKU</th><th>状态</th><th>推理成本</th><th>水印预览</th><th>交付凭证 / 最新事件</th><th>操作</th></tr></thead>'
        f'<tbody>{body_rows}</tbody></table></body></html>'
    )


@router.get("", response_class=HTMLResponse)
def admin_dashboard(state: str | None = Query(default=None), _auth: None = Depends(require_admin)):
    items, summary = _fetch_orders(state_filter=state)
    return HTMLResponse(_render_dashboard_html(items, summary, state), headers={"Cache-Control": "no-store"})


@router.get("/api/orders")
def admin_list_orders(state: str | None = Query(default=None), _auth: None = Depends(require_admin)):
    items, summary = _fetch_orders(state_filter=state)
    return {"ok": True, "summary": summary, "orders": items}


@router.get("/orders/{order_id}/preview")
def admin_order_preview(order_id: str, _auth: None = Depends(require_admin)):
    with get_conn() as conn:
        tok = conn.execute("SELECT preview_rel_path FROM delivery_tokens WHERE order_id = ? ORDER BY rowid DESC LIMIT 1", (order_id,)).fetchone()
    rel = tok['preview_rel_path'] if tok else None
    path = _safe_preview_path(order_id, rel)
    return FileResponse(path, media_type="image/png", headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.post("/orders/{order_id}/approve")
async def admin_approve_order(order_id: str, request: Request, _auth: None = Depends(require_admin)):
    with get_conn() as conn:
        row = conn.execute("SELECT order_id, state, version FROM orders WHERE order_id = ?", (order_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Order not found")
    if row["state"] != "PREVIEW_READY":
        raise HTTPException(status_code=409, detail=f"Order state must be PREVIEW_READY, got {row['state']}")
    secret = os.environ.get('INTERNAL_API_SECRET', INTERNAL_API_SECRET)
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(f"{GATEWAY_INTERNAL_URL}/internal/orders/{order_id}/unlock", headers={"X-Internal-Secret": secret})
    if resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Delivery gateway unlock failed")
    with get_conn() as conn:
        ok = transition_state(conn, order_id, "PREVIEW_READY", "UNLOCKED", row["version"], actor="human:admin", payload={"action": "approve"})
    if not ok:
        raise HTTPException(status_code=409, detail="Order state changed concurrently")
    if _wants_html(request):
        return RedirectResponse(url="/admin", status_code=303)
    return {"ok": True, "order_id": order_id, "state": "UNLOCKED"}


@router.post("/orders/{order_id}/revoke")
async def admin_revoke_order(order_id: str, request: Request, reason: str = Form(default="admin_refund"), _auth: None = Depends(require_admin)):
    with get_conn() as conn:
        row = conn.execute("SELECT order_id, state, version FROM orders WHERE order_id = ?", (order_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Order not found")
    if row["state"] in ("REVOKED", "ARCHIVED"):
        raise HTTPException(status_code=409, detail=f"Order already finalized: {row['state']}")
    secret = os.environ.get('INTERNAL_API_SECRET', INTERNAL_API_SECRET)
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(f"{GATEWAY_INTERNAL_URL}/internal/orders/{order_id}/revoke", headers={"X-Internal-Secret": secret})
    if resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Delivery gateway revoke failed")
    with get_conn() as conn:
        ok = transition_state(conn, order_id, row["state"], "REVOKED", row["version"], actor="human:admin", payload={"action": "revoke", "reason": reason[:120]})
    if not ok:
        raise HTTPException(status_code=409, detail="Order state changed concurrently")
    if _wants_html(request):
        return RedirectResponse(url="/admin", status_code=303)
    return {"ok": True, "order_id": order_id, "state": "REVOKED"}


@router.post("/orders/{order_id}/retry")
def admin_retry_escalated(order_id: str, request: Request, add_budget_cents: int = Form(default=0), _auth: None = Depends(require_admin)):
    bonus = max(0, min(int(add_budget_cents), 1000))
    with get_conn() as conn:
        row = conn.execute("SELECT order_id, state, version, max_cost_cents FROM orders WHERE order_id = ?", (order_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Order not found")
        if row["state"] != "ESCALATED":
            raise HTTPException(status_code=409, detail=f"Only ESCALATED orders can be retried, got {row['state']}")
        new_cap = row['max_cost_cents'] + bonus
        ok = transition_state(conn, order_id, "ESCALATED", "QUEUED", row["version"], actor="human:admin", payload={"action": "retry", "add_budget_cents": bonus}, extra_updates={"retry_count": 0, "lease_until": 0, "max_cost_cents": new_cap})
    if not ok:
        raise HTTPException(status_code=409, detail="Order state changed concurrently")
    if _wants_html(request):
        return RedirectResponse(url="/admin", status_code=303)
    return {"ok": True, "order_id": order_id, "state": "QUEUED", "max_cost_cents": new_cap}

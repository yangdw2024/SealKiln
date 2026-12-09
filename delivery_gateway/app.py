import hashlib
import hmac
import os
import time
from pathlib import Path

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse

from control_plane.config import RUNTIME_DIR
from control_plane.db import get_conn

app = FastAPI(title="One-Time Secure Delivery Gateway")

ARTIFACTS_ROOT = Path(os.environ.get("ARTIFACTS_ROOT", str(RUNTIME_DIR / "artifacts"))).resolve()
PICKUP_CODE_SALT = os.environ.get("PICKUP_CODE_SALT", "dev-pickup-salt")
INTERNAL_API_SECRET = os.environ.get("INTERNAL_API_SECRET", "dev-internal-secret")


def safe_artifact_path(rel_path: str) -> Path:
    target = (ARTIFACTS_ROOT / rel_path).resolve()
    if not target.is_relative_to(ARTIFACTS_ROOT) or not target.is_file():
        raise HTTPException(status_code=404, detail="Artifact not found")
    return target


def verify_internal_secret(x_internal_secret: str) -> None:
    expected = os.environ.get('INTERNAL_API_SECRET', INTERNAL_API_SECRET)
    if not hmac.compare_digest(x_internal_secret, expected):
        raise HTTPException(status_code=403, detail="Forbidden")


@app.get("/health")
def health():
    return {"ok": True, "service": "delivery_gateway"}


@app.get("/d/{token_id}", response_class=HTMLResponse)
def delivery_landing_page(token_id: str):
    with get_conn() as conn:
        row = conn.execute("SELECT order_id, stage, downloads_remaining, expires_at, revoked FROM delivery_tokens WHERE token_id = ?", (token_id,)).fetchone()
    if not row or row["revoked"] or row["expires_at"] < int(time.time()):
        raise HTTPException(status_code=410, detail="Delivery link expired or revoked")
    if row["stage"] == "preview":
        block = "<p><strong>Status: Preview Locked</strong> - Confirm receipt to unlock final files.</p>"
    else:
        block = f"<p><strong>Status: Unlocked</strong> (remaining: {row['downloads_remaining']})</p><form method=post action=/d/{token_id}/download><input name=pickup_code placeholder=6-digit-code required maxlength=6><button type=submit>Download</button></form>"
    return f"<!doctype html><html><meta charset=utf-8><title>Order Delivery</title><body><h2>Order #{row['order_id']}</h2>{block}<hr><img src=/d/{token_id}/preview alt=Preview></body></html>"


@app.get("/d/{token_id}/preview")
def get_watermarked_preview(token_id: str):
    with get_conn() as conn:
        row = conn.execute("SELECT preview_rel_path, expires_at, revoked FROM delivery_tokens WHERE token_id = ?", (token_id,)).fetchone()
    if not row or row["revoked"] or row["expires_at"] < int(time.time()):
        raise HTTPException(status_code=410, detail="Preview expired")
    file_path = safe_artifact_path(row["preview_rel_path"])
    return FileResponse(file_path, media_type="image/png", headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@app.post("/d/{token_id}/download")
def download_final_artifact(token_id: str, request: Request, pickup_code: str = Form(...)):
    now = int(time.time())
    salt = os.environ.get('PICKUP_CODE_SALT', PICKUP_CODE_SALT)
    submitted_hash = hashlib.sha256(f"{salt}:{pickup_code.strip()}".encode("utf-8")).hexdigest()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT order_id, stage, pickup_code_hash, artifact_rel_path, artifact_sha256, downloads_remaining, expires_at, revoked FROM delivery_tokens WHERE token_id = ?", (token_id,)).fetchone()
        if not row or row["revoked"] or row["expires_at"] < now:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=410, detail="Link expired or revoked")
        if row["stage"] != "final":
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=423, detail="Order not confirmed yet")
        if not hmac.compare_digest(row["pickup_code_hash"], submitted_hash):
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=403, detail="Invalid pickup code")
        try:
            file_path = safe_artifact_path(row["artifact_rel_path"])
        except HTTPException:
            conn.execute("ROLLBACK")
            raise
        cur = conn.execute("UPDATE delivery_tokens SET downloads_remaining = downloads_remaining - 1 WHERE token_id = ? AND stage = ? AND revoked = 0 AND expires_at >= ? AND downloads_remaining > 0", (token_id, "final", now))
        if cur.rowcount != 1:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=410, detail="Download quota exhausted")
        file_size = file_path.stat().st_size
        client_ip = request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")
        conn.execute("INSERT INTO delivery_audit_logs (order_id, token_id, client_ip, user_agent, bytes_sent, artifact_sha256, downloaded_at) VALUES (?, ?, ?, ?, ?, ?, ?)", (row["order_id"], token_id, client_ip, request.headers.get("user-agent", "")[:256], file_size, row["artifact_sha256"], now))
        conn.execute("COMMIT")
    return FileResponse(file_path, filename=f"order_{row['order_id']}.zip", media_type="application/octet-stream", headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Artifact-SHA256": row["artifact_sha256"]})


@app.post("/internal/orders/{order_id}/unlock")
def internal_unlock_order(order_id: str, x_internal_secret: str = Header(default="")):
    verify_internal_secret(x_internal_secret)
    with get_conn() as conn:
        conn.execute("UPDATE delivery_tokens SET stage = ? WHERE order_id = ? AND revoked = 0", ("final", order_id))
    return {"status": "unlocked", "order_id": order_id}


@app.post("/internal/orders/{order_id}/revoke")
def internal_revoke_order(order_id: str, x_internal_secret: str = Header(default="")):
    verify_internal_secret(x_internal_secret)
    with get_conn() as conn:
        conn.execute("UPDATE delivery_tokens SET revoked = 1 WHERE order_id = ?", (order_id,))
    return {"status": "revoked", "order_id": order_id}

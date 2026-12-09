import hashlib
import json
import logging
import os
import secrets
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from control_plane.config import DEFAULT_HOST_PROXY_URL, PROJECT_ROOT, RUNTIME_DIR
from control_plane.db import get_conn, init_db, transition_state
from control_plane.llm_proxy import mint_order_token

logger = logging.getLogger("auto_order_factory.worker")

WORKSPACES_ROOT = Path(os.environ.get("WORKSPACES_ROOT", str(RUNTIME_DIR / "workspaces"))).resolve()
ARTIFACTS_ROOT = Path(os.environ.get("ARTIFACTS_ROOT", str(RUNTIME_DIR / "artifacts"))).resolve()
SANDBOX_BACKEND = os.environ.get("SANDBOX_BACKEND", "auto")
SANDBOX_IMAGE = os.environ.get("SANDBOX_IMAGE", "sandbox-runner:v1")
SANDBOX_NETWORK = os.environ.get("SANDBOX_NETWORK", "sandbox_internal")
HOST_PROXY_URL = os.environ.get("HOST_PROXY_URL", DEFAULT_HOST_PROXY_URL)
PICKUP_CODE_SALT = os.environ.get("PICKUP_CODE_SALT", "dev-pickup-salt")

MAX_DAILY_ORDERS = int(os.environ.get("MAX_DAILY_ORDERS", "15"))
LEASE_SECONDS = 240
SANDBOX_TIMEOUT_SECONDS = 150
MAX_RETRIES = 1

FORBIDDEN_LEAK_ENV_KEYS = ("PROXY_HMAC_SECRET", "UPSTREAM_LLM_API_KEY", "INTERNAL_API_SECRET", "PICKUP_CODE_SALT", "WEB_WEBHOOK_SECRET", "DOUDIAN_APP_SECRET", "XIANYU_BRIDGE_SECRET", "STRIPE_WEBHOOK_SECRET", "LEMONSQUEEZY_WEBHOOK_SECRET", "AFDIAN_API_TOKEN", "AFDIAN_WEBHOOK_TOKEN")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def docker_ready() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        p = subprocess.run(["docker", "image", "inspect", SANDBOX_IMAGE], capture_output=True, timeout=5)
        return p.returncode == 0
    except Exception:
        return False


def resolve_sandbox_backend() -> str:
    mode = SANDBOX_BACKEND.strip().lower()
    if mode in ("docker", "subprocess"):
        return mode
    return "docker" if docker_ready() else "subprocess"


def recover_expired_leases() -> None:
    now = int(time.time())
    with get_conn() as conn:
        stuck = conn.execute("SELECT order_id, version, retry_count FROM orders WHERE state = ? AND lease_until < ?", ("RUNNING", now)).fetchall()
        for row in stuck:
            target = "QUEUED" if row["retry_count"] < MAX_RETRIES else "ESCALATED"
            transition_state(conn, row["order_id"], "RUNNING", target, row["version"], payload={"reason": "lease_expired"}, extra_updates={"retry_count": row["retry_count"] + 1, "lease_until": 0})


def daily_order_limit_reached() -> bool:
    day_start = int(time.time()) - 86400
    with get_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) AS c FROM orders WHERE created_at >= ? AND state NOT IN (?, ?)", (day_start, "DRAFT", "EXPIRED")).fetchone()["c"]
        return cnt >= MAX_DAILY_ORDERS


def build_clean_subprocess_env(order_id: str, sku_code: str, in_dir: Path, out_dir: Path, order_token: str) -> dict[str, str]:
    clean: dict[str, str] = {}
    for k in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "LANG", "LC_ALL"):
        if k in os.environ:
            clean[k] = os.environ[k]
    clean.update({"PYTHONNOUSERSITE": "1", "PYTHONUTF8": "1", "PYTHONPATH": str(PROJECT_ROOT), "ORDER_ID": order_id, "SKU_CODE": sku_code, "SANDBOX_INPUT_DIR": str(in_dir), "SANDBOX_OUTPUT_DIR": str(out_dir), "OPENAI_BASE_URL": HOST_PROXY_URL, "OPENAI_API_KEY": order_token})
    return clean


def run_sandbox_container(order_id: str, sku_code: str) -> tuple[int, str]:
    ws_dir = WORKSPACES_ROOT / order_id
    in_dir = ws_dir / "input"
    out_dir = ws_dir / "output"
    in_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    order_token = mint_order_token(order_id, ttl_seconds=SANDBOX_TIMEOUT_SECONDS + 30)
    backend = resolve_sandbox_backend()
    if backend == "docker":
        try:
            os.chmod(in_dir, 0o755)
            for f in in_dir.iterdir():
                if f.is_file():
                    os.chmod(f, 0o644)
            os.chmod(out_dir, 0o777)
        except OSError:
            pass
        container_name = f"sandbox_{order_id}"
        cmd = ["docker", "run", "--rm", "--name", container_name, "--network", SANDBOX_NETWORK, "--read-only", "--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--pids-limit", "64", "--memory", "512m", "--memory-swap", "512m", "--cpus", "1.0", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "-v", f"{in_dir.resolve()}:/work/input:ro", "-v", f"{out_dir.resolve()}:/work/output:rw", "-e", f"ORDER_ID={order_id}", "-e", f"SKU_CODE={sku_code}", "-e", f"OPENAI_BASE_URL={HOST_PROXY_URL}", "-e", f"OPENAI_API_KEY={order_token}", SANDBOX_IMAGE]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=SANDBOX_TIMEOUT_SECONDS)
            return proc.returncode, (proc.stderr or proc.stdout)[-2000:]
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
            return 124, "sandbox_timeout"
    entrypoint = PROJECT_ROOT / "sandbox" / "entrypoint.py"
    env = build_clean_subprocess_env(order_id, sku_code, in_dir, out_dir, order_token)
    try:
        proc = subprocess.run([sys.executable, "-I", str(entrypoint)], cwd=str(ws_dir), env=env, capture_output=True, text=True, timeout=SANDBOX_TIMEOUT_SECONDS)
        return proc.returncode, (proc.stderr or proc.stdout)[-2000:]
    except subprocess.TimeoutExpired:
        return 124, "sandbox_timeout"


def run_hard_qa(order_id: str) -> tuple[bool, Path | None, str]:
    out_dir = WORKSPACES_ROOT / order_id / "output"
    final_file = out_dir / "deliverable.zip"
    if not final_file.exists():
        return False, None, "missing deliverable.zip"
    size = final_file.stat().st_size
    if size < 100 or size > 50 * 1024 * 1024:
        return False, None, f"invalid deliverable size: {size}"
    with final_file.open("rb") as f:
        if f.read(4) != bytes([80, 75, 3, 4]):
            return False, None, "invalid zip magic bytes"
    secret_values = [os.environ[k] for k in FORBIDDEN_LEAK_ENV_KEYS if os.environ.get(k) and len(os.environ[k]) >= 8]
    try:
        with zipfile.ZipFile(final_file, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                return False, None, f"corrupt zip member: {bad}"
            for info in zf.infolist():
                if info.filename.startswith("/") or ".." in Path(info.filename).parts:
                    return False, None, f"unsafe zip path: {info.filename}"
                if info.file_size <= 2 * 1024 * 1024:
                    raw = zf.read(info.filename)
                    for secret in secret_values:
                        if secret.encode("utf-8") in raw:
                            return False, None, "secret leak detected in deliverable"
    except zipfile.BadZipFile:
        return False, None, "bad zip archive"
    return True, final_file, "ok"


def issue_preview_token(order_id: str, artifact_src: Path) -> dict[str, str]:
    order_art_dir = ARTIFACTS_ROOT / order_id
    order_art_dir.mkdir(parents=True, exist_ok=True)
    final_dst = order_art_dir / "deliverable.zip"
    preview_src = WORKSPACES_ROOT / order_id / "output" / "preview_watermarked.png"
    preview_dst = order_art_dir / "preview_watermarked.png"
    shutil.copy2(artifact_src, final_dst)
    if preview_src.exists():
        shutil.copy2(preview_src, preview_dst)
    token_id = secrets.token_urlsafe(12)
    pickup_code = f"{secrets.randbelow(1_000_000):06d}"
    salt = os.environ.get("PICKUP_CODE_SALT", PICKUP_CODE_SALT)
    pickup_hash = hashlib.sha256(f"{salt}:{pickup_code}".encode("utf-8")).hexdigest()
    file_hash = sha256_file(final_dst)
    expires_at = int(time.time()) + 48 * 3600
    with get_conn() as conn:
        conn.execute("INSERT INTO delivery_tokens (token_id, order_id, stage, pickup_code_hash, preview_rel_path, artifact_rel_path, artifact_sha256, downloads_remaining, expires_at, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, 3, ?, 0)", (token_id, order_id, "preview", pickup_hash, f"{order_id}/preview_watermarked.png", f"{order_id}/deliverable.zip", file_hash, expires_at))
    return {"token_id": token_id, "pickup_code": pickup_code, "sha256": file_hash}


def process_one_order() -> dict | None:
    if daily_order_limit_reached():
        return None
    with get_conn() as conn:
        job = conn.execute("SELECT * FROM orders WHERE state = ? ORDER BY created_at ASC LIMIT 1", ("QUEUED",)).fetchone()
        if not job:
            return None
        order_id = job["order_id"]
        claimed = transition_state(conn, order_id, "QUEUED", "RUNNING", job["version"], extra_updates={"lease_until": int(time.time()) + LEASE_SECONDS})
        if not claimed:
            return None
        running_version = job["version"] + 1
    rc, log_tail = run_sandbox_container(order_id, job["sku_code"])
    with get_conn() as conn:
        if rc != 0:
            next_state = "QUEUED" if job["retry_count"] < MAX_RETRIES else "ESCALATED"
            transition_state(conn, order_id, "RUNNING", next_state, running_version, payload={"exit_code": rc, "log": log_tail}, extra_updates={"retry_count": job["retry_count"] + 1, "lease_until": 0})
            return {"order_id": order_id, "state": next_state, "error": log_tail}
        transition_state(conn, order_id, "RUNNING", "QA_CHECK", running_version, extra_updates={"lease_until": 0})
        qa_version = running_version + 1
    passed, artifact_path, reason = run_hard_qa(order_id)
    with get_conn() as conn:
        if not passed or not artifact_path:
            transition_state(conn, order_id, "QA_CHECK", "ESCALATED", qa_version, payload={"qa_error": reason})
            return {"order_id": order_id, "state": "ESCALATED", "error": reason}
        delivery_info = issue_preview_token(order_id, artifact_path)
        transition_state(conn, order_id, "QA_CHECK", "PREVIEW_READY", qa_version, payload={"token_id": delivery_info["token_id"]})
    handoff = WORKSPACES_ROOT / order_id / "handoff_delivery.json"
    handoff.write_text(json.dumps(delivery_info, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"order_id": order_id, "state": "PREVIEW_READY", **delivery_info}


def main_loop(poll_interval: float = 1.5) -> None:
    init_db()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [worker] %(message)s")
    logger.info("Worker started (backend=%s, max_daily_orders=%d)", resolve_sandbox_backend(), MAX_DAILY_ORDERS)
    while True:
        recover_expired_leases()
        res = process_one_order()
        if res:
            logger.info("Processed order %s -> %s", res["order_id"], res["state"])
        else:
            time.sleep(poll_interval)


if __name__ == "__main__":
    main_loop()

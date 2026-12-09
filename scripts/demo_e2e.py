import hashlib
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("PROXY_HMAC_SECRET", "demo-proxy-hmac-secret")
os.environ.setdefault("PICKUP_CODE_SALT", "demo-pickup-salt")
os.environ.setdefault("INTERNAL_API_SECRET", "demo-internal-secret")
os.environ.setdefault("WEB_WEBHOOK_SECRET", "demo-web-secret")

import httpx
import uvicorn

from control_plane import db as db_mod
from control_plane import worker as worker_mod
from control_plane.adapters import base as adapter_base
from control_plane.adapters.web_webhook import sign_web_webhook
from control_plane.webhook_server import app as webhook_app
from delivery_gateway import app as gateway_mod


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def start_uvicorn(app, port: int):
    cfg = uvicorn.Config(app, host='127.0.0.1', port=port, log_level='error')
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    base = 'http://127.0.0.1:' + str(port)
    for _ in range(80):
        try:
            httpx.get(base + '/health', timeout=0.5)
            return srv, th, base
        except Exception:
            time.sleep(0.05)
    raise RuntimeError('Server failed to start')


def main() -> None:
    with tempfile.TemporaryDirectory(prefix='order_factory_e2e_') as tmp:
        tmp_path = Path(tmp)
        db_mod.DB_PATH = tmp_path / 'factory.db'
        ws_dir = tmp_path / 'workspaces'
        art_dir = tmp_path / 'artifacts'
        worker_mod.WORKSPACES_ROOT = ws_dir
        worker_mod.ARTIFACTS_ROOT = art_dir
        adapter_base.WORKSPACES_ROOT = ws_dir
        gateway_mod.ARTIFACTS_ROOT = art_dir
        db_mod.init_db()

        gw_srv, gw_th, gw_url = start_uvicorn(gateway_mod.app, free_port())
        wh_srv, wh_th, wh_url = start_uvicorn(webhook_app, free_port())
        adapter_base.GATEWAY_INTERNAL_URL = gw_url
        try:
            order_no = 'DEMO-2026-0001'
            paid_body = json.dumps({
                "event": "paid",
                "order_no": order_no,
                "sku_code": "doc_format_gbt",
                "buyer_contact": "buyer_demo",
                "spec": {
                    "doc_title": "非稠环电子受体位置异构体文献规范排版",
                    "raw_references": [
                        "Zhang S, Li M, Wang K | Halogen positional isomerism in non-fused ring acceptors | Nature Energy | 2025 | 10(4) | 312-324",
                        {"authors": ["Chen Y", "Liu H", "Sun Q", "Zhou W"], "title": "Conformation locking via intramolecular non-covalent interactions", "journal": "Advanced Materials", "year": "2026", "volume": "38", "issue": "2", "pages": "2501122"},
                    ],
                },
            }, ensure_ascii=False).encode('utf-8')
            ts, sig = sign_web_webhook(paid_body)
            r_paid = httpx.post(wh_url + '/webhooks/web/order', content=paid_body, headers={'X-Webhook-Timestamp': ts, 'X-Webhook-Signature': sig, 'Content-Type': 'application/json'})
            assert r_paid.status_code == 200 and r_paid.json()['accepted'] == 1, r_paid.text
            print('[1/5] Signed ORDER_PAID accepted:', r_paid.json())

            res = worker_mod.process_one_order()
            assert res and res['state'] == 'PREVIEW_READY', res
            token_id = res['token_id']
            pickup_code = res['pickup_code']
            print(f'[2/5] Sandbox + Hard QA passed -> PREVIEW_READY (order={res["order_id"]}, token={token_id})')

            r_prev = httpx.get(f'{gw_url}/d/{token_id}/preview')
            assert r_prev.status_code == 200 and r_prev.content.startswith(b'\x89PNG')
            r_locked = httpx.post(f'{gw_url}/d/{token_id}/download', data={'pickup_code': pickup_code})
            assert r_locked.status_code == 423
            print(f'[3/5] Stage 1 verified: preview PNG={len(r_prev.content)} bytes, pre-confirm download blocked (423)')

            conf_body = json.dumps({'event': 'confirmed', 'order_no': order_no}).encode('utf-8')
            ts2, sig2 = sign_web_webhook(conf_body)
            r_conf = httpx.post(wh_url + '/webhooks/web/order', content=conf_body, headers={'X-Webhook-Timestamp': ts2, 'X-Webhook-Signature': sig2, 'Content-Type': 'application/json'})
            assert r_conf.status_code == 200 and r_conf.json()['accepted'] == 1, r_conf.text
            print('[4/5] Signed ORDER_CONFIRMED unlocked final deliverable')

            r_dl = httpx.post(f'{gw_url}/d/{token_id}/download', data={'pickup_code': pickup_code}, headers={'X-Real-IP': '198.51.100.8'})
            assert r_dl.status_code == 200
            dl_sha = hashlib.sha256(r_dl.content).hexdigest()
            assert dl_sha == res['sha256']
            with zipfile.ZipFile(io.BytesIO(r_dl.content)) as zf:
                names = sorted(zf.namelist())
                assert 'references_gbt7714.docx' in names and 'qa_report.json' in names
                txt = zf.read('references_gbt7714.txt').decode('utf-8')
            print(f'[5/5] Stage 2 download verified: sha256={dl_sha[:16]}..., zip_members={names}')
            print('--- Formatted GB/T 7714 Output ---')
            print(txt.strip())
        finally:
            gw_srv.should_exit = True
            wh_srv.should_exit = True
            gw_th.join(timeout=3)
            wh_th.join(timeout=3)


if __name__ == "__main__":
    main()

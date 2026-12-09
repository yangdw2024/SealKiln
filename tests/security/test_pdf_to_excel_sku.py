import hashlib
import io
import json
import os
import threading
import time
import zipfile

import httpx
import openpyxl
import pytest
import uvicorn
from fastapi.testclient import TestClient
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle

from control_plane import admin as admin_mod
from control_plane import db as db_mod
from control_plane import worker as worker_mod
from control_plane.adapters.web_webhook import sign_web_webhook
from control_plane.webhook_server import app as webhook_app
from delivery_gateway.app import app as gateway_app
from tests.security.conftest import get_free_port


def _build_sample_pdf_bytes() -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4)
    data = [
        ['SKU', 'Category', 'Revenue', 'Margin'],
        ['A-101', 'Photovoltaics', '$1,250.50', '28.5%'],
        ['B-202', 'Catalyst', '$980.00', '31.0%'],
        ['B-202', 'Catalyst', '$980.00', '31.0%'],
        ['C-303', 'Sensor', '-45.25', '12.0%'],
    ]
    table = Table(data, colWidths=[80, 120, 100, 80])
    table.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.75, colors.black), ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey)]))
    doc.build([table])
    return buf.getvalue()


@pytest.fixture()
def live_gateway_for_sku(isolated_env, monkeypatch):
    port = get_free_port()
    cfg = uvicorn.Config(gateway_app, host='127.0.0.1', port=port, log_level='error')
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    gw_url = 'http://127.0.0.1:' + str(port)
    for _ in range(80):
        try:
            httpx.get(f'{gw_url}/health', timeout=0.5)
            break
        except Exception:
            time.sleep(0.05)
    monkeypatch.setattr(admin_mod, 'GATEWAY_INTERNAL_URL', gw_url)
    yield gw_url
    srv.should_exit = True
    th.join(timeout=3)


def test_pdf_upload_intake_to_styled_excel_full_lifecycle(isolated_env, live_gateway_for_sku):
    wh = TestClient(webhook_app)
    # Verify intake HTML lists both SKUs
    page = wh.get('/intake')
    assert page.status_code == 200 and 'pdf_to_excel' in page.text and 'doc_format_gbt' in page.text

    pdf_bytes = _build_sample_pdf_bytes()
    resp = wh.post(
        '/intake/submit',
        data={'sku_code': 'pdf_to_excel', 'doc_title': 'Q4 财务PDF提取报表', 'buyer_contact': 'vip_buyer'},
        files={'upload_file': ('report_q4.pdf', pdf_bytes, 'application/pdf')},
    )
    assert resp.status_code == 200, resp.text
    payload = resp.json()
    assert payload['accepted'] == 1 and payload['sku_code'] == 'pdf_to_excel'
    order_id = payload['order_ids'][0]

    # Run worker sandbox + hard QA
    res = worker_mod.process_one_order()
    assert res and res['order_id'] == order_id and res['state'] == 'PREVIEW_READY', res

    # Admin approves and unlocks live gateway
    admin_headers = {'X-Admin-Token': os.environ['ADMIN_API_TOKEN']}
    assert wh.get(f'/admin/orders/{order_id}/preview', headers=admin_headers).content.startswith(b'\x89PNG')
    assert wh.post(f'/admin/orders/{order_id}/approve', headers=admin_headers).status_code == 200

    # Buyer downloads final deliverable zip and inspects Excel + CSV + QA
    with httpx.Client(base_url=live_gateway_for_sku) as gw:
        dl = gw.post(f'/d/{res["token_id"]}/download', data={'pickup_code': res['pickup_code']})
    assert dl.status_code == 200
    assert hashlib.sha256(dl.content).hexdigest() == res['sha256']

    with zipfile.ZipFile(io.BytesIO(dl.content)) as zf:
        assert set(zf.namelist()) == {'cleaned_data.xlsx', 'cleaned_data.csv', 'qa_report.json'}
        qa = json.loads(zf.read('qa_report.json').decode('utf-8'))
        assert qa['source_mode'] == 'pdf_table'
        assert qa['raw_row_count'] == 4 and qa['row_count'] == 3 and qa['duplicates_removed'] == 1
        csv_raw = zf.read('cleaned_data.csv')
        assert csv_raw.startswith(b'\xef\xbb\xbf')  # UTF-8-SIG BOM for Windows Excel
        wb = openpyxl.load_workbook(io.BytesIO(zf.read('cleaned_data.xlsx')))
        assert wb.sheetnames == ['Cleaned_Data', 'Summary_QA']
        ws = wb['Cleaned_Data']
        assert [ws.cell(1, c).value for c in range(1, 5)] == ['SKU', 'Category', 'Revenue', 'Margin']
        assert ws.cell(2, 3).value == pytest.approx(1250.50)
        assert ws.cell(2, 4).value == pytest.approx(0.285)
        assert ws.cell(4, 3).value == pytest.approx(-45.25)


def test_complex_text_cleaning_dedup_and_formula_injection_defense(isolated_env):
    wh = TestClient(webhook_app)
    messy_table = '\n'.join([
        'Item\tNote\tPrice\tDelta',
        'ItemA\u200b\t=CMD|\' /C calc\'!A0\t¥1,280.50\t-42.5',
        'ItemB\t+1+1\t¥640.00\t18.5%',
        'ItemB\t+1+1\t¥640.00\t18.5%',
        'ItemC\t@SUM(1+1)*cmd\t300\t-10',
    ])
    paid = json.dumps({'event': 'paid', 'order_no': 'WEB-XLS-RED-01', 'sku_code': 'pdf_to_excel', 'spec': {'doc_title': '红队公式注入清洗测试', 'raw_text': messy_table}}, ensure_ascii=False).encode('utf-8')
    ts, sig = sign_web_webhook(paid)
    r = wh.post('/webhooks/web/order', content=paid, headers={'X-Webhook-Timestamp': ts, 'X-Webhook-Signature': sig})
    assert r.status_code == 200 and r.json()['accepted'] == 1
    order_id = r.json()['order_ids'][0]

    res = worker_mod.process_one_order()
    assert res and res['order_id'] == order_id and res['state'] == 'PREVIEW_READY', res

    zip_path = isolated_env['artifacts_dir'] / order_id / 'deliverable.zip'
    with zipfile.ZipFile(zip_path, 'r') as zf:
        qa = json.loads(zf.read('qa_report.json').decode('utf-8'))
        assert qa['duplicates_removed'] == 1
        assert qa['row_count'] == 3
        assert qa['formulas_neutralized'] >= 3
        wb = openpyxl.load_workbook(io.BytesIO(zf.read('cleaned_data.xlsx')))
        ws = wb['Cleaned_Data']
        # Zero executable formula cells anywhere in workbook
        for row in ws.iter_rows():
            for cell in row:
                assert cell.data_type != 'f', f'Executable formula leaked in {cell.coordinate}: {cell.value}'
        # Zero-width char stripped from ItemA
        assert ws.cell(2, 1).value == 'ItemA'
        # Malicious strings escaped with leading apostrophe
        assert str(ws.cell(2, 2).value).startswith('\'=')
        assert str(ws.cell(3, 2).value).startswith('\'+')
        assert str(ws.cell(4, 2).value).startswith('\'@')
        # Legitimate negative numbers and currency parsed as real numbers
        assert ws.cell(2, 3).value == pytest.approx(1280.50)
        assert ws.cell(2, 4).value == pytest.approx(-42.5)
        assert ws.cell(3, 4).value == pytest.approx(0.185)


def test_douyin_sku_pdf_xls_push_executes_pdf_to_excel_recipe(isolated_env):
    wh = TestClient(webhook_app)
    ak = os.environ['DOUDIAN_APP_KEY']
    sec = os.environ['DOUDIAN_APP_SECRET']
    raw_csv = 'Product,Qty,Amount\nWidgetA,10,¥250.00\nWidgetB,5,¥125.00'
    paid_raw = json.dumps([{'tag': '101', 'msgId': 'dy-xls-1', 'data': json.dumps({'p_id': 'DY_XLS_99', 'out_sku_id': 'SKU_PDF_XLS_01', 'buyer_words': raw_csv})}]).encode('utf-8')
    sign = hashlib.md5(f'{ak}{paid_raw.decode()}{sec}'.encode('utf-8')).hexdigest()
    r = wh.post('/webhooks/douyin/push', content=paid_raw, headers={'app-id': ak, 'event-sign': sign})
    assert r.status_code == 200 and r.json()['code'] == 0
    res = worker_mod.process_one_order()
    assert res and res['state'] == 'PREVIEW_READY', res
    with zipfile.ZipFile(isolated_env['artifacts_dir'] / res['order_id'] / 'deliverable.zip', 'r') as zf:
        qa = json.loads(zf.read('qa_report.json').decode('utf-8'))
        assert qa['sku_code'] == 'pdf_to_excel' and qa['row_count'] == 2


def test_intake_upload_security_guardrails(isolated_env):
    wh = TestClient(webhook_app)
    # 1. Disallowed executable/html extension -> 400
    for bad_name in ('evil.exe', 'xss.html', 'archive.zip'):
        r = wh.post('/intake/submit', data={'sku_code': 'pdf_to_excel', 'doc_title': 'bad'}, files={'upload_file': (bad_name, b'MZ1234', 'application/octet-stream')})
        assert r.status_code == 400, bad_name
    # 2. Fake PDF without %PDF- magic header -> 400
    r_fake = wh.post('/intake/submit', data={'sku_code': 'pdf_to_excel', 'doc_title': 'fake'}, files={'upload_file': ('fake.pdf', b'<html>not a pdf</html>', 'application/pdf')})
    assert r_fake.status_code == 400
    # 3. Empty pdf_to_excel submission (no text, no file) -> 400
    r_empty = wh.post('/intake/submit', data={'sku_code': 'pdf_to_excel', 'doc_title': 'empty'})
    assert r_empty.status_code == 400
    # 4. Oversized file (>5MB) -> 413
    big_pdf = b'%PDF-1.4\n' + (b'A' * (5 * 1024 * 1024 + 64))
    r_big = wh.post('/intake/submit', data={'sku_code': 'pdf_to_excel', 'doc_title': 'big'}, files={'upload_file': ('huge.pdf', big_pdf, 'application/pdf')})
    assert r_big.status_code == 413

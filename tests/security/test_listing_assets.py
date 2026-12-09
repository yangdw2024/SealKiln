import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from PIL import Image

from bridges.xianyu_local_bridge import UnsafeOutboundContentError
from scripts import generate_listing_assets as gla

ROOT = Path(__file__).resolve().parent.parent.parent


def test_generate_listing_assets_runs_real_recipes_and_outputs_square_pngs(tmp_path: Path):
    out_dir = tmp_path / 'listing_out'
    res = gla.generate_all_listing_assets(out_dir)
    assert res['compliant_copy'] is True
    assert len(res['assets']) == 3
    manifest_path = Path(res['manifest_path'])
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))

    by_name = {a['file']: a for a in manifest['assets']}
    expected_files = ('01_gbt7714_hero_compare.png', '02_pdf_to_excel_hero_compare.png', '03_two_stage_delivery_flow.png')
    for fname in expected_files:
        assert fname in by_name
        fp = out_dir / fname
        raw = fp.read_bytes()
        assert raw.startswith(b'\x89PNG') and len(raw) > 20_000
        assert hashlib.sha256(raw).hexdigest() == by_name[fname]['sha256']
        with Image.open(fp) as im:
            assert im.size == (1200, 1200)

    # Verify real recipe QA metrics were computed dynamically (not hardcoded)
    gbt_qa = by_name['01_gbt7714_hero_compare.png']['qa']
    assert gbt_qa['standard'] == 'GB/T 7714-2015' and gbt_qa['entry_count'] == 3 and gbt_qa['all_numbered'] is True
    xls_qa = by_name['02_pdf_to_excel_hero_compare.png']['qa']
    assert xls_qa['sku_code'] == 'pdf_to_excel' and xls_qa['duplicates_removed'] == 1 and xls_qa['formulas_neutralized'] == 1
    assert xls_qa['sheets'] == ['Cleaned_Data', 'Summary_QA']


def test_generate_listing_assets_cli_and_copy_compliance_guard(tmp_path: Path):
    out_dir = tmp_path / 'cli_out'
    proc = subprocess.run([sys.executable, str(ROOT / 'scripts' / 'generate_listing_assets.py'), '--out-dir', str(out_dir), '--json'], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert len(data['assets']) == 3 and (out_dir / 'manifest.json').is_file()

    # Compliance guard must reject any accidental diversion keyword in listing copy
    with pytest.raises(UnsafeOutboundContentError):
        gla._check_all_copy(['请加微信领取百度网盘资料'])

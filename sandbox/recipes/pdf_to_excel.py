import csv
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from delivery_gateway.watermark import render_watermarked_preview

CTRL_RE = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\ufeff]')
NUM_RE = re.compile(r'^[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?%?$')
CURRENCY_PREFIX_RE = re.compile(r'^[¥￥$€£]\s*')
FORMULA_TRIGGERS = ('=', '+', '-', '@', '\t', '\r')


def clean_cell_text(val: Any) -> str:
    if val is None:
        return ''
    text = CTRL_RE.sub('', str(val))
    return re.sub(r'\s+', ' ', text).strip()


def parse_numeric_value(text: str) -> tuple[bool, int | float | str, str | None]:
    if not text:
        return False, '', None
    raw = text
    is_currency = False
    if CURRENCY_PREFIX_RE.match(raw):
        is_currency = True
        raw = CURRENCY_PREFIX_RE.sub('', raw)
    if not NUM_RE.match(raw):
        return False, text, None
    is_pct = raw.endswith('%')
    num_str = raw.rstrip('%').replace(',', '')
    try:
        val = float(num_str)
    except ValueError:
        return False, text, None
    if is_pct:
        return True, val / 100.0, '0.00%'
    if is_currency:
        return True, val, '#,##0.00'
    if '.' not in num_str and abs(val) <= 10**12:
        return True, int(val), '#,##0'
    return True, val, '#,##0.00'


def sanitize_excel_value(val: Any) -> tuple[Any, str | None, bool]:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        fmt = '#,##0' if isinstance(val, int) else '#,##0.00'
        return val, fmt, False
    text = clean_cell_text(val)
    if not text:
        return '', None, False
    is_num, parsed, num_fmt = parse_numeric_value(text)
    if is_num:
        return parsed, num_fmt, False
    if text[0] in FORMULA_TRIGGERS:
        return chr(39) + text, None, True
    return text, None, False


def _split_text_table(raw_text: str) -> list[list[str]]:
    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    if not lines:
        return []
    filtered = [ln for ln in lines if not re.match(r'^[|\s:-]+$', ln)]
    if not filtered:
        return []
    sample = filtered[0]
    rows: list[list[str]] = []
    if '|' in sample:
        for ln in filtered:
            parts = [clean_cell_text(p) for p in ln.strip('|').split('|')]
            if any(parts):
                rows.append(parts)
        return rows
    if '\t' in sample:
        for ln in filtered:
            parts = [clean_cell_text(p) for p in ln.split('\t')]
            if any(parts):
                rows.append(parts)
        return rows
    if ',' in sample or ';' in sample:
        delim = ',' if sample.count(',') >= sample.count(';') else ';'
        reader = csv.reader(io.StringIO('\n'.join(filtered)), delimiter=delim)
        for r in reader:
            parts = [clean_cell_text(p) for p in r]
            if any(parts):
                rows.append(parts)
        return rows
    for ln in filtered:
        parts = [clean_cell_text(p) for p in re.split(r'\s{2,}', ln)]
        if any(parts):
            rows.append(parts)
    return rows


def _extract_rows_from_pdf(pdf_path: Path) -> tuple[list[list[str]], str]:
    rows: list[list[str]] = []
    try:
        import pdfplumber
        with pdfplumber.open(str(pdf_path)) as pdf:
            for page in pdf.pages:
                tables = page.extract_tables() or []
                for tbl in tables:
                    for row in tbl:
                        cleaned = [clean_cell_text(c) for c in (row or [])]
                        if any(cleaned):
                            rows.append(cleaned)
            if rows:
                return rows, 'pdf_table'
            # Fallback to page text extraction if borderless table
            text_chunks = [p.extract_text() or '' for p in pdf.pages]
            parsed = _split_text_table('\n'.join(text_chunks))
            if parsed:
                return parsed, 'pdf_text'
    except Exception:
        pass
    try:
        from pypdf import PdfReader
        reader = PdfReader(str(pdf_path))
        text_chunks = [page.extract_text() or '' for page in reader.pages]
        parsed = _split_text_table('\n'.join(text_chunks))
        if parsed:
            return parsed, 'pypdf_text'
    except Exception:
        pass
    return [], 'pdf_empty'


def _load_source_rows(spec: dict[str, Any], in_dir: Path) -> tuple[list[list[Any]], str]:
    # 1. Uploaded PDF file inside sandbox input directory
    pdf_candidates = sorted(in_dir.glob('*.pdf'))
    if pdf_candidates:
        rows, mode = _extract_rows_from_pdf(pdf_candidates[0])
        if rows:
            return rows, mode
    # 2. Pre-structured rows in spec.json
    spec_rows = spec.get('rows')
    if isinstance(spec_rows, list) and spec_rows:
        if isinstance(spec_rows[0], dict):
            headers = list(dict.fromkeys(k for r in spec_rows if isinstance(r, dict) for k in r.keys()))
            table = [headers] + [[r.get(h, '') for h in headers] for r in spec_rows if isinstance(r, dict)]
            return table, 'spec_dicts'
        if isinstance(spec_rows[0], list):
            return [list(r) for r in spec_rows if isinstance(r, list)], 'spec_lists'
    # 3. Uploaded text / csv file inside input directory
    for name in ('source.csv', 'source.txt', 'table.csv', 'table.txt'):
        fp = in_dir / name
        if fp.is_file():
            parsed = _split_text_table(fp.read_text(encoding='utf-8', errors='replace'))
            if parsed:
                return parsed, f'file:{name}'
    # 4. Raw text in spec.json or Douyin buyer_words
    raw_text = str(spec.get('raw_text') or spec.get('buyer_words') or '').strip()
    if raw_text:
        parsed = _split_text_table(raw_text)
        if parsed:
            return parsed, 'spec_raw_text'
    # 5. Deterministic fallback sample
    return [['Item', 'Category', 'Amount', 'Rate'], ['Sample A', 'Default', '100.00', '10%']], 'fallback_sample'


def _normalize_table(raw_rows: list[list[Any]], deduplicate: bool = True) -> dict[str, Any]:
    if not raw_rows:
        raise ValueError('No tabular data found in input')
    max_cols = max(len(r) for r in raw_rows)
    padded = [list(r) + [''] * (max_cols - len(r)) for r in raw_rows]
    # Remove completely empty columns
    keep_cols = [c for c in range(max_cols) if any(clean_cell_text(r[c]) for r in padded)]
    if not keep_cols:
        raise ValueError('All extracted columns are empty')
    compact = [[r[c] for c in keep_cols] for r in padded]
    raw_headers = compact[0]
    headers: list[str] = []
    seen_h: dict[str, int] = {}
    formulas_neutralized = 0
    for i, h in enumerate(raw_headers):
        val, _, neut = sanitize_excel_value(h)
        if neut:
            formulas_neutralized += 1
        name = str(val).strip() or f'Column_{i + 1}'
        cnt = seen_h.get(name, 0)
        seen_h[name] = cnt + 1
        headers.append(name if cnt == 0 else f'{name}_{cnt + 1}')

    data_rows: list[list[Any]] = []
    fmt_rows: list[list[str | None]] = []
    seen_keys: set[tuple[str, ...]] = set()
    duplicates_removed = 0
    raw_data_count = max(0, len(compact) - 1)
    for r in compact[1:]:
        cleaned_vals: list[Any] = []
        cleaned_fmts: list[str | None] = []
        for cell in r:
            v, fmt, neut = sanitize_excel_value(cell)
            if neut:
                formulas_neutralized += 1
            cleaned_vals.append(v)
            cleaned_fmts.append(fmt)
        if not any(v != '' for v in cleaned_vals):
            continue
        row_key = tuple(str(v) for v in cleaned_vals)
        if deduplicate and row_key in seen_keys:
            duplicates_removed += 1
            continue
        seen_keys.add(row_key)
        data_rows.append(cleaned_vals)
        fmt_rows.append(cleaned_fmts)
    return {
        'headers': headers,
        'rows': data_rows,
        'formats': fmt_rows,
        'raw_row_count': raw_data_count,
        'duplicates_removed': duplicates_removed,
        'formulas_neutralized': formulas_neutralized,
    }


def run_pdf_to_excel(order_id: str, spec: dict[str, Any], in_dir: Path, out_dir: Path) -> None:
    doc_title = clean_cell_text(spec.get('doc_title', f'Structured Excel Report ({order_id})'))
    dedup = bool(spec.get('deduplicate', True))
    raw_rows, source_mode = _load_source_rows(spec, in_dir)
    norm = _normalize_table(raw_rows, deduplicate=dedup)
    headers: list[str] = norm['headers']
    rows: list[list[Any]] = norm['rows']
    formats: list[list[str | None]] = norm['formats']

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = 'Cleaned_Data'
    ws.freeze_panes = 'A2'

    header_fill = PatternFill(start_color='1F3864', end_color='1F3864', fill_type='solid')
    zebra_fill = PatternFill(start_color='F2F5FA', end_color='F2F5FA', fill_type='solid')
    header_font = Font(bold=True, color='FFFFFF', size=11)
    thin_side = Side(style='thin', color='D9E1F2')
    border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)

    for col_idx, h in enumerate(headers, start=1):
        cell = ws.cell(row=1, column=col_idx, value=h)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal='center', vertical='center')
        cell.border = border
    ws.row_dimensions[1].height = 24

    for r_idx, (row_vals, row_fmts) in enumerate(zip(rows, formats), start=2):
        for c_idx, (val, num_fmt) in enumerate(zip(row_vals, row_fmts), start=1):
            cell = ws.cell(row=r_idx, column=c_idx, value=val)
            cell.border = border
            if r_idx % 2 == 1:
                cell.fill = zebra_fill
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                cell.alignment = Alignment(horizontal='right', vertical='center')
                if num_fmt:
                    cell.number_format = num_fmt
            else:
                cell.alignment = Alignment(horizontal='left', vertical='center')

    if headers:
        last_col = get_column_letter(len(headers))
        ws.auto_filter.ref = f'A1:{last_col}{max(1, len(rows) + 1)}'
        for c_idx, h in enumerate(headers, start=1):
            max_len = max([len(str(h))] + [len(str(r[c_idx - 1])) for r in rows[:200]])
            ws.column_dimensions[get_column_letter(c_idx)].width = max(12, min(max_len + 4, 42))

    # Build Summary_QA sheet with per-column numeric analytics
    ws_sum = wb.create_sheet(title='Summary_QA')
    numeric_columns: list[str] = []
    meta_rows = [
        ['Metric', 'Value'],
        ['Order ID', order_id],
        ['Report Title', doc_title],
        ['Source Mode', source_mode],
        ['Raw Data Rows', norm['raw_row_count']],
        ['Cleaned Data Rows', len(rows)],
        ['Columns', len(headers)],
        ['Duplicates Removed', norm['duplicates_removed']],
        ['Formulas Neutralized', norm['formulas_neutralized']],
    ]
    for r_idx, mrow in enumerate(meta_rows, start=1):
        for c_idx, v in enumerate(mrow, start=1):
            c = ws_sum.cell(row=r_idx, column=c_idx, value=v)
            if r_idx == 1:
                c.fill = header_fill
                c.font = header_font

    stat_start = len(meta_rows) + 2
    stat_headers = ['Column', 'Non-Empty', 'Numeric Count', 'Min', 'Max', 'Sum', 'Average']
    for c_idx, sh in enumerate(stat_headers, start=1):
        c = ws_sum.cell(row=stat_start, column=c_idx, value=sh)
        c.fill = header_fill
        c.font = header_font
    for idx, h in enumerate(headers):
        col_vals = [r[idx] for r in rows]
        non_empty = sum(1 for v in col_vals if v != '')
        nums = [float(v) for v in col_vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
        if nums:
            numeric_columns.append(h)
            srow = [h, non_empty, len(nums), round(min(nums), 4), round(max(nums), 4), round(sum(nums), 4), round(sum(nums) / len(nums), 4)]
        else:
            srow = [h, non_empty, 0, '-', '-', '-', '-']
        for c_idx, v in enumerate(srow, start=1):
            ws_sum.cell(row=stat_start + 1 + idx, column=c_idx, value=v)
    for col_i in range(1, 8):
        ws_sum.column_dimensions[get_column_letter(col_i)].width = 18

    xlsx_path = out_dir / 'cleaned_data.xlsx'
    wb.save(str(xlsx_path))

    csv_path = out_dir / 'cleaned_data.csv'
    with csv_path.open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)

    qa_report = {
        'order_id': order_id,
        'sku_code': 'pdf_to_excel',
        'source_mode': source_mode,
        'raw_row_count': norm['raw_row_count'],
        'row_count': len(rows),
        'col_count': len(headers),
        'duplicates_removed': norm['duplicates_removed'],
        'formulas_neutralized': norm['formulas_neutralized'],
        'numeric_columns': numeric_columns,
        'sheets': wb.sheetnames,
    }
    report_path = out_dir / 'qa_report.json'
    report_path.write_text(json.dumps(qa_report, ensure_ascii=False, indent=2), encoding='utf-8')

    zip_path = out_dir / 'deliverable.zip'
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(xlsx_path, arcname=xlsx_path.name)
        zf.write(csv_path, arcname=csv_path.name)
        zf.write(report_path, arcname=report_path.name)

    preview_lines = [
        f'Source: {source_mode} | Rows: {len(rows)} | Cols: {len(headers)} | Dedup: {norm["duplicates_removed"]} | SafeGuard: {norm["formulas_neutralized"]}',
        ' | '.join(headers),
        '-' * 72,
    ] + [' | '.join(str(v) for v in r) for r in rows[:12]]
    render_watermarked_preview(title=doc_title, lines=preview_lines, order_id=order_id, output_path=out_dir / 'preview_watermarked.png')

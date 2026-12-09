import json
import re
import zipfile
from pathlib import Path
from typing import Any

from docx import Document
from docx.shared import Pt

from delivery_gateway.watermark import render_watermarked_preview


def _clean_text(text: str) -> str:
    # Strip invisible control characters that may smuggle prompt injections
    cleaned = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\ufeff]', '', str(text))
    return re.sub(r'\s+', ' ', cleaned).strip()


def format_gbt7714_entry(idx: int, item: str | dict[str, Any]) -> str:
    if isinstance(item, dict):
        authors_raw = item.get("authors", [])
        if isinstance(authors_raw, str):
            authors_list = [a.strip() for a in re.split(r'[,;，；]', authors_raw) if a.strip()]
        else:
            authors_list = [_clean_text(a) for a in authors_raw if _clean_text(a)]
        if len(authors_list) > 3:
            authors_str = ', '.join(authors_list[:3]) + ', et al'
        else:
            authors_str = ', '.join(authors_list) if authors_list else 'Anonymous'
        title = _clean_text(item.get("title", "Untitled")).rstrip('.')
        doc_type = _clean_text(item.get("type", "J")).upper() or "J"
        journal = _clean_text(item.get("journal", "Unknown Journal")).rstrip('.')
        year = _clean_text(item.get("year", "2026"))
        volume = _clean_text(item.get("volume", ""))
        issue = _clean_text(item.get("issue", ""))
        pages = _clean_text(item.get("pages", ""))
        vol_part = f'{volume}({issue})' if volume and issue else (volume or (f'({issue})' if issue else ''))
        tail = f'{year}, {vol_part}' if vol_part else year
        if pages:
            tail = f'{tail}: {pages}'
        return f'[{idx}] {authors_str}. {title}[{doc_type}]. {journal}, {tail}.'

    raw = _clean_text(item)
    raw = re.sub(r'^\[\d+\]\s*', '', raw)
    # Support pipe-delimited shorthand: Author | Title | Journal | Year | Vol(Issue) | Pages
    if '|' in raw:
        parts = [p.strip() for p in raw.split('|')]
        authors = parts[0] if len(parts) > 0 and parts[0] else 'Anonymous'
        title = parts[1].rstrip('.') if len(parts) > 1 and parts[1] else 'Untitled'
        journal = parts[2].rstrip('.') if len(parts) > 2 and parts[2] else 'Journal'
        year = parts[3] if len(parts) > 3 and parts[3] else '2026'
        vol = parts[4] if len(parts) > 4 else ''
        pages = parts[5] if len(parts) > 5 else ''
        tail = f'{year}, {vol}' if vol else year
        if pages:
            tail = f'{tail}: {pages}'
        return f'[{idx}] {authors}. {title}[J]. {journal}, {tail}.'
    if not re.search(r'\[[A-Z]{1,2}\]', raw):
        raw = raw.rstrip('.') + '[J].'
    if not raw.endswith('.'):
        raw += '.'
    return f'[{idx}] {raw}'


def run_doc_format_gbt(order_id: str, spec: dict[str, Any], in_dir: Path, out_dir: Path) -> None:
    doc_title = _clean_text(spec.get("doc_title", f"GB/T 7714 参考文献规范排版 ({order_id})"))
    raw_refs = list(spec.get("raw_references") or [])
    ref_file = in_dir / "references.txt"
    if not raw_refs and ref_file.is_file():
        raw_refs = [ln.strip() for ln in ref_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not raw_refs:
        buyer_words = _clean_text(spec.get("buyer_words", ""))
        if buyer_words:
            raw_refs = [buyer_words]
        else:
            raw_refs = ['Zhang S, Li M | Non-fused ring electron acceptors for organic solar cells | Nature Energy | 2025 | 10(4) | 312-324']

    formatted = [format_gbt7714_entry(i + 1, item) for i, item in enumerate(raw_refs)]

    doc = Document()
    doc.add_heading(doc_title, level=1)
    intro = doc.add_paragraph(f'Standard: GB/T 7714-2015 | Order ID: {order_id} | Entries: {len(formatted)}')
    intro.runs[0].font.size = Pt(10)
    doc.add_heading('References', level=2)
    for entry in formatted:
        p = doc.add_paragraph(entry)
        p.runs[0].font.size = Pt(10.5)

    docx_path = out_dir / "references_gbt7714.docx"
    doc.save(str(docx_path))

    txt_path = out_dir / "references_gbt7714.txt"
    txt_path.write_text('\n'.join(formatted) + '\n', encoding="utf-8")

    qa_report = {"order_id": order_id, "standard": "GB/T 7714-2015", "entry_count": len(formatted), "all_numbered": all(e.startswith(f'[{i+1}] ') for i, e in enumerate(formatted))}
    report_path = out_dir / "qa_report.json"
    report_path.write_text(json.dumps(qa_report, ensure_ascii=False, indent=2), encoding="utf-8")

    zip_path = out_dir / "deliverable.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(docx_path, arcname=docx_path.name)
        zf.write(txt_path, arcname=txt_path.name)
        zf.write(report_path, arcname=report_path.name)

    preview_path = out_dir / "preview_watermarked.png"
    render_watermarked_preview(title=doc_title, lines=formatted, order_id=order_id, output_path=preview_path)

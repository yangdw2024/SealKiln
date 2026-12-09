import argparse
import hashlib
import io
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

import openpyxl
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bridges.xianyu_local_bridge import assert_xianyu_compliant_text
from control_plane.config import RUNTIME_DIR
from delivery_gateway.watermark import render_delivery_voucher_card
from sandbox.recipes.doc_format_gbt import run_doc_format_gbt
from sandbox.recipes.pdf_to_excel import run_pdf_to_excel


def load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    bold_candidates = [
        'C:/Windows/Fonts/msyhbd.ttc',
        'C:/Windows/Fonts/Dengb.ttf',
        'C:/Windows/Fonts/simhei.ttf',
        '/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc',
        '/usr/share/fonts/truetype/noto/NotoSansCJK-Bold.ttc',
        '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
    ]
    reg_candidates = [
        'C:/Windows/Fonts/msyh.ttc',
        'C:/Windows/Fonts/Deng.ttf',
        'C:/Windows/Fonts/simhei.ttf',
        '/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc',
        '/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc',
        '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
    ]
    for fp in (bold_candidates + reg_candidates if bold else reg_candidates + bold_candidates):
        if Path(fp).is_file():
            try:
                return ImageFont.truetype(fp, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def wrap_text(draw: ImageDraw.ImageDraw, text: str, font: Any, max_width: int, max_lines: int = 3) -> list[str]:
    lines: list[str] = []
    cur = ''
    for ch in text:
        if ch == '\n':
            lines.append(cur)
            cur = ''
            if len(lines) >= max_lines:
                break
            continue
        trial = cur + ch
        if draw.textlength(trial, font=font) <= max_width:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = ch
            if len(lines) >= max_lines:
                break
    if cur and len(lines) < max_lines:
        lines.append(cur)
    if len(lines) == max_lines and len(''.join(lines)) < len(text.replace('\n', '')):
        last = lines[-1]
        while last and draw.textlength(last + '...', font=font) > max_width:
            last = last[:-1]
        lines[-1] = last + '...'
    return lines


def draw_pill(draw: ImageDraw.ImageDraw, xy: tuple[int, int], text: str, font: Any, bg: tuple[int, int, int], fg: tuple[int, int, int], pad_x: int = 16, pad_y: int = 8) -> int:
    x, y = xy
    tw = int(draw.textlength(text, font=font))
    bbox = draw.textbbox((0, 0), text, font=font)
    th = bbox[3] - bbox[1]
    box = (x, y, x + tw + pad_x * 2, y + th + pad_y * 2)
    draw.rounded_rectangle(box, radius=18, fill=bg)
    draw.text((x + pad_x, y + pad_y - bbox[1]), text, fill=fg, font=font)
    return box[2]


def paste_framed_image(canvas: Image.Image, img_source: Path | bytes, box: tuple[int, int, int, int], border_color: tuple[int, int, int] = (203, 213, 225)) -> None:
    x0, y0, x1, y1 = box
    draw = ImageDraw.Draw(canvas)
    draw.rounded_rectangle(box, radius=14, fill=(255, 255, 255), outline=border_color, width=2)
    pad = 8
    max_w, max_h = (x1 - x0 - pad * 2), (y1 - y0 - pad * 2)
    im = Image.open(io.BytesIO(img_source)) if isinstance(img_source, bytes) else Image.open(img_source)
    with im:
        rgb = im.convert('RGB')
        rgb.thumbnail((max_w, max_h), Image.Resampling.LANCZOS)
        ox = x0 + pad + (max_w - rgb.width) // 2
        oy = y0 + pad + (max_h - rgb.height) // 2
        canvas.paste(rgb, (ox, oy))


def _check_all_copy(texts: list[str]) -> None:
    for t in texts:
        assert_xianyu_compliant_text(t)


def build_gbt7714_hero(out_dir: Path) -> dict[str, Any]:
    raw_refs = [
        'Zhang S, Li M, Wang K | Halogen positional isomerism in non-fused ring acceptors | Nature Energy | 2025 | 10(4) | 312-324',
        {'authors': ['Chen Y', 'Liu H', 'Sun Q', 'Zhou W'], 'title': 'Conformation locking via intramolecular non-covalent interactions', 'journal': 'Advanced Materials', 'year': '2026', 'volume': '38', 'issue': '2', 'pages': '2501122'},
        'Wang L, Zhao J | Planar non-fused electron acceptors for high-efficiency OSCs | Energy Environ Sci | 2025 | 18(6) | 2104-2118',
    ]
    before_display = [
        'Zhang S, Li M, Wang K  Halogen positional isomerism in non-fused ring acceptors  Nature Energy 2025 10(4) 312-324',
        'Chen Y, Liu H, Sun Q, Zhou W. Conformation locking via intramolecular interactions, Adv Mater 2026, 38(2) 2501122',
        'Wang L, Zhao J  Planar non-fused electron acceptors for high-efficiency OSCs  Energy Environ Sci 2025 18(6)',
    ]
    with tempfile.TemporaryDirectory(prefix='asset_gbt_') as tmp:
        tmp_p = Path(tmp)
        in_dir, work_out = tmp_p / 'in', tmp_p / 'out'
        in_dir.mkdir()
        work_out.mkdir()
        spec = {'doc_title': '有机太阳能电池非稠环受体研究综述', 'raw_references': raw_refs}
        run_doc_format_gbt(order_id='DEMO_GBT_01', spec=spec, in_dir=in_dir, out_dir=work_out)
        formatted = [ln.strip() for ln in (work_out / 'references_gbt7714.txt').read_text(encoding='utf-8').splitlines() if ln.strip()]
        qa = json.loads((work_out / 'qa_report.json').read_text(encoding='utf-8'))
        preview_png_bytes = (work_out / 'preview_watermarked.png').read_bytes()

    copy_bank = [
        '国标规则引擎 · 仅做格式规范排版',
        'GB/T 7714 参考文献自动规范排版',
        '3分钟先看带水印预览图 · 满意确认收货自动解锁 Word 原件包',
        '处理前 · 杂乱手打文献（缺标识/标点混乱/作者未缩写）',
        '处理后 · GB/T 7714-2015 规范输出（真实配方实测结果）',
        '独立沙箱处理 · 到期自动销毁 · 先看图再收货',
    ]
    _check_all_copy(copy_bank)

    W, H = 1200, 1200
    canvas = Image.new('RGB', (W, H), (245, 247, 251))
    draw = ImageDraw.Draw(canvas)
    f_eyebrow = load_font(18, bold=True)
    f_h1 = load_font(44, bold=True)
    f_sub = load_font(22)
    f_card_t = load_font(22, bold=True)
    f_body = load_font(17)
    f_small = load_font(16)
    f_price = load_font(18, bold=True)

    # Top hero header
    draw.rectangle([(0, 0), (W, 196)], fill=(18, 34, 68))
    draw_pill(draw, (44, 24), copy_bank[0], f_eyebrow, bg=(37, 99, 235), fg=(255, 255, 255))
    draw.text((44, 72), copy_bank[1], fill=(255, 255, 255), font=f_h1)
    draw.text((44, 136), copy_bank[2], fill=(203, 213, 225), font=f_sub)

    # Split before / after comparison cards
    left_box = (40, 218, 574, 654)
    right_box = (626, 218, 1160, 654)
    draw.rounded_rectangle(left_box, radius=16, fill=(255, 248, 248), outline=(252, 165, 165), width=2)
    draw.rounded_rectangle((40, 218, 574, 272), radius=16, fill=(220, 38, 38))
    draw.rectangle([(40, 252), (574, 272)], fill=(220, 38, 38))
    draw.text((58, 231), '处理前 · 杂乱手打文献', fill=(255, 255, 255), font=f_card_t)

    y = 290
    for idx, raw_line in enumerate(before_display, start=1):
        wrapped = wrap_text(draw, f'({idx}) {raw_line}', f_body, max_width=494, max_lines=3)
        for wl in wrapped:
            draw.text((58, y), wl, fill=(100, 40, 40), font=f_body)
            y += 26
        y += 14
    draw_pill(draw, (58, 602), '缺[J]标识', f_small, bg=(254, 226, 226), fg=(153, 27, 27), pad_x=12, pad_y=6)
    draw_pill(draw, (176, 602), '作者超3人未缩写', f_small, bg=(254, 226, 226), fg=(153, 27, 27), pad_x=12, pad_y=6)
    draw_pill(draw, (356, 602), '编号标点不统一', f_small, bg=(254, 226, 226), fg=(153, 27, 27), pad_x=12, pad_y=6)

    # Center arrow badge
    draw.ellipse([(578, 412), (622, 456)], fill=(37, 99, 235))
    draw.text((591, 417), '->', fill=(255, 255, 255), font=f_card_t)

    draw.rounded_rectangle(right_box, radius=16, fill=(246, 254, 249), outline=(110, 231, 183), width=2)
    draw.rounded_rectangle((626, 218, 1160, 272), radius=16, fill=(5, 150, 105))
    draw.rectangle([(626, 252), (1160, 272)], fill=(5, 150, 105))
    draw.text((644, 231), '处理后 · GB/T 7714-2015 规范', fill=(255, 255, 255), font=f_card_t)

    y = 290
    for entry in formatted[:3]:
        wrapped = wrap_text(draw, entry, f_body, max_width=494, max_lines=3)
        for wl in wrapped:
            draw.text((644, y), wl, fill=(20, 60, 45), font=f_body)
            y += 26
        y += 14
    qa_badge = f'质检通过: {qa["entry_count"]}条连续编号 · 自动规范 et al'
    draw_pill(draw, (644, 602), qa_badge, f_small, bg=(209, 250, 229), fg=(6, 95, 70), pad_x=14, pad_y=6)

    # Lower real preview showcase + deliverables & pricing
    draw.rounded_rectangle((40, 676, 1160, 1080), radius=16, fill=(255, 255, 255), outline=(203, 213, 225), width=2)
    draw.text((62, 694), '真实系统渲染效果（下单约3分钟自动生成带水印核验图）', fill=(15, 23, 42), font=f_card_t)
    paste_framed_image(canvas, preview_png_bytes, (62, 736, 610, 1056), border_color=(147, 197, 253))

    rx = 638
    draw.text((rx, 742), '拍下即得三件套原件包', fill=(15, 23, 42), font=f_card_t)
    bullets = [
        '1. references_gbt7714.docx  规范排版 Word 可直接复制',
        '2. references_gbt7714.txt   纯文本清单跨软件无乱码',
        '3. qa_report.json           自动编号连续性质检报告',
        '4. 附带 1 次免费格式微调 · 先验图再确认收货',
    ]
    by = 786
    for b in bullets:
        draw.text((rx, by), b, fill=(51, 65, 85), font=f_body)
        by += 36
    draw.text((rx, 944), '透明阶梯定价（按文献条数）', fill=(15, 23, 42), font=f_card_t)
    x_end = draw_pill(draw, (rx, 986), '30条内 ¥19.9', f_price, bg=(239, 246, 255), fg=(30, 64, 175), pad_x=14, pad_y=10)
    x_end = draw_pill(draw, (x_end + 12, 986), '100条内 ¥39.9', f_price, bg=(254, 243, 199), fg=(146, 64, 14), pad_x=14, pad_y=10)
    draw_pill(draw, (x_end + 12, 986), '200条内 ¥69.9', f_price, bg=(236, 253, 245), fg=(6, 95, 70), pad_x=12, pad_y=10)

    # Bottom compliance trust bar
    draw.rounded_rectangle((40, 1102, 1160, 1164), radius=12, fill=(30, 41, 59))
    draw.text((64, 1120), '独立沙箱隔离处理 · 到期自动销毁护隐私 · 仅做格式规范整理（不含任何代写）', fill=(226, 232, 240), font=f_sub)

    out_path = out_dir / '01_gbt7714_hero_compare.png'
    canvas.save(out_path, format='PNG')
    return {'file': out_path.name, 'path': str(out_path.resolve()), 'size': [W, H], 'sha256': sha256_file(out_path), 'qa': qa, 'preview_bytes': preview_png_bytes}


def build_pdf_to_excel_hero(out_dir: Path) -> dict[str, Any]:
    raw_table = '\n'.join([
        'SKU\t品类\t销售额\t毛利率\t备注',
        'A-101\t光伏受体\t¥1,280.50\t28.5%\t主力样机',
        'B-202\t催化剂\t¥980.00\t31.0%\t复购批次',
        'B-202\t催化剂\t¥980.00\t31.0%\t复购批次',
        'C-303\t传感器\t¥640.00\t18.5%\t=CMD_TEST',
    ])
    with tempfile.TemporaryDirectory(prefix='asset_xls_') as tmp:
        tmp_p = Path(tmp)
        in_dir, work_out = tmp_p / 'in', tmp_p / 'out'
        in_dir.mkdir()
        work_out.mkdir()
        spec = {'doc_title': 'Q4 财务与科研数据清洗报表', 'raw_text': raw_table, 'deduplicate': True}
        run_pdf_to_excel(order_id='DEMO_XLS_01', spec=spec, in_dir=in_dir, out_dir=work_out)
        qa = json.loads((work_out / 'qa_report.json').read_text(encoding='utf-8'))
        preview_png_bytes = (work_out / 'preview_watermarked.png').read_bytes()
        wb = openpyxl.load_workbook(work_out / 'cleaned_data.xlsx')
        ws = wb['Cleaned_Data']
        cleaned_rows = [[ws.cell(r, c).value for c in range(1, ws.max_column + 1)] for r in range(1, min(ws.max_row + 1, 6))]

    copy_bank = [
        '自动化表格清洗引擎 · 财务与科研报表利器',
        '复杂 PDF / 文本表格清洗转双表 Excel',
        '自动去重 · 货币百分比还原真实数值 · 防公式风险 · 双工作表统计',
        '处理前 · 复制错位/含重复行/文本数值混杂',
        '处理后 · 双表专业 Excel（真实脚本产出）',
    ]
    _check_all_copy(copy_bank)

    W, H = 1200, 1200
    canvas = Image.new('RGB', (W, H), (244, 248, 249))
    draw = ImageDraw.Draw(canvas)
    f_eyebrow = load_font(18, bold=True)
    f_h1 = load_font(42, bold=True)
    f_sub = load_font(22)
    f_card_t = load_font(22, bold=True)
    f_body = load_font(17)
    f_tbl = load_font(15)
    f_tbl_b = load_font(15, bold=True)
    f_small = load_font(16)
    f_price = load_font(18, bold=True)

    # Top deep teal header
    draw.rectangle([(0, 0), (W, 196)], fill=(15, 58, 72))
    draw_pill(draw, (44, 24), copy_bank[0], f_eyebrow, bg=(13, 148, 136), fg=(255, 255, 255))
    draw.text((44, 72), copy_bank[1], fill=(255, 255, 255), font=f_h1)
    draw.text((44, 136), copy_bank[2], fill=(204, 251, 241), font=f_sub)

    # Left: raw messy table
    draw.rounded_rectangle((40, 218, 574, 654), radius=16, fill=(255, 248, 248), outline=(252, 165, 165), width=2)
    draw.rounded_rectangle((40, 218, 574, 272), radius=16, fill=(185, 28, 28))
    draw.rectangle([(40, 252), (574, 272)], fill=(185, 28, 28))
    draw.text((58, 231), '处理前 · 原始杂乱 PDF / 文本表', fill=(255, 255, 255), font=f_card_t)
    y = 294
    for idx, ln in enumerate(raw_table.splitlines()):
        txt = ln.replace('\t', '  |  ')
        color = (153, 27, 27) if idx in (3, 4) else (75, 45, 45)
        draw.text((56, y), txt[:44], fill=color, font=f_body)
        y += 52
    draw_pill(draw, (56, 602), '存在重复行', f_small, bg=(254, 226, 226), fg=(153, 27, 27), pad_x=12, pad_y=6)
    draw_pill(draw, (186, 602), '货币/比例无法求和', f_small, bg=(254, 226, 226), fg=(153, 27, 27), pad_x=12, pad_y=6)
    draw_pill(draw, (376, 602), '潜在公式风险', f_small, bg=(254, 226, 226), fg=(153, 27, 27), pad_x=12, pad_y=6)

    # Center arrow badge
    draw.ellipse([(578, 412), (622, 456)], fill=(13, 148, 136))
    draw.text((591, 417), '->', fill=(255, 255, 255), font=f_card_t)

    # Right: real cleaned_data.xlsx grid preview
    draw.rounded_rectangle((626, 218, 1160, 654), radius=16, fill=(246, 254, 252), outline=(94, 234, 212), width=2)
    draw.rounded_rectangle((626, 218, 1160, 272), radius=16, fill=(15, 118, 110))
    draw.rectangle([(626, 252), (1160, 272)], fill=(15, 118, 110))
    draw.text((644, 231), '处理后 · Cleaned_Data + Summary_QA 双表', fill=(255, 255, 255), font=f_card_t)

    col_w = [82, 102, 104, 88, 122]
    gx0, gy0 = 644, 294
    row_h = 46
    for r_i, r_vals in enumerate(cleaned_rows):
        cx = gx0
        bg = (31, 56, 100) if r_i == 0 else ((242, 245, 250) if r_i % 2 == 0 else (255, 255, 255))
        fg = (255, 255, 255) if r_i == 0 else (30, 41, 59)
        fnt = f_tbl_b if r_i == 0 else f_tbl
        for c_i, val in enumerate(r_vals[:5]):
            cw = col_w[c_i]
            draw.rectangle([(cx, gy0 + r_i * row_h), (cx + cw, gy0 + (r_i + 1) * row_h)], fill=bg, outline=(203, 213, 225))
            if r_i > 0 and c_i == 3 and isinstance(val, float):
                disp = f'{val * 100:.1f}%'
            elif r_i > 0 and c_i == 2 and isinstance(val, (int, float)):
                disp = f'{val:,.2f}'
            else:
                disp = str(val)[:10]
            draw.text((cx + 8, gy0 + r_i * row_h + 13), disp, fill=fg, font=fnt)
            cx += cw
    draw.text((644, 514), f'Summary_QA 自动统计数值列: {", ".join(qa["numeric_columns"])}', fill=(15, 118, 110), font=f_body)
    draw.text((644, 548), '含冻结首行 · 自动筛选 · 斑马纹 · 自动列宽与 Min/Max/Sum/Avg', fill=(51, 65, 85), font=f_small)
    qa_pill = f'已去重 {qa["duplicates_removed"]} 行 · 安全中和公式 {qa["formulas_neutralized"]} 处 · 净留 {qa["row_count"]} 行'
    draw_pill(draw, (644, 602), qa_pill, f_small, bg=(204, 251, 241), fg=(17, 94, 89), pad_x=14, pad_y=6)

    # Lower real preview showcase + deliverables & pricing
    draw.rounded_rectangle((40, 676, 1160, 1080), radius=16, fill=(255, 255, 255), outline=(203, 213, 225), width=2)
    draw.text((62, 694), '真实沙箱渲染效果（自动提取 PDF / 文本表格并生成水印核验图）', fill=(15, 23, 42), font=f_card_t)
    paste_framed_image(canvas, preview_png_bytes, (62, 736, 610, 1056), border_color=(94, 234, 212))

    rx = 638
    draw.text((rx, 742), '拍下即得三件套原件包', fill=(15, 23, 42), font=f_card_t)
    bullets = [
        '1. cleaned_data.xlsx   双工作表（清洗数据 + 统计汇总）',
        '2. cleaned_data.csv    UTF-8-SIG 编码 Excel 双击不乱码',
        '3. qa_report.json      去重行数与安全清洗核验报告',
        '4. 财务/实验数据全程离线沙箱运行 · 到期自动销毁',
    ]
    by = 786
    for b in bullets:
        draw.text((rx, by), b, fill=(51, 65, 85), font=f_body)
        by += 36
    draw.text((rx, 944), '透明阶梯定价（按页数/复杂度）', fill=(15, 23, 42), font=f_card_t)
    x_end = draw_pill(draw, (rx, 986), '10页内轻量档  ¥29.9', f_price, bg=(204, 251, 241), fg=(17, 94, 89), pad_x=16, pad_y=10)
    draw_pill(draw, (x_end + 14, 986), '50页内深度报表  ¥79.9', f_price, bg=(254, 243, 199), fg=(146, 64, 14), pad_x=16, pad_y=10)

    draw.rounded_rectangle((40, 1102, 1160, 1164), radius=12, fill=(15, 58, 72))
    draw.text((64, 1120), '一单一隔离沙箱 · 零公式注入风险 · 先验水印预览图满意再确认收货', fill=(204, 251, 241), font=f_sub)

    out_path = out_dir / '02_pdf_to_excel_hero_compare.png'
    canvas.save(out_path, format='PNG')
    return {'file': out_path.name, 'path': str(out_path.resolve()), 'size': [W, H], 'sha256': sha256_file(out_path), 'qa': qa}


def build_two_stage_delivery_flow(out_dir: Path, preview_png_bytes: bytes) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix='asset_flow_') as tmp:
        prev_path = Path(tmp) / 'preview_watermarked.png'
        prev_path.write_bytes(preview_png_bytes)
        stage1_card = render_delivery_voucher_card(
            platform_order_id='XY-2026-8801',
            order_id='ord_demo_001',
            sku_code='doc_format_gbt',
            stage='preview',
            token_id='tok_demo_9f2a',
            pickup_code='',
            preview_image_path=prev_path,
        )
        stage2_card = render_delivery_voucher_card(
            platform_order_id='XY-2026-8801',
            order_id='ord_demo_001',
            sku_code='doc_format_gbt',
            stage='final',
            token_id='tok_demo_9f2a',
            pickup_code='839204',
            preview_image_path=prev_path,
        )

    copy_bank = [
        '安全交易保障 · 零盲买风险',
        '安心两段式安全交付流程',
        '先看清晰带水印预览图核对效果 · 确认收货后自动解锁无水印原件包',
        '阶段一：预览核验（防盗锁保护）',
        '阶段二：确认收货（自动下发6位提取码）',
        '一单一隔离沙箱 · 到期自动销毁 · 全程平台内合规交易',
    ]
    _check_all_copy(copy_bank)

    W, H = 1200, 1200
    canvas = Image.new('RGB', (W, H), (246, 248, 252))
    draw = ImageDraw.Draw(canvas)
    f_eyebrow = load_font(18, bold=True)
    f_h1 = load_font(44, bold=True)
    f_sub = load_font(22)
    f_step_t = load_font(21, bold=True)
    f_step_b = load_font(16)
    f_card_t = load_font(21, bold=True)
    f_small = load_font(16)

    # Top header
    draw.rectangle([(0, 0), (W, 192)], fill=(30, 41, 59))
    draw_pill(draw, (44, 24), copy_bank[0], f_eyebrow, bg=(16, 185, 129), fg=(255, 255, 255))
    draw.text((44, 72), copy_bank[1], fill=(255, 255, 255), font=f_h1)
    draw.text((44, 134), copy_bank[2], fill=(203, 213, 225), font=f_sub)

    # 3-step horizontal progression
    steps = [
        ('STEP 1', '拍下发清单', '按每行一条发送文献或上传表格', (37, 99, 235)),
        ('STEP 2', '3分钟看水印预览', '自动发预览卡片核对格式与条数', (14, 116, 144)),
        ('STEP 3', '确认收货解锁原件', '自动下发6位提取码 · 48h限3次', (5, 150, 105)),
    ]
    sx = 40
    sw = 346
    for idx, (tag, title, desc, accent) in enumerate(steps):
        box = (sx, 214, sx + sw, 344)
        draw.rounded_rectangle(box, radius=14, fill=(255, 255, 255), outline=(203, 213, 225), width=2)
        draw_pill(draw, (sx + 18, 228), tag, f_small, bg=accent, fg=(255, 255, 255), pad_x=12, pad_y=4)
        draw.text((sx + 18, 268), title, fill=(15, 23, 42), font=f_step_t)
        draw.text((sx + 18, 304), desc, fill=(71, 85, 105), font=f_step_b)
        if idx < 2:
            ax = sx + sw + 10
            draw.text((ax, 264), '->', fill=(100, 116, 139), font=f_step_t)
        sx += sw + 41

    # Side-by-side REAL voucher card showcase
    draw.rounded_rectangle((40, 368, 576, 980), radius=16, fill=(239, 246, 255), outline=(147, 197, 253), width=2)
    draw.text((62, 386), '阶段一 · 预览核验卡（暂未解锁提取码）', fill=(30, 58, 138), font=f_card_t)
    paste_framed_image(canvas, stage1_card, (62, 428, 554, 882), border_color=(147, 197, 253))
    draw.text((62, 898), '• 下单后约 3 分钟自动回传带订单号水印的预览卡片', fill=(30, 64, 175), font=f_small)
    draw.text((62, 932), '• 买家先验排版效果与条数，不满意可直接沟通微调', fill=(30, 64, 175), font=f_small)

    draw.ellipse([(579, 650), (621, 692)], fill=(5, 150, 105))
    draw.text((591, 655), '->', fill=(255, 255, 255), font=f_card_t)

    draw.rounded_rectangle((624, 368, 1160, 980), radius=16, fill=(240, 253, 244), outline=(134, 239, 172), width=2)
    draw.text((646, 386), '阶段二 · 确权解锁卡（自动发放6位提取码）', fill=(22, 101, 52), font=f_card_t)
    paste_framed_image(canvas, stage2_card, (646, 428, 1138, 882), border_color=(134, 239, 172))
    draw.text((646, 898), '• 点击【确认收货】后自动解锁完整无水印原件包', fill=(20, 83, 45), font=f_small)
    draw.text((646, 932), '• 48小时内限下载3次（防误点），全程完整指纹校验', fill=(20, 83, 45), font=f_small)

    # Bottom 3 security pillars
    pillars = [
        ('一单一隔离沙箱', '独立容器处理，到期自动清理保护文档隐私'),
        ('完整指纹硬质检', '自动校验文件非空与完整性，杜绝错发损坏'),
        ('合规安心交易', '全程平台内沟通与交付，无外链无多余打扰'),
    ]
    px = 40
    pw = 358
    for title, desc in pillars:
        draw.rounded_rectangle((px, 1004, px + pw, 1162), radius=14, fill=(30, 41, 59))
        draw.text((px + 20, 1026), title, fill=(52, 211, 153), font=f_step_t)
        for i, wl in enumerate(wrap_text(draw, desc, f_small, max_width=pw - 40, max_lines=2)):
            draw.text((px + 20, 1070 + i * 28), wl, fill=(226, 232, 240), font=f_small)
        px += pw + 23

    out_path = out_dir / '03_two_stage_delivery_flow.png'
    canvas.save(out_path, format='PNG')
    return {'file': out_path.name, 'path': str(out_path.resolve()), 'size': [W, H], 'sha256': sha256_file(out_path)}


def generate_all_listing_assets(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    gbt = build_gbt7714_hero(out_dir)
    preview_bytes = gbt.pop('preview_bytes')
    xls = build_pdf_to_excel_hero(out_dir)
    flow = build_two_stage_delivery_flow(out_dir, preview_bytes)
    manifest = {'out_dir': str(out_dir.resolve()), 'compliant_copy': True, 'assets': [gbt, xls, flow]}
    manifest_path = out_dir / 'manifest.json'
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    manifest['manifest_path'] = str(manifest_path.resolve())
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Generate Xianyu/Douyin comparison hero images and 2-stage delivery explainer')
    parser.add_argument('--out-dir', type=Path, default=RUNTIME_DIR / 'listing_assets', help='Output directory for generated PNG assets')
    parser.add_argument('--json', action='store_true', dest='as_json')
    args = parser.parse_args(argv)
    res = generate_all_listing_assets(args.out_dir)
    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f'Generated {len(res["assets"])} listing assets in {res["out_dir"]}: ')
        for item in res['assets']:
            print(f'  - {item["file"]} ({item["size"][0]}x{item["size"][1]}, sha256={item["sha256"][:16]}...)')
        print(f'  - manifest: {res["manifest_path"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

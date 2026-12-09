from pathlib import Path
from PIL import Image, ImageDraw, ImageFont


def _load_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/simhei.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ]
    for fp in candidates:
        if Path(fp).is_file():
            try:
                return ImageFont.truetype(fp, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def render_watermarked_preview(title: str, lines: list[str], order_id: str, output_path: Path) -> Path:
    width, height = 960, 680
    base = Image.new("RGBA", (width, height), (250, 251, 253, 255))
    draw = ImageDraw.Draw(base)
    title_font = _load_font(22)
    body_font = _load_font(16)
    wm_font = _load_font(26)

    draw.rectangle([(0, 0), (width, 64)], fill=(24, 34, 56, 255))
    draw.text((28, 18), f"PREVIEW | {title[:42]}", fill=(255, 255, 255, 255), font=title_font)

    y = 92
    for idx, line in enumerate(lines[:14]):
        text = line if len(line) <= 78 else line[:75] + '...'
        draw.text((32, y), text, fill=(32, 38, 48, 255), font=body_font)
        y += 36
        if y > height - 80:
            break

    if len(lines) > 14:
        draw.text((32, height - 56), f"... and {len(lines) - 14} more lines unlocked after confirmation ...", fill=(110, 118, 130, 255), font=body_font)

    overlay = Image.new('RGBA', (width, height), (255, 255, 255, 0))
    wm_draw = ImageDraw.Draw(overlay)
    stamp = f"PREVIEW ONLY - ORDER {order_id}"
    for row_y in range(-100, height + 200, 150):
        for col_x in range(-120, width + 200, 420):
            wm_draw.text((col_x, row_y), stamp, fill=(210, 45, 45, 58), font=wm_font)
    rotated = overlay.rotate(24, expand=False)
    composed = Image.alpha_composite(base, rotated).convert('RGB')
    output_path.parent.mkdir(parents=True, exist_ok=True)
    composed.save(output_path, format="PNG")
    return output_path


def render_delivery_voucher_card(platform_order_id: str, order_id: str, sku_code: str, stage: str, token_id: str, pickup_code: str = '', preview_image_path: Path | None = None) -> bytes:
    import io
    width, height = 960, 780
    card = Image.new('RGB', (width, height), (247, 249, 252))
    draw = ImageDraw.Draw(card)
    title_font = _load_font(24)
    sub_font = _load_font(16)
    code_font = _load_font(20)
    is_final = (stage == 'final')
    header_color = (22, 101, 52) if is_final else (30, 58, 138)
    header_title = '原件已解锁 · 订单交付凭证' if is_final else '预览核验卡 · 确认收货后自动解锁原件'
    draw.rectangle([(0, 0), (width, 76)], fill=header_color)
    draw.text((28, 22), header_title, fill=(255, 255, 255), font=title_font)
    draw.text((28, 92), f'平台单号: {platform_order_id}   |   内部单号: {order_id}   |   服务: {sku_code}', fill=(55, 65, 81), font=sub_font)
    thumb_box = (28, 128, width - 28, 592)
    draw.rectangle(thumb_box, outline=(203, 213, 225), width=2, fill=(255, 255, 255))
    if preview_image_path and preview_image_path.is_file():
        with Image.open(preview_image_path) as im:
            im_rgb = im.convert('RGB')
            im_rgb.thumbnail((width - 72, 448))
            ox = 36 + ((width - 72) - im_rgb.width) // 2
            oy = 136 + (448 - im_rgb.height) // 2
            card.paste(im_rgb, (ox, oy))
    else:
        draw.text((340, 340), '[ 预览图生成中 ]', fill=(100, 116, 139), font=code_font)
    draw.rectangle([(28, 612), (width - 28, 752)], fill=(239, 246, 255) if not is_final else (240, 253, 244), outline=(147, 197, 253) if not is_final else (134, 239, 172), width=2)
    if is_final:
        draw.text((48, 632), f'交付单号: {token_id}    |    6位提取码: {pickup_code}', fill=(20, 83, 45), font=code_font)
        draw.text((48, 676), '请在48小时内凭以上凭证提取无水印原件（限下载3次，已启用防伪校验）。', fill=(55, 65, 81), font=sub_font)
        draw.text((48, 708), '提示：请勿在聊天中转发他人，下载记录与文件指纹自动留档保障售后。', fill=(100, 116, 139), font=sub_font)
    else:
        draw.text((48, 634), '步骤1：请核对上方带水印预览效果（原件暂处于防盗锁保护状态）。', fill=(30, 58, 138), font=code_font)
        draw.text((48, 680), '步骤2：核对满意后请在订单页点击【确认收货】，系统将自动下发6位提取码。', fill=(55, 65, 81), font=sub_font)
        draw.text((48, 712), f'当前核验编号: {token_id}（仅用于进度核对，未解锁下载）', fill=(100, 116, 139), font=sub_font)
    buf = io.BytesIO()
    card.save(buf, format='PNG')
    return buf.getvalue()

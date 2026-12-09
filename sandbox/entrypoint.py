import json
import os
import sys
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

from sandbox.recipes.doc_format_gbt import run_doc_format_gbt
from sandbox.recipes.pdf_to_excel import run_pdf_to_excel

RECIPE_REGISTRY = {
    "doc_format_gbt": run_doc_format_gbt,
    "pdf_to_excel": run_pdf_to_excel,
}


def main() -> int:
    order_id = os.environ.get("ORDER_ID", "unknown")
    sku_code = os.environ.get("SKU_CODE", "doc_format_gbt")
    in_dir = Path(os.environ.get("SANDBOX_INPUT_DIR", "/work/input"))
    out_dir = Path(os.environ.get("SANDBOX_OUTPUT_DIR", "/work/output"))
    out_dir.mkdir(parents=True, exist_ok=True)

    spec_path = in_dir / "spec.json"
    if not spec_path.is_file():
        print(f"Missing spec.json at {spec_path}", file=sys.stderr)
        return 2
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    recipe_fn = RECIPE_REGISTRY.get(sku_code)
    if recipe_fn is None:
        print(f"Unsupported SKU recipe: {sku_code}", file=sys.stderr)
        return 3
    recipe_fn(order_id=order_id, spec=spec, in_dir=in_dir, out_dir=out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

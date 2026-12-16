"""Render per-day confusion matrix SVGs from phase5_3_results.json and verify active_model.joblib SHA-256."""

import hashlib
import json
from pathlib import Path

P53_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = P53_DIR.parents[2]
MODEL_PATH = PROJECT_ROOT / "backend" / "trained_models" / "active_model.joblib"

model_sha = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest().upper()
print("active_model.joblib SHA-256:", model_sha)

res = json.loads((P53_DIR / "phase5_3_results.json").read_text(encoding="utf-8"))
plots_dir = P53_DIR / "plots"
plots_dir.mkdir(exist_ok=True)

for fold in res["folds"]:
    day = fold["held_out_day"]
    labels = fold["eval_matrix_labels"]
    cm = fold["confusion_matrix"]
    n = len(labels)
    cell = 34
    left = 180
    top = 150
    w = max(560, left + n * cell + 40)
    h = top + n * cell + 40
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<rect width="100%" height="100%" fill="#0f172a" rx="8"/>',
        f'<text x="20" y="28" fill="#f8fafc" font-family="Segoe UI, Arial" font-size="14" font-weight="600">Phase 5.3 LODO Confusion Matrix — Held-Out {day}</text>',
    ]
    max_val = max(max(row) for row in cm) or 1
    for j, col_lbl in enumerate(labels):
        cx = left + j * cell + cell / 2
        lines.append(
            f'<text x="{cx}" y="{top - 8}" fill="#94a3b8" font-family="Segoe UI, Arial" font-size="9" '
            f'text-anchor="start" transform="rotate(-45 {cx} {top - 8})">{col_lbl[:18]}</text>'
        )
    for i, row_lbl in enumerate(labels):
        y = top + i * cell
        lines.append(
            f'<text x="{left - 8}" y="{y + 21}" fill="#cbd5e1" font-family="Segoe UI, Arial" '
            f'font-size="10" text-anchor="end">{row_lbl[:22]}</text>'
        )
        for j, val in enumerate(cm[i]):
            x = left + j * cell
            alpha = 0.12 + 0.78 * (val / max_val) if val > 0 else 0.04
            fill = f"rgba(56, 189, 248, {alpha:.2f})" if i == j else f"rgba(248, 113, 113, {alpha:.2f})"
            lines.append(f'<rect x="{x}" y="{y}" width="{cell - 2}" height="{cell - 2}" fill="{fill}" rx="3"/>')
            txt_col = "#f8fafc" if val > 0 else "#475569"
            lbl_val = f"{val // 1000}k" if val >= 10000 else str(val)
            lines.append(
                f'<text x="{x + (cell - 2) / 2}" y="{y + 20}" fill="{txt_col}" '
                f'font-family="Consolas" font-size="9" text-anchor="middle">{lbl_val}</text>'
            )
    lines.append("</svg>")
    out_svg = plots_dir / f"phase5_3_cm_{day.lower()}.svg"
    out_svg.write_text("\n".join(lines), encoding="utf-8")
    print("Wrote:", out_svg.name)

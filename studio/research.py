"""Re-score labeled pilot rows and serve structured E2E / Ablation / Risk-Coverage benchmark suites."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

METHODS = {"raw": "partial", "jnorm": "jnorm_partial", "exact": "unshade"}

SUITES = {
    "pilot-ablation": {
        "title": "Ablation công bằng với Unshade (107 biến thể)",
        "file": "pilot/results/ablation_unshade.json",
    },
    "heldout-e2e": {
        "title": "End-to-End Scanner Benchmark — Held-out (30 JAR thật)",
        "file": "pilot/results/e2e_heldout_summary.json",
    },
    "real-e2e": {
        "title": "End-to-End Scanner Benchmark — Tập thực tế mở rộng (Zero-Oracle, Zero-Leakage)",
        "file": "pilot/results/e2e_real_summary.json",
    },
    "ondemand-scale": {
        "title": "On-Demand Automation Benchmark — 120 CVE Maven thật từ OSV",
        "file": "pilot/results/ondemand_scale_summary.json",
    },
}


def list_suites(root: Path) -> list[dict[str, Any]]:
    out = []
    for sid, meta in SUITES.items():
        path = root / meta["file"]
        out.append({"id": sid, "title": meta["title"], "available": path.is_file()})
    return out


def load_suite(root: Path, suite_id: str) -> dict[str, Any]:
    if suite_id not in SUITES:
        raise KeyError(suite_id)
    path = root / SUITES[suite_id]["file"]
    if not path.is_file():
        raise FileNotFoundError(str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    return {"id": suite_id, "title": SUITES[suite_id]["title"], "data": data}


def metrics(source, selectors):
    rows = list(csv.DictReader(source))
    labeled = [row for row in rows if row.get("library") != "snakeyaml" and
               (row.get("vulnerable_code_present_auto") or row.get("vulnerable_code_present")) in {"True", "False"}]
    methods = []
    for method in selectors:
        prefix = METHODS[method]
        tp = fp = fn = 0
        errors = []
        for row in labeled:
            predicted = row.get(prefix + "_flags_cve") == "True"
            actual = (row.get("vulnerable_code_present_auto") or row.get("vulnerable_code_present")) == "True"
            tp += predicted and actual
            fp += predicted and not actual
            fn += actual and not predicted
            if actual != predicted:
                errors.append({"library": row["library"], "variant": row["variant"], "truth_version": row["truth_version"],
                               "predicted_versions": row[prefix + "_versions"], "advisory_proxy": actual,
                               "predicted_advisory_match": predicted})
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
        exact = sum(row.get(prefix + "_exact_version") == "True" for row in rows)
        methods.append({
            "id": method, "precision": precision, "recall": recall, "f1": f1,
            "version_accuracy": exact / len(rows) if rows else None, "errors": errors,
        })
    return {"samples": len(rows), "scored": len(labeled), "methods": methods,
            "limitations": "Nhãn advisory dùng proxy hiện diện class; loại ca snakeyaml đang tranh chấp."
                           " Kết quả được chấm lại từ CSV pilot. Xem thêm tab Ablation & End-to-End Scanner."}

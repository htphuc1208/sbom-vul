"""Re-score labeled pilot rows and serve structured E2E / Ablation / Risk-Coverage benchmark suites."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

METHODS = {"raw": "partial", "jnorm": "jnorm_partial", "exact": "unshade"}

SUITES = {
    "census-v51": {
        "title": "Thực địa v5.1 (1.000 CVE · Debian · 246 Uber-JAR · 21 Docker Images)",
        "files": {
            "watchlist": "pilot/results/prod_watchlist_eval.json",
            "study1": "pilot/results/census_s1_ondemand_1000.json",
            "study2": "pilot/results/census_s2_debian_auto.json",
            "study3": "pilot/results/census_s3_maven_uberjars.json",
            "study4": "pilot/results/census_s4_docker_images.json",
        },
    },
    "vul4j-sota": {
        "title": "Đối đầu SOTA trên Vul4J Full (42 CVE × 4 điều kiện = 311 nhị phân)",
        "file": "pilot/results/census_s5_vul4j_full.json",
    },
    "blind-v5": {
        "title": "Frozen Blind Test — blind_v5 (17 JAR chưa thấy, 0% trùng SHA-256)",
        "file": "pilot/results/e2e_blind_v5_summary.json",
    },
    "real-e2e": {
        "title": "End-to-End Scanner Benchmark — Tập thực tế mở rộng (79 JAR)",
        "file": "pilot/results/e2e_real_summary.json",
    },
    "heldout-e2e": {
        "title": "End-to-End Scanner Benchmark — Held-out (30 JAR thật)",
        "file": "pilot/results/e2e_heldout_summary.json",
    },
    "ondemand-scale": {
        "title": "On-Demand Automation Benchmark — 120 CVE Maven thật từ OSV",
        "file": "pilot/results/ondemand_scale_summary.json",
    },
    "pilot-ablation": {
        "title": "Ablation công bằng với Unshade (107 biến thể)",
        "file": "pilot/results/ablation_unshade.json",
    },
}


def list_suites(root: Path) -> list[dict[str, Any]]:
    out = []
    for sid, meta in SUITES.items():
        if "files" in meta:
            avail = all((root / rel).is_file() for rel in meta["files"].values())
        else:
            avail = (root / meta["file"]).is_file()
        out.append({"id": sid, "title": meta["title"], "available": avail})
    return out


def load_suite(root: Path, suite_id: str) -> dict[str, Any]:
    if suite_id not in SUITES:
        raise KeyError(suite_id)
    meta = SUITES[suite_id]
    if "files" in meta:
        data: dict[str, Any] = {}
        for key, rel in meta["files"].items():
            path = root / rel
            if not path.is_file():
                raise FileNotFoundError(str(path))
            data[key] = json.loads(path.read_text(encoding="utf-8"))
        return {"id": suite_id, "title": meta["title"], "data": data}
    path = root / meta["file"]
    if not path.is_file():
        raise FileNotFoundError(str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    return {"id": suite_id, "title": meta["title"], "data": data}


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

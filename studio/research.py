"""Re-score labeled pilot rows with separate version and advisory outcomes."""

import csv

METHODS = {"raw": "partial", "jnorm": "jnorm_partial", "exact": "unshade"}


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
                           " Kết quả được chấm lại từ CSV pilot. Thời gian JVM và chi phí LLM chưa được ghi trong dataset."}

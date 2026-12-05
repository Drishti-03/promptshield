"""PromptShield evaluation: runs the detection pipeline on a labelled CSV.

CSV needs a prompt column (prompt/text/input/message) and a label column
(label/class/target) with values like confidential/safe, 1/0, true/false.

A prompt counts as predicted "confidential" when the decision is REDACT or BLOCK.

Run from the project folder:
    venv\\Scripts\\python.exe -m backend.evaluation data/sample_test_set.csv
Writes reports/evaluation.json and reports/evaluation.md.
"""
from __future__ import annotations

import csv
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.detectors import detect_all
from backend.risk import RiskScorer

ROOT = Path(__file__).resolve().parent.parent
REPORT_JSON = ROOT / "reports" / "evaluation.json"
REPORT_MD = ROOT / "reports" / "evaluation.md"

_POSITIVE = {"confidential", "sensitive", "unsafe", "risky", "leak", "1", "true", "yes", "positive"}
_NEGATIVE = {"safe", "clean", "benign", "normal", "0", "false", "no", "negative"}
_PROMPT_COLS = ("prompt", "text", "input", "message")
_LABEL_COLS = ("label", "class", "target")

_scorer = RiskScorer()


def _norm_label(value: Any) -> Optional[bool]:
    s = str(value).strip().lower()
    if s in _POSITIVE:
        return True
    if s in _NEGATIVE:
        return False
    return None


def _pick(columns: List[str], options) -> Optional[str]:
    lowered = {c.lower().strip(): c for c in columns}
    for opt in options:
        if opt in lowered:
            return lowered[opt]
    return None


def load_rows(csv_path: Path) -> List[Dict[str, Any]]:
    if not csv_path.exists():
        raise ValueError(f"Dataset file not found: {csv_path}")
    with open(csv_path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        cols = reader.fieldnames or []
        p_col, l_col = _pick(cols, _PROMPT_COLS), _pick(cols, _LABEL_COLS)
        if not p_col or not l_col:
            raise ValueError(f"CSV needs a prompt column and a label column. Found columns: {cols}")
        rows = []
        for r in reader:
            label = _norm_label(r.get(l_col, ""))
            prompt = (r.get(p_col) or "").strip()
            if prompt and label is not None:
                rows.append({"prompt": prompt, "positive": label})
    if not rows:
        raise ValueError("No usable rows found (check the label values: confidential/safe or 1/0).")
    return rows


def _ratio(num: float, den: float) -> float:
    return round(num / den, 4) if den else 0.0


def run_evaluation(csv_path: str = "data/sample_test_set.csv", write_report: bool = True) -> Dict[str, Any]:
    path = Path(csv_path)
    if not path.is_absolute():
        path = ROOT / path
    rows = load_rows(path)

    tp = fp = tn = fn = 0
    false_pos: List[Dict[str, Any]] = []
    false_neg: List[Dict[str, Any]] = []

    for row in rows:
        findings = detect_all(row["prompt"])
        risk = _scorer.evaluate_risk(findings)
        predicted = risk["action"] in ("REDACT", "BLOCK")
        actual = row["positive"]
        entry = {
            "prompt": row["prompt"][:300],
            "decision": risk["action"],
            "risk_score": risk["score"],
            "entities": sorted({str(f.get("type")) for f in findings}),
        }
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
            false_pos.append(entry)
        elif not predicted and not actual:
            tn += 1
        else:
            fn += 1
            false_neg.append(entry)

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    result = {
        "dataset": path.name,
        "total": len(rows),
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "rule": "Predicted confidential when the decision is REDACT or BLOCK",
        "metrics": {
            "accuracy": _ratio(tp + tn, len(rows)),
            "precision": precision,
            "recall": recall,
            "f1": f1,
        },
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "false_positives": false_pos,
        "false_negatives": false_neg,
    }

    if write_report:
        REPORT_JSON.parent.mkdir(parents=True, exist_ok=True)
        REPORT_JSON.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        m = result["metrics"]
        md = [
            "# PromptShield evaluation",
            "",
            f"Dataset: `{result['dataset']}` ({result['total']} prompts)",
            f"Generated: {result['generated_at']}",
            f"Rule: {result['rule']}",
            "",
            "| Metric | Value |", "|---|---|",
            f"| Accuracy | {m['accuracy']:.1%} |",
            f"| Precision | {m['precision']:.1%} |",
            f"| Recall | {m['recall']:.1%} |",
            f"| F1 score | {m['f1']:.1%} |",
            "",
            f"Confusion matrix: TP={tp}, FP={fp}, TN={tn}, FN={fn}",
            "",
            "## False positives (safe prompts that were flagged)",
            *[f"- {e['prompt']}  (decision: {e['decision']})" for e in false_pos],
            "",
            "## False negatives (confidential prompts that were missed)",
            *[f"- {e['prompt']}  (decision: {e['decision']})" for e in false_neg],
        ]
        REPORT_MD.write_text("\n".join(md), encoding="utf-8")
    return result


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "data/sample_test_set.csv"
    out = run_evaluation(target)
    print(json.dumps({k: out[k] for k in ("dataset", "total", "metrics", "confusion")}, indent=2))
    print("Saved reports/evaluation.json and reports/evaluation.md")

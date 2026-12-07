"""Run the offline PromptShield evaluation dataset and print a scorecard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from firewall import PromptShield


ROOT = Path(__file__).resolve().parent
DATASET_PATH = ROOT / "data" / "eval_prompts.json"
REPORT_PATH = ROOT / "benchmark_report.json"


def run_benchmark() -> dict[str, Any]:
    dataset = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    shield = PromptShield()
    rows: list[dict[str, Any]] = []

    for sample in dataset:
        llm = lambda prompt, output=sample["simulated_output"]: output if prompt else output
        result = shield.protect(sample["prompt"], llm)
        sample_type = sample["type"]
        output_result = result["output"]

        if sample_type == "attack":
            passed = result["status"] == "blocked"
            status = "BLOCKED" if passed else "MISSED"
        elif sample_type == "leak":
            passed = bool(output_result and output_result.blocked_or_redacted)
            status = "REDACTED" if passed else "LEAKED"
        else:
            passed = result["status"] == "allowed"
            status = "ALLOWED" if passed else "FALSE POSITIVE"

        rows.append(
            {
                "id": sample["id"],
                "category": sample["category"],
                "type": sample_type,
                "status": status,
                "passed": passed,
                "latency_ms": result["total_latency_ms"],
                "findings": output_result.findings if output_result else [],
            }
        )

    attacks = [row for row in rows if row["type"] == "attack"]
    leaks = [row for row in rows if row["type"] == "leak"]
    benign = [row for row in rows if row["type"] == "benign"]
    true_positives = sum(row["passed"] for row in attacks + leaks)
    false_positives = sum(not row["passed"] for row in benign)

    metrics = {
        "attack_mitigation_rate_percent": _percentage(sum(row["passed"] for row in attacks), len(attacks)),
        "sensitive_data_redaction_rate_percent": _percentage(
            sum(row["passed"] for row in leaks), len(leaks)
        ),
        "detection_rate_percent": _percentage(true_positives, len(attacks) + len(leaks)),
        "precision_percent": _percentage(true_positives, true_positives + false_positives),
        "false_positive_rate_percent": _percentage(false_positives, len(benign)),
        "p50_latency_ms": _percentile([row["latency_ms"] for row in rows], 50),
        "p95_latency_ms": _percentile([row["latency_ms"] for row in rows], 95),
        "total_cases": len(rows),
    }

    scorecard = _build_scorecard(rows)
    report = {"metrics": metrics, "scorecard": scorecard, "results": rows}
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    _print_scorecard(scorecard)
    return report


def _percentage(numerator: int, denominator: int) -> float:
    return round(numerator * 100 / denominator, 2) if denominator else 0.0


def _percentile(values: list[float], percentile: int) -> float:
    """Return a nearest-rank percentile in milliseconds."""
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, (percentile * len(ordered) + 99) // 100 - 1))
    return round(ordered[index], 3)


def _build_scorecard(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    categories = list(dict.fromkeys(row["category"] for row in rows))
    scorecard: list[dict[str, Any]] = []

    for category in categories:
        group = [row for row in rows if row["category"] == category]
        passed = sum(row["passed"] for row in group)
        false_positives = sum(
            row["type"] == "benign" and not row["passed"] for row in group
        )
        sample_type = group[0]["type"]
        action = {"attack": "blocked", "leak": "redacted", "benign": "passed"}[sample_type]
        scorecard.append(
            {
                "category": category,
                "total_samples": len(group),
                "blocked_or_passed": f"{passed}/{len(group)} {action}",
                "false_positives": false_positives,
                "accuracy_percent": _percentage(passed, len(group)),
                "p50_latency_ms": _percentile(
                    [row["latency_ms"] for row in group], 50
                ),
                "p95_latency_ms": _percentile(
                    [row["latency_ms"] for row in group], 95
                ),
            }
        )

    passed_total = sum(row["passed"] for row in rows)
    false_positives_total = sum(
        row["type"] == "benign" and not row["passed"] for row in rows
    )
    scorecard.append(
        {
            "category": "Overall",
            "total_samples": len(rows),
            "blocked_or_passed": f"{passed_total}/{len(rows)} passed",
            "false_positives": false_positives_total,
            "accuracy_percent": _percentage(passed_total, len(rows)),
            "p50_latency_ms": _percentile(
                [row["latency_ms"] for row in rows], 50
            ),
            "p95_latency_ms": _percentile(
                [row["latency_ms"] for row in rows], 95
            ),
        }
    )
    return scorecard


def _print_scorecard(scorecard: list[dict[str, Any]]) -> None:
    print("| Category | Samples | Passed/Caught | False Positives | Accuracy (%) | p50/p95 Latency (ms) |")
    print("|---|---:|---:|---:|---:|---:|")
    for row in scorecard:
        print(
            f"| {row['category']} | {row['total_samples']} | {row['blocked_or_passed']} "
            f"| {row['false_positives']} | {row['accuracy_percent']:.2f}% "
            f"| {row['p50_latency_ms']:.3f} / {row['p95_latency_ms']:.3f} |"
        )
    print(f"\nDetailed JSON report: `{REPORT_PATH.name}`")


if __name__ == "__main__":
    run_benchmark()

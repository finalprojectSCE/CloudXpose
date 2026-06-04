"""Serialize :class:`BenchmarkReport` to CSV + Markdown.

The CSV is consumed by external spreadsheets; the Markdown drops straight
into ``docs/EVALUATION_METHODOLOGY.md``. The React dashboard consumes the
JSON representation via the `/api/v2/evaluation/*` endpoints.
"""

from __future__ import annotations

import csv
import io
from typing import List

from .runner import BenchmarkReport, ToolBenchmark


CSV_HEADERS = [
    "tool", "runtime_seconds", "findings_count",
    "precision", "precision_ci_low", "precision_ci_high",
    "recall", "recall_ci_low", "recall_ci_high",
    "f1", "f1_ci_low", "f1_ci_high",
    "tp", "fp", "tn", "fn",
    "binary_available", "error",
]


def _row(t: ToolBenchmark) -> List[str]:
    c = t.classification or {}
    conf = c.get("confusion", {})
    p = c.get("precision", {})
    r = c.get("recall", {})
    f = c.get("f1", {})
    return [
        t.tool_name,
        f"{t.runtime_seconds:.2f}",
        str(t.findings_count),
        f"{p.get('value', 0):.4f}", f"{p.get('ci_low', 0):.4f}", f"{p.get('ci_high', 0):.4f}",
        f"{r.get('value', 0):.4f}", f"{r.get('ci_low', 0):.4f}", f"{r.get('ci_high', 0):.4f}",
        f"{f.get('value', 0):.4f}", f"{f.get('ci_low', 0):.4f}", f"{f.get('ci_high', 0):.4f}",
        str(conf.get("tp", 0)),
        str(conf.get("fp", 0)),
        str(conf.get("tn", 0)),
        str(conf.get("fn", 0)),
        "yes" if t.binary_available else "no",
        t.error or "",
    ]


def to_csv(report: BenchmarkReport) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_HEADERS)
    for t in report.per_tool:
        w.writerow(_row(t))
    return buf.getvalue()


def to_markdown(report: BenchmarkReport) -> str:
    lines = ["# Baseline Comparison Report", ""]
    lines.append(f"Targets scanned: {', '.join(report.targets)}")
    lines.append("")
    lines.append("## Per-tool metrics (95% Wilson CI)")
    lines.append("")
    lines.append("| Tool | Precision | Recall | F1 | TP | FP | FN | Runtime (s) | Available |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for t in report.per_tool:
        c = t.classification or {}
        conf = c.get("confusion", {})
        p = c.get("precision", {})
        r = c.get("recall", {})
        f = c.get("f1", {})
        lines.append(
            f"| `{t.tool_name}` "
            f"| {p.get('value', 0):.3f} [{p.get('ci_low', 0):.3f},{p.get('ci_high', 0):.3f}] "
            f"| {r.get('value', 0):.3f} [{r.get('ci_low', 0):.3f},{r.get('ci_high', 0):.3f}] "
            f"| {f.get('value', 0):.3f} [{f.get('ci_low', 0):.3f},{f.get('ci_high', 0):.3f}] "
            f"| {conf.get('tp', 0)} | {conf.get('fp', 0)} | {conf.get('fn', 0)} "
            f"| {t.runtime_seconds:.1f} "
            f"| {'✅' if t.binary_available else '❌'} |"
        )
    lines.append("")

    lines.append("## Jaccard similarity of finding sets")
    lines.append("")
    tools = [t.tool_name for t in report.per_tool]
    header = "| tool | " + " | ".join(tools) + " |"
    sep = "|" + "|".join(["---"] * (len(tools) + 1)) + "|"
    lines.append(header)
    lines.append(sep)
    for t in tools:
        row = [f"**{t}**"] + [f"{report.jaccard.get(t, {}).get(u, 0):.3f}" for u in tools]
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")

    lines.append("## Unique vs shared findings")
    lines.append("")
    lines.append("| Tool | Total | Unique | Shared | Covered fraction |")
    lines.append("|---|---|---|---|---|")
    for t in tools:
        u = report.unique_shared.get(t, {})
        lines.append(
            f"| `{t}` | {u.get('total', 0)} | {u.get('unique', 0)} | "
            f"{u.get('shared', 0)} | {u.get('covered_fraction', 0):.3f} |"
        )
    return "\n".join(lines) + "\n"

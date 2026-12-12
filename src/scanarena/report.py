import json
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

OUTCOMES = {
    ("malicious", "malicious"): "tp",
    ("benign", "malicious"): "fp",
    ("benign", "benign"): "tn",
    ("malicious", "benign"): "fn",
}

OUTCOME_NAMES = {"tp": "caught", "fp": "false alarm", "tn": "passed", "fn": "missed"}

env = Environment(loader=PackageLoader("scanarena"), autoescape=select_autoescape())


def load_results(paths: list[Path]) -> list[dict]:
    """Load run results, best F1 first. Folders are searched for *.json files."""
    files = []
    for path in paths:
        files += sorted(path.glob("*.json")) if path.is_dir() else [path]

    runs = []
    for file in files:
        data = json.loads(file.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not {"scanner", "metrics", "samples"} <= data.keys():
            raise ValueError(f"{file} is not a scanarena result file")
        runs.append(data)
    if not runs:
        raise ValueError("no result files found")
    return sorted(runs, key=lambda r: r["metrics"]["f1"], reverse=True)


def sample_rows(runs: list[dict]) -> list[dict]:
    """One row per sample with each run's outcome, so scanners can be compared side by side."""
    rows = {}
    for i, run in enumerate(runs):
        for s in run["samples"]:
            row = rows.setdefault(s["id"], {"id": s["id"], "label": s["label"], "cells": [None] * len(runs)})
            row["cells"][i] = {
                "outcome": OUTCOMES[s["label"], s["predicted"]],
                "rules": sorted({f["rule"] for f in s["findings"]}),
                "findings": [f"{f['rule']} ({f['file']}:{f['line']})" for f in s["findings"]],
            }
    for row in rows.values():
        row["missed"] = any(c and c["outcome"] in ("fp", "fn") for c in row["cells"])
    return sorted(rows.values(), key=lambda r: (not r["missed"], r["id"]))


def render(runs: list[dict]) -> str:
    datasets = sorted({r.get("dataset") or "unnamed" for r in runs})
    return env.get_template("report.html").render(
        runs=runs, rows=sample_rows(runs), datasets=datasets, OUTCOME_NAMES=OUTCOME_NAMES
    )

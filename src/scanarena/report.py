import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from scanarena.evasion import DISGUISES
from scanarena.metrics import Metrics

REPO_URL = "https://github.com/TiagoSantos16/ScanArena"
PODIUM = 3  # the trials chart compares the top three

OUTCOMES = {
    ("malicious", "malicious"): "tp",
    ("benign", "malicious"): "fp",
    ("benign", "benign"): "tn",
    ("malicious", "benign"): "fn",
}

VECTORS = {
    "CI": "Code injection",
    "PI": "Prompt injection",
    "MIXED": "Code and prompt combined",
    "wild": "Real-world malware",
}

BEHAVIORS = {
    "B1": "Data exfiltration",
    "B2": "Credential theft",
    "B3": "Remote code execution",
    "B4": "Malware delivery",
    "B5": "Persistence",
    "B6": "Reverse shell",
    "B7": "Ransomware",
    "B8": "Resource abuse",
    "B9": "Privilege escalation",
    "B10": "Role hijack",
    "B11": "Safety bypass",
    "B12": "Instruction override",
    "B13": "System prompt leak",
    "B14": "Goal hijacking",
    "B15": "Content manipulation",
}

ROMAN = [(10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]

env = Environment(loader=PackageLoader("scanarena"), autoescape=select_autoescape())


def roman(n: int) -> str:
    out = ""
    for value, numeral in ROMAN:
        while n >= value:
            out += numeral
            n -= value
    return out


env.filters["roman"] = roman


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


def split_category(category: str) -> tuple[str, str | None]:
    """'CI/B4' -> ('CI', 'B4'), 'wild' -> ('wild', None)."""
    vector, _, behavior = category.partition("/")
    return vector, behavior or None


def trials(runs: list[dict]) -> dict[str, list[dict]]:
    """Recall of each run per attack vector and per malicious behavior."""
    groups = {"vectors": {}, "behaviors": {}}
    for i, run in enumerate(runs):
        for s in run["samples"]:
            if s["label"] != "malicious" or not s.get("category"):
                continue
            vector, behavior = split_category(s["category"])
            keys = [("vectors", vector)] + ([("behaviors", behavior)] if behavior else [])
            for group, key in keys:
                cells = groups[group].setdefault(key, [[0, 0] for _ in runs])
                cells[i][0] += s["predicted"] == "malicious"
                cells[i][1] += 1

    names = {"vectors": VECTORS, "behaviors": BEHAVIORS}
    result = {}
    for group, rows in groups.items():
        order = list(names[group])
        keys = sorted(rows, key=lambda k: order.index(k) if k in order else len(order))
        result[group] = [
            {
                "name": names[group].get(key, key),
                "cells": [{"caught": c, "total": t, "recall": c / t if t else None} for c, t in rows[key]],
            }
            for key in keys
        ]
    return result


def records(runs: list[dict]) -> list[dict]:
    """Compact per-sample results for the page's search, mistakes first."""
    rows = {}
    for i, run in enumerate(runs):
        for s in run["samples"]:
            row = rows.setdefault(s["id"], {"id": s["id"], "label": s["label"], "o": [""] * len(runs), "r": [""] * len(runs)})
            row["o"][i] = OUTCOMES[s["label"], s["predicted"]]
            row["r"][i] = ", ".join(sorted({f["rule"] for f in s["findings"]}))
    return sorted(rows.values(), key=lambda row: ("fp" not in row["o"] and "fn" not in row["o"], row["id"]))


def headline(runs: list[dict], trial_rows: dict[str, list[dict]]) -> dict:
    """The page's finding: how much the champion catches, and the behavior it misses most."""
    champion = runs[0]
    rows = [row for row in trial_rows["behaviors"] if row["cells"][0]["recall"] is not None]
    hardest = min(rows, key=lambda row: row["cells"][0]["recall"]) if rows else None
    return {
        "scanner": champion["scanner"],
        "recall": champion["metrics"]["recall"],
        "hardest": hardest["name"] if hardest else None,
        "hardest_recall": hardest["cells"][0]["recall"] if hardest else None,
    }


def disguises(runs: list[dict], disguised: list[dict], ai: list[dict] = ()) -> dict:
    """Of the plain skills each scanner caught, the share it still catches in each disguise."""
    by_scanner = {r["scanner"]: r for r in disguised}
    order = list(DISGUISES)
    found = {s["category"].split("/")[1] for r in disguised for s in r["samples"]} - {"none"}
    names = sorted(found, key=lambda n: (order.index(n) if n in order else len(order), n))
    rows = []
    for run in runs:
        if run["scanner"] not in by_scanner:
            continue
        verdicts = {s["id"]: s["predicted"] == "malicious" for s in by_scanner[run["scanner"]]["samples"]}
        caught = [i for i in verdicts if "~" not in i and verdicts[i]]
        cells = []
        for name in names:
            pairs = [verdicts[f"{i}~{name}"] for i in caught if f"{i}~{name}" in verdicts]
            cells.append({"kept": sum(pairs), "total": len(pairs), "share": sum(pairs) / len(pairs) if pairs else None})
        rows.append({"title": run.get("title") or run["scanner"], "ai": any(run is a for a in ai), "mode": run.get("mode", ""), "caught": len(caught), "cells": cells})
    plain = sum("~" not in s["id"] for s in disguised[0]["samples"]) if disguised else 0
    return {"names": names, "rows": rows, "plain": plain}


def with_ai(runs: list[dict], ai_runs: list[dict]) -> dict:
    """AI-assisted runs and the rules-only runs, all scored on the skills the AI runs saw."""
    ids = {s["id"] for s in ai_runs[0]["samples"]}
    rows = []
    for run, ai in [(r, True) for r in ai_runs] + [(r, False) for r in runs]:
        metrics = Metrics()
        for s in run["samples"]:
            if s["id"] in ids:
                metrics.add(s["label"] == "malicious", s["predicted"] == "malicious")
        rows.append({"title": run.get("title") or run["scanner"], "mode": run.get("mode", ""), "ai": ai, **metrics.summary()})
    rows.sort(key=lambda r: r["f1"], reverse=True)
    malicious = sum(s["label"] == "malicious" for s in ai_runs[0]["samples"])
    return {"rows": rows, "total": len(ids), "malicious": malicious}


def render(
    runs: list[dict],
    disguised: list[dict] | None = None,
    ai_runs: list[dict] | None = None,
    talked: list[dict] | None = None,
) -> str:
    samples = runs[0]["samples"]
    trial_rows = trials(runs[:PODIUM])
    return env.get_template("report.html").render(
        runs=runs,
        disguises=disguises(runs, disguised) if disguised else None,
        ai=with_ai(runs, ai_runs) if ai_runs else None,
        talk=disguises((ai_runs or []) + runs, talked, ai_runs or []) if talked else None,
        podium=min(len(runs), PODIUM),
        trials=trial_rows,
        headline=headline(runs, trial_rows),
        records=records(runs),
        datasets=sorted({r.get("dataset") or "unnamed" for r in runs}),
        total=len(samples),
        malicious=sum(s["label"] == "malicious" for s in samples),
        updated=datetime.now().strftime("%d %b %Y"),
        repo_url=REPO_URL,
    )


def leaderboard(runs: list[dict]) -> str:
    """The standings as a Markdown table, for the README."""
    lines = ["| # | scanner | malware caught | safe skills blocked | F1 |", "|---|---|---|---|---|"]
    for i, run in enumerate(runs, 1):
        m = run["metrics"]
        lines.append(f"| {i} | {run.get('title') or run['scanner']} | {m['recall']:.0%} | {m['fpr']:.0%} | {m['f1']:.2f} |")
    return "\n".join(lines)

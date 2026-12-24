import json
from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner


class RazinScanner(ExternalScanner):
    """Razin with its default balanced profile, blocking at high severity.

    Runs one skill at a time: it names results after the skill, not the folder,
    and compares names across a batch to spot typosquats.
    """

    name = "razin"
    title = "Razin"
    mode = "community"
    tool = "razin"
    install = "uv tool install razin"
    batch_size = 1

    def command(self, skills: Path, report: Path) -> list[str]:
        return [self.tool, "scan", "-r", str(skills / "0"), "-o", str(report),
                "--output-format", "json", "--no-stdout", "--no-color", "-n"]

    def load(self, report: Path) -> dict:
        (out,) = report.iterdir()
        summary = json.loads((out / "summary.json").read_text())
        return {"0": {**summary, "findings": json.loads((out / "findings.json").read_text())}}

    def parse(self, report: dict) -> dict[str, Verdict]:
        skill = report["0"]
        blocked = skill["overall_severity"] == "high"
        findings = [
            Finding(f["rule_id"], Path(f["evidence"]["path"]).name, f["evidence"].get("line") or 0)
            for f in skill["findings"]
            if blocked and f["severity"] == "high"
        ]
        return {"0": Verdict(blocked, findings)}

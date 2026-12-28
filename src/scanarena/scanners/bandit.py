import json
from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner


class BanditScanner(ExternalScanner):
    """Bandit, the Python security linter, blocking on HIGH severity issues.

    It only reads Python, so skills without Python code always pass.
    """

    name = "bandit"
    title = "Bandit"
    mode = "general SAST"
    tool = "bandit"
    install = "uv tool install bandit"
    batch_size = 500

    def command(self, skills: Path, report: Path) -> list[str]:
        return [self.tool, "-r", str(skills), "-f", "json", "-q", "-o", str(report)]

    def load(self, report: Path) -> dict:
        skills = report.parent / "skills"
        results = {d.name: [] for d in skills.iterdir()}
        for r in json.loads(report.read_text())["results"]:
            folder, *rest = Path(r["filename"]).relative_to(skills).parts
            results[folder].append({**r, "filename": "/".join(rest)})
        return results

    def parse(self, report: dict) -> dict[str, Verdict]:
        verdicts = {}
        for folder, results in report.items():
            findings = [
                Finding(r["test_name"], r["filename"], r["line_number"])
                for r in results
                if r["issue_severity"] == "HIGH"
            ]
            verdicts[folder] = Verdict(bool(findings), findings)
        return verdicts

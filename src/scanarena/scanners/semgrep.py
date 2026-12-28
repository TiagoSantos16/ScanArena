import json
import os
from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner

LANGUAGES = ("python", "bash", "javascript", "typescript", "generic")


class SemgrepScanner(ExternalScanner):
    """Semgrep with the community registry rules for the languages skills use.

    The rules come from a local clone of semgrep/semgrep-rules (SEMGREP_RULES),
    so runs don't need a Semgrep account. ERROR findings block a skill.
    """

    name = "semgrep"
    title = "Semgrep"
    mode = "general SAST"
    tool = "semgrep"
    install = "uv tool install semgrep && git clone https://github.com/semgrep/semgrep-rules"
    batch_size = 300
    timeout = 900

    def command(self, skills: Path, report: Path) -> list[str]:
        rules = Path(os.environ.get("SEMGREP_RULES", "semgrep-rules"))
        configs = [arg for lang in LANGUAGES for arg in ("--config", str(rules / lang))]
        return [self.tool, "scan", "--metrics=off", "--disable-version-check", "--json", "-q",
                *configs, "-o", str(report), str(skills)]

    def load(self, report: Path) -> dict:
        skills = report.parent / "skills"
        results = {d.name: [] for d in skills.iterdir()}
        for r in json.loads(report.read_text())["results"]:
            folder, *rest = Path(r["path"]).relative_to(skills).parts
            results[folder].append({**r, "path": "/".join(rest)})
        return results

    def parse(self, report: dict) -> dict[str, Verdict]:
        verdicts = {}
        for folder, results in report.items():
            findings = [
                Finding(r["check_id"].rsplit(".", 1)[-1], r["path"], r["start"]["line"])
                for r in results
                if r["extra"]["severity"] == "ERROR"
            ]
            verdicts[folder] = Verdict(bool(findings), findings)
        return verdicts

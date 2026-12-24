from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner

BLOCKING = {"HIGH", "CRITICAL"}


class SkillShieldScanner(ExternalScanner):
    """skillshield, blocking at HIGH risk like its default --fail-on."""

    name = "skillshield"
    title = "SkillShield"
    mode = "community"
    tool = "skillshield"
    install = "uv tool install skillshield"
    report_on_stdout = True

    def command(self, skills: Path, report: Path) -> list[str]:
        return [self.tool, "scan", str(skills), "--format", "json", "--no-color"]

    def parse(self, report: dict) -> dict[str, Verdict]:
        # one result per file, named "<skill folder>/<file>"
        verdicts = {}
        for result in report["results"]:
            folder, _, file = result["skill"].partition("/")
            verdict = verdicts.setdefault(folder, Verdict(malicious=False))
            if result["risk_level"] in BLOCKING:
                verdict.malicious = True
                verdict.findings += [Finding(f["id"], file, 0) for f in result["findings"] if f["severity"].upper() in BLOCKING]
        return verdicts

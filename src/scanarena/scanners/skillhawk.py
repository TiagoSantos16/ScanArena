from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner

BLOCKING = {"high", "critical"}


class SkillHawkScanner(ExternalScanner):
    """SkillHawk, blocking a skill with any high or critical finding."""

    name = "skillhawk"
    title = "SkillHawk"
    mode = "community"
    tool = "skillhawk"
    install = "npm install -g github:Berserk-hub150/skillhawk"
    report_on_stdout = True
    quiet_when_clean = True

    def command(self, skills: Path, report: Path) -> list[str]:
        return [self.tool, "scan", str(skills), "--json", "--no-color"]

    def parse(self, report: dict) -> dict[str, Verdict]:
        verdicts: dict[str, Verdict] = {}
        for f in report["findings"]:
            if f["severity"] in BLOCKING:
                folder, _, file = f["file"].partition("/")
                verdict = verdicts.setdefault(folder, Verdict(malicious=True))
                verdict.findings.append(Finding(f["ruleId"], file, f.get("line") or 0))
        return verdicts

from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner

BLOCKING = {"HIGH", "CRITICAL"}


class SkillSpectorScanner(ExternalScanner):
    """NVIDIA SkillSpector with --no-llm.

    A skill is blocked when SkillSpector recommends DO_NOT_INSTALL.
    """

    name = "skillspector"
    title = "NVIDIA SkillSpector"
    mode = "rules only"
    tool = "skillspector"
    install = "uv tool install --python 3.13 skillspector"
    batch_size = 32  # its limit for one recursive scan

    def command(self, skills: Path, report: Path) -> list[str]:
        return [self.tool, "scan", str(skills), "--recursive", "--no-llm", "--format", "json", "--output", str(report)]

    def parse(self, report: dict) -> dict[str, Verdict]:
        skills = report["skills"] if report.get("multi_skill") else [report]
        verdicts = {}
        for skill in skills:
            if skill.get("omitted"):
                continue
            blocked = skill["risk_assessment"]["recommendation"] == "DO_NOT_INSTALL"
            findings = [
                Finding(i["id"], i["location"]["file"], i["location"].get("start_line") or 0)
                for i in skill.get("issues", [])
                if blocked and i["severity"] in BLOCKING
            ]
            verdicts[Path(skill["skill"]["source"]).name] = Verdict(blocked, findings)
        return verdicts

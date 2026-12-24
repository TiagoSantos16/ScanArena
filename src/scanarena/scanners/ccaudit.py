import subprocess
import tempfile
from functools import cached_property
from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner


class CcAuditScanner(ExternalScanner):
    """cc-audit with the config from `cc-audit init`, blocking when its check fails."""

    name = "cc-audit"
    title = "cc-audit"
    mode = "community"
    tool = "cc-audit"
    install = "npm install -g @cc-audit/cc-audit"
    batch_size = 1  # given a folder of skills, it finds nothing

    @cached_property
    def config(self) -> Path:
        folder = Path(tempfile.mkdtemp())
        subprocess.run([self.tool, "init"], cwd=folder, capture_output=True, check=True)
        return folder / ".cc-audit.yaml"

    def command(self, skills: Path, report: Path) -> list[str]:
        return [self.tool, "check", "-c", str(self.config), str(skills / "0"), "--format", "json", "--output", str(report)]

    def parse(self, report: dict) -> dict[str, Verdict]:
        findings = [
            Finding(f["id"], Path(f["location"]["file"]).name, f["location"].get("line") or 0)
            for f in report["findings"]
            if f.get("rule_severity") == "error"
        ]
        return {"0": Verdict(not report["summary"]["passed"], findings)}

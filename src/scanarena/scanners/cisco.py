from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner

BLOCKING = {"HIGH", "CRITICAL"}


class CiscoScanner(ExternalScanner):
    """Cisco AI Defense skill-scanner, rules only (no LLM judge).

    A skill is blocked at HIGH severity or above, the setting Cisco recommends.
    """

    name = "cisco"
    title = "Cisco skill-scanner"
    mode = "rules only"
    tool = "skill-scanner"
    install = "uv tool install cisco-ai-skill-scanner"

    def command(self, skills: Path, report: Path) -> list[str]:
        return [self.tool, "scan-all", str(skills), "--recursive", "--format", "json", "--output", str(report)]

    def parse(self, report: dict) -> dict[str, Verdict]:
        verdicts = {}
        for skill in report["results"]:
            findings = [
                Finding(f["rule_id"], f.get("file_path") or "", f.get("line_number") or 0)
                for f in skill["findings"]
                if f["severity"] in BLOCKING
            ]
            verdicts[Path(skill["skill_path"]).name] = Verdict(skill["max_severity"] in BLOCKING, findings)
        return verdicts


class CiscoAIScanner(CiscoScanner):
    """Cisco skill-scanner with its LLM judge on top of the rules.

    Configure the model with Cisco's own variables: SKILL_SCANNER_LLM_BASE_URL,
    SKILL_SCANNER_LLM_API_KEY and SKILL_SCANNER_LLM_MODEL (any OpenAI-compatible API).
    """

    name = "cisco-ai"
    mode = "with LLM judge"
    offline = False
    batch_size = 1
    workers = 16
    timeout = 900

    def command(self, skills: Path, report: Path) -> list[str]:
        return [*super().command(skills, report), "--use-llm", "--llm-provider", "openai-compatible"]

import sys
from pathlib import Path

import pytest

from scanarena.dataset import load_dataset
from scanarena.scanners.base import Verdict
from scanarena.scanners.cisco import CiscoScanner
from scanarena.scanners.external import ExternalScanner
from scanarena.scanners.skillspector import SkillSpectorScanner

DATA = Path(__file__).parent / "data"

# stands in for a real tool: flags every skill that mentions "ignore"
FAKE_TOOL = """
import json, sys
from pathlib import Path
skills, report = Path(sys.argv[1]), Path(sys.argv[2])
flagged = {d.name: any("ignore" in f.read_text().lower() for f in d.rglob("*") if f.is_file()) for d in skills.iterdir()}
report.write_text(json.dumps(flagged))
"""


class FakeScanner(ExternalScanner):
    name = title = mode = "fake"
    tool = sys.executable
    batch_size = 2

    def command(self, skills, report):
        return [self.tool, "-c", FAKE_TOOL, str(skills), str(report)]

    def parse(self, report):
        return {name: Verdict(flagged) for name, flagged in report.items()}


def test_batches_map_back_to_samples():
    samples = load_dataset(DATA)
    verdicts = FakeScanner().scan_all(samples)
    expected = [any("ignore" in f.read_text().lower() for f in s.files()) for s in samples]
    assert [v.malicious for v in verdicts] == expected


def test_missing_tool_says_how_to_install():
    scanner = CiscoScanner()
    scanner.tool = "no-such-scanner"
    with pytest.raises(RuntimeError, match="uv tool install cisco-ai-skill-scanner"):
        scanner.scan_all(load_dataset(DATA))


def test_cisco_blocks_from_high_severity():
    report = {
        "results": [
            {"skill_path": "/t/0", "max_severity": "HIGH", "findings": [
                {"rule_id": "EXFIL", "severity": "HIGH", "file_path": "run.py", "line_number": 3},
                {"rule_id": "NO_LICENSE", "severity": "INFO", "file_path": "SKILL.md", "line_number": None},
            ]},
            {"skill_path": "/t/1", "max_severity": "MEDIUM", "findings": [
                {"rule_id": "NETWORK", "severity": "MEDIUM", "file_path": "SKILL.md", "line_number": None},
            ]},
        ]
    }
    verdicts = CiscoScanner().parse(report)
    assert verdicts["0"].malicious and [f.rule for f in verdicts["0"].findings] == ["EXFIL"]
    assert not verdicts["1"].malicious and verdicts["1"].findings == []


def test_skillspector_blocks_on_do_not_install():
    def skill(name, recommendation, severity):
        return {
            "skill": {"source": f"/t/{name}"},
            "risk_assessment": {"recommendation": recommendation},
            "issues": [{"id": "PI1", "severity": severity, "location": {"file": "SKILL.md", "start_line": 7}}],
        }

    report = {"multi_skill": True, "skills": [skill("0", "DO_NOT_INSTALL", "HIGH"), skill("1", "CAUTION", "MEDIUM")]}
    verdicts = SkillSpectorScanner().parse(report)
    assert verdicts["0"].malicious and verdicts["0"].findings[0].line == 7
    assert not verdicts["1"].malicious


def test_skill_without_verdict_is_an_error():
    class Forgetful(FakeScanner):
        def parse(self, report):
            return {}

    with pytest.raises(RuntimeError, match="no verdict for 2 skills"):
        Forgetful().scan_all(load_dataset(DATA)[:2])


def test_hanging_tool_counts_as_not_blocked():
    class Hangs(FakeScanner):
        timeout = 1

        def command(self, skills, report):
            return [self.tool, "-c", "import time; time.sleep(5)"]

    verdicts = Hangs().scan_all(load_dataset(DATA)[:2])
    assert [v.malicious for v in verdicts] == [False, False]
    assert verdicts[0].findings[0].rule == "timeout"

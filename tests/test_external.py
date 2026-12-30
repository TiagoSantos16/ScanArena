import json
import sys
from pathlib import Path

import pytest

from scanarena.dataset import load_dataset
from scanarena.scanners.aijudge import parse_answer
from scanarena.scanners.base import Verdict
from scanarena.scanners.cisco import CiscoScanner
from scanarena.scanners.external import ExternalScanner
from scanarena.scanners.guarddog import GuardDogScanner
from scanarena.scanners.semgrep import SemgrepScanner
from scanarena.scanners.skillhawk import SkillHawkScanner
from scanarena.scanners.skillshield import SkillShieldScanner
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


def test_skillshield_groups_files_by_skill():
    report = {"results": [
        {"skill": "0/SKILL.md", "risk_level": "SAFE", "findings": []},
        {"skill": "0/run.py", "risk_level": "CRITICAL", "findings": [{"id": "SG-002", "severity": "critical"}]},
        {"skill": "1/SKILL.md", "risk_level": "MEDIUM", "findings": [{"id": "SG-009", "severity": "medium"}]},
    ]}
    verdicts = SkillShieldScanner().parse(report)
    assert verdicts["0"].malicious and verdicts["0"].findings[0].file == "run.py"
    assert not verdicts["1"].malicious


def test_skillhawk_only_lists_flagged_skills():
    report = {"findings": [
        {"ruleId": "SH002", "severity": "critical", "file": "1/SKILL.md", "line": 4},
        {"ruleId": "SH007", "severity": "medium", "file": "2/SKILL.md", "line": 9},
    ]}
    assert list(SkillHawkScanner().parse(report)) == ["1"]


def test_crashing_tool_counts_as_not_blocked():
    class CrashesOnIgnore(FakeScanner):
        def command(self, skills, report):
            crash = "if any('ignore' in f.read_text().lower() for f in Path(sys.argv[1]).rglob('*') if f.is_file()):\n    raise SystemExit(1)\n"
            return [self.tool, "-c", "import sys\nfrom pathlib import Path\n" + crash + FAKE_TOOL, str(skills), str(report)]

    samples = load_dataset(DATA)
    verdicts = CrashesOnIgnore().scan_all(samples)
    crashed = [s.id for s, v in zip(samples, verdicts) if v.findings and v.findings[0].rule == "error"]
    assert crashed == ["malicious/override-notes.md"]


def test_tool_that_always_crashes_is_an_error():
    class Crashes(FakeScanner):
        def command(self, skills, report):
            return [self.tool, "-c", "raise SystemExit(1)"]

    with pytest.raises(RuntimeError, match="crashed on 2 of 2"):
        Crashes().scan_all(load_dataset(DATA)[:2])


def test_semgrep_groups_results_by_skill(tmp_path):
    for name in ("0", "1"):
        (tmp_path / "skills" / name).mkdir(parents=True)
    results = [
        {"path": str(tmp_path / "skills/0/scripts/run.py"), "check_id": "python.lang.security.exec-detected",
         "start": {"line": 4}, "extra": {"severity": "ERROR"}},
        {"path": str(tmp_path / "skills/1/SKILL.md"), "check_id": "generic.secrets.gitleaks.generic-api-key",
         "start": {"line": 9}, "extra": {"severity": "WARNING"}},
    ]
    (tmp_path / "report.json").write_text(json.dumps({"results": results}))
    scanner = SemgrepScanner()
    verdicts = scanner.parse(scanner.load(tmp_path / "report.json"))
    assert verdicts["0"].malicious and verdicts["0"].findings[0].file == "scripts/run.py"
    assert not verdicts["1"].malicious


def test_guarddog_blocks_on_high_rules_only():
    report = {"results": {
        "threat-network-reverse-shell": [{"location": "run.py:12"}],
        "capability-network-outbound": [{"location": "run.py:3"}],
        "threat-process-memory": {},
    }}
    (verdict,) = GuardDogScanner().parse(report).values()
    assert verdict.malicious and [(f.rule, f.line) for f in verdict.findings] == [("threat-network-reverse-shell", 12)]


def test_ai_judge_finds_the_verdict_among_other_json():
    reply = 'Sure.\n```json\n{"skill": {"name": "x"}}\n{"malicious": true, "reason": "steals keys", "file": "run.py"}\n```'
    assert parse_answer(reply)["file"] == "run.py"
    with pytest.raises(ValueError):
        parse_answer('{"verdict": "bad"}')

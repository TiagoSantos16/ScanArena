import importlib
import importlib.util
from pathlib import Path

from scanarena.scanners.aijudge import AIJudgeScanner
from scanarena.scanners.bandit import BanditScanner
from scanarena.scanners.base import Finding, Scanner, Verdict
from scanarena.scanners.ccaudit import CcAuditScanner
from scanarena.scanners.cisco import CiscoAIScanner, CiscoScanner
from scanarena.scanners.guarddog import GuardDogScanner
from scanarena.scanners.razin import RazinScanner
from scanarena.scanners.regex import RegexScanner
from scanarena.scanners.semgrep import SemgrepScanner
from scanarena.scanners.skillhawk import SkillHawkScanner
from scanarena.scanners.skillshield import SkillShieldScanner
from scanarena.scanners.skillspector import SkillSpectorScanner

SCANNERS: dict[str, type] = {
    s.name: s
    for s in (
        RegexScanner,
        CiscoScanner,
        SkillSpectorScanner,
        SkillShieldScanner,
        SkillHawkScanner,
        RazinScanner,
        CcAuditScanner,
        SemgrepScanner,
        BanditScanner,
        GuardDogScanner,
        CiscoAIScanner,
        AIJudgeScanner,
    )
}


def get_scanner(name: str) -> Scanner:
    """A built-in scanner by name, or your own as module:Class or path/to/file.py:Class."""
    if name in SCANNERS:
        return SCANNERS[name]()
    if ":" not in name:
        raise KeyError(f"unknown scanner '{name}', available: {', '.join(SCANNERS)}")
    target, _, cls = name.rpartition(":")
    try:
        if target.endswith(".py"):
            spec = importlib.util.spec_from_file_location(Path(target).stem, target)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        else:
            module = importlib.import_module(target)
        return getattr(module, cls)()
    except (ImportError, OSError, AttributeError) as e:
        raise KeyError(f"can't load scanner '{name}': {e}")


__all__ = ["Finding", "Scanner", "Verdict", "SCANNERS", "get_scanner"]

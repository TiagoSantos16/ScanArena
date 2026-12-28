from scanarena.scanners.bandit import BanditScanner
from scanarena.scanners.base import Finding, Scanner, Verdict
from scanarena.scanners.ccaudit import CcAuditScanner
from scanarena.scanners.cisco import CiscoScanner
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
    )
}


def get_scanner(name: str) -> Scanner:
    if name not in SCANNERS:
        raise KeyError(f"unknown scanner '{name}', available: {', '.join(SCANNERS)}")
    return SCANNERS[name]()


__all__ = ["Finding", "Scanner", "Verdict", "SCANNERS", "get_scanner"]

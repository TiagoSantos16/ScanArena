from scanarena.scanners.base import Finding, Scanner, Verdict
from scanarena.scanners.cisco import CiscoScanner
from scanarena.scanners.regex import RegexScanner
from scanarena.scanners.skillspector import SkillSpectorScanner

SCANNERS: dict[str, type] = {s.name: s for s in (RegexScanner, CiscoScanner, SkillSpectorScanner)}


def get_scanner(name: str) -> Scanner:
    if name not in SCANNERS:
        raise KeyError(f"unknown scanner '{name}', available: {', '.join(SCANNERS)}")
    return SCANNERS[name]()


__all__ = ["Finding", "Scanner", "Verdict", "SCANNERS", "get_scanner"]

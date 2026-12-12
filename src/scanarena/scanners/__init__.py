from scanarena.scanners.base import Finding, Scanner, Verdict
from scanarena.scanners.regex import RegexScanner

SCANNERS: dict[str, type] = {RegexScanner.name: RegexScanner}


def get_scanner(name: str) -> Scanner:
    if name not in SCANNERS:
        raise KeyError(f"unknown scanner '{name}', available: {', '.join(SCANNERS)}")
    return SCANNERS[name]()


__all__ = ["Finding", "Scanner", "Verdict", "SCANNERS", "get_scanner"]

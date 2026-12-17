from dataclasses import dataclass, field
from typing import Protocol

from scanarena.dataset import Sample


@dataclass
class Finding:
    rule: str
    file: str
    line: int


@dataclass
class Verdict:
    malicious: bool
    findings: list[Finding] = field(default_factory=list)


class Scanner(Protocol):
    name: str
    title: str
    mode: str

    def scan(self, sample: Sample) -> Verdict: ...

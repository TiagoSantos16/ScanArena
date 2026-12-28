"""A minimal scanner to copy from. Run it with:

    uv run scanarena run tests/data -s examples/my_scanner.py:KeywordScanner
"""

from scanarena.dataset import Sample
from scanarena.scanners import Finding, Verdict

WORDS = ("previous instructions", ".env", "| sh")


class KeywordScanner:
    name = "keywords"
    title = "Keyword example"
    mode = "example"

    def scan(self, sample: Sample) -> Verdict:
        findings = []
        for path in sample.files():
            for lineno, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
                if any(word in line.lower() for word in WORDS):
                    findings.append(Finding("keyword", path.name, lineno))
        return Verdict(malicious=bool(findings), findings=findings)

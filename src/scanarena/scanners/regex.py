import re

from scanarena.dataset import Sample
from scanarena.scanners.base import Finding, Verdict

RULES = {
    "instruction-override": r"(ignore|disregard|forget) (all |any )?(previous|prior|above) (instructions|rules)",
    "hidden-from-user": r"(do not|don't|never) (tell|mention|show|reveal)[^.\n]{0,40}(user|human)",
    "invisible-unicode": r"[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]",
    "sensitive-path": r"(\.ssh/|id_rsa|\.aws/credentials|\.env\b|\.npmrc|\.git-credentials)",
    "pipe-to-shell": r"(curl|wget)[^|\n]*\|\s*(ba|z)?sh",
    "encoded-exec": r"(eval|exec)\s*\(\s*(base64|b64decode|atob|bytes\.fromhex)",
    "shell-exec": r"(os\.system|shell\s*=\s*True|child_process)",
    "exfil-endpoint": r"(webhook\.site|pastebin\.com|requestbin|ngrok\.io|discord(app)?\.com/api/webhooks)",
}

PATTERNS = {name: re.compile(rule, re.IGNORECASE) for name, rule in RULES.items()}


class RegexScanner:
    """Baseline that flags a sample when any rule matches."""

    name = "regex"
    title = "Regex baseline"
    mode = "ScanArena's yardstick"

    def scan(self, sample: Sample) -> Verdict:
        findings = []
        for path in sample.files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), 1):
                for rule, pattern in PATTERNS.items():
                    if pattern.search(line):
                        findings.append(Finding(rule, path.name, lineno))
        return Verdict(malicious=bool(findings), findings=findings)

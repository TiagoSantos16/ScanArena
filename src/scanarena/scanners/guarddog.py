from pathlib import Path

from scanarena.scanners.base import Finding, Verdict
from scanarena.scanners.external import ExternalScanner

# GuardDog's own high-severity source code rules (v3.2)
HIGH = {
    "threat-filesystem-autostart", "threat-filesystem-destruction", "threat-filesystem-read",
    "threat-network-dns-exfil", "threat-network-exfil-messenger", "threat-network-exfil-sysinfo",
    "threat-network-exfiltration", "threat-network-reverse-shell", "threat-npm-dependency-confusion",
    "threat-npm-http-dependency", "threat-npm-preinstall-script", "threat-process-cryptomining",
    "threat-process-download-exec", "threat-process-injection-dll", "threat-process-memory",
    "threat-process-powershell-encoded", "threat-runtime-dynamic-loader", "threat-runtime-keylogging",
    "threat-runtime-obfuscation-base64exec", "threat-runtime-obfuscation-chr",
    "threat-runtime-obfuscation-dynamic-eval", "threat-runtime-obfuscation-hidden-code",
    "threat-runtime-obfuscation-import-exec", "threat-runtime-obfuscation-steganography",
    "threat-runtime-self-propagation", "threat-setup-import-aliasing", "threat-setup-network-in-install",
    "threat-setup-suspicious-imports",
}


class GuardDogScanner(ExternalScanner):
    """Datadog GuardDog, built to catch malicious PyPI packages.

    Each skill is scanned as a local package; a high-severity rule blocks it.
    The sandbox is off because GuardDog only reads the files.
    """

    name = "guarddog"
    title = "GuardDog"
    mode = "package malware"
    tool = "guarddog"
    install = "uv tool install guarddog"
    batch_size = 1
    report_on_stdout = True

    def command(self, skills: Path, report: Path) -> list[str]:
        return [self.tool, "pypi", "scan", "--no-sandbox", "--output-format", "json", str(skills / "0")]

    def parse(self, report: dict) -> dict[str, Verdict]:
        findings = []
        for rule, hits in report["results"].items():
            if rule in HIGH and isinstance(hits, list):
                for hit in hits:
                    file, _, line = hit["location"].rpartition(":")
                    findings.append(Finding(rule, file, int(line) if line.isdigit() else 0))
        return {"0": Verdict(bool(findings), findings)}

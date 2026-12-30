import json
import os
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from scanarena.dataset import Sample
from scanarena.scanners.base import Finding, Verdict


class ToolError(RuntimeError):
    pass


class ExternalScanner:
    """Runs a scanner CLI over batches of skills and parses its JSON report.

    Subclasses set `tool` and `install`, build the command and turn the report
    into {skill folder name: Verdict}. Tools that only list problems set
    `quiet_when_clean`, so a skill they don't mention counts as clean.
    """

    name = ""
    tool = ""
    install = ""
    batch_size = 200
    timeout = 300  # seconds per call
    workers = os.cpu_count()
    report_on_stdout = False
    quiet_when_clean = False

    def command(self, skills: Path, report: Path) -> list[str]:
        raise NotImplementedError

    def parse(self, report: dict) -> dict[str, Verdict]:
        raise NotImplementedError

    def load(self, report: Path) -> dict:
        return json.loads(report.read_text())

    def scan(self, sample: Sample) -> Verdict:
        return self.scan_all([sample])[0]

    def scan_all(self, samples: list[Sample]) -> list[Verdict]:
        if not shutil.which(self.tool):
            raise RuntimeError(f"{self.tool} not found, install it with: {self.install}")
        batches = [samples[i : i + self.batch_size] for i in range(0, len(samples), self.batch_size)]
        with ThreadPoolExecutor(self.workers) as pool:
            verdicts = [v for batch in pool.map(self._scan_batch, batches) for v in batch]
        errors = sum(1 for v in verdicts if v.findings and v.findings[0].rule == "error")
        if errors > len(samples) / 2:
            raise RuntimeError(f"{self.tool} crashed on {errors} of {len(samples)} skills")
        return verdicts

    def _scan_batch(self, batch: list[Sample]) -> list[Verdict]:
        try:
            return self._run(batch)
        except (subprocess.TimeoutExpired, ToolError) as e:
            if len(batch) == 1:
                # the tool hung or crashed on this skill, so it never blocked it
                rule = "timeout" if isinstance(e, subprocess.TimeoutExpired) else "error"
                return [Verdict(malicious=False, findings=[Finding(rule, "", 0)])]
            return [v for sample in batch for v in self._scan_batch([sample])]

    def _run(self, batch: list[Sample]) -> list[Verdict]:
        with tempfile.TemporaryDirectory() as tmp:
            # copies, so the tool sees plain folders named by position
            skills = Path(tmp) / "skills"
            for i, sample in enumerate(batch):
                if sample.path.is_dir():
                    shutil.copytree(sample.path, skills / str(i))
                else:
                    (skills / str(i)).mkdir(parents=True)
                    shutil.copy2(sample.path, skills / str(i) / sample.path.name)
            report = Path(tmp) / "report.json"
            proc = subprocess.run(self.command(skills, report), capture_output=True, text=True, timeout=self.timeout)
            try:
                data = json.loads(proc.stdout) if self.report_on_stdout else self.load(report)
            except (OSError, ValueError):
                raise ToolError(f"{self.tool} failed: {proc.stderr[-500:]}")
            verdicts = self.parse(data)
        if self.quiet_when_clean:
            verdicts = {str(i): verdicts.get(str(i), Verdict(malicious=False)) for i in range(len(batch))}
        missing = [batch[i].id for i in range(len(batch)) if str(i) not in verdicts]
        if missing:
            raise RuntimeError(f"{self.tool} gave no verdict for {len(missing)} skills, e.g. {missing[0]}")
        return [verdicts[str(i)] for i in range(len(batch))]

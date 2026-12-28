# Bring your own scanner

A scanner is any class with a `name`, a `title`, a `mode` and a `scan()` method that
returns a `Verdict`. You don't need to fork ScanArena to try one.

## 1. Write it

Start from [`examples/my_scanner.py`](../examples/my_scanner.py):

```python
from scanarena.dataset import Sample
from scanarena.scanners import Finding, Verdict


class KeywordScanner:
    name = "keywords"          # short id, used for the results file
    title = "Keyword example"  # shown on the leaderboard
    mode = "example"           # one line under the title, e.g. "rules only"

    def scan(self, sample: Sample) -> Verdict:
        ...
        return Verdict(malicious=bool(findings), findings=findings)
```

`sample.files()` gives every file of the skill. `findings` is optional. When you fill it,
the report's skill lookup shows which rule fired on which line.

If your scanner is a command line tool, subclass `ExternalScanner` instead. It copies the
skills into batches of plain folders (`0`, `1`, ...), runs your command once per batch and
hands you the JSON report:

```python
from scanarena.scanners.external import ExternalScanner


class MyToolScanner(ExternalScanner):
    name = "mytool"
    title = "My tool"
    mode = "rules only"
    tool = "mytool"
    install = "pip install mytool"

    def command(self, skills, report):
        return [self.tool, "scan", str(skills), "--json", "-o", str(report)]

    def parse(self, report):
        # {folder name: Verdict} for every skill in the batch
        return {r["folder"]: Verdict(r["risk"] == "high") for r in report["results"]}
```

See the built-in adapters in [`src/scanarena/scanners`](../src/scanarena/scanners) for
real examples, including tools that only print to stdout or crash on some skills.

## 2. Run it

Point `--scanner` at a file or an importable module:

```sh
uv run scanarena fetch malskillbench
uv run scanarena run datasets/malskillbench -s my_scanner.py:KeywordScanner -c -o results/keywords.json
```

## 3. Compare it

Put your results next to the published ones and build the report:

```sh
uv run scanarena report results
uv run scanarena report results --markdown   # same standings as a table
```

## 4. Get it on the leaderboard

Open a pull request that:

- adds the scanner under `src/scanarena/scanners/` and to `SCANNERS`,
- pins its install in `.github/workflows/pages.yml`,
- adds a row to the scanner table in the README, with the rule it blocks on.

To keep the arena fair, a scanner on the leaderboard must:

- run offline, with no account or API key,
- give the same verdict every run,
- block on the vendor's own default or recommended setting, not one tuned on this dataset.

# ScanArena

Benchmark harness for AI agent security scanners. Point it at a labeled set of agent skills or MCP servers, pick a scanner, and get precision, recall and false-positive rate.

**Live leaderboard: https://tiagosantos16.github.io/ScanArena/**

Early work in progress.

## Quick start

```sh
uv sync
uv run scanarena run tests/data --verbose
```

## HTML report

Save one or more runs as JSON, then build a report that compares them:

```sh
uv run scanarena run tests/data -o results/regex.json
uv run scanarena report results
```

The report opens in your browser with the standings, recall per attack type and a searchable list of every sample. Pass `--no-open` to only write `report.html`.

The same page is rebuilt by CI on every push to `main` and weekly, and published to GitHub Pages.

## Datasets

Download a public dataset and run on it:

```sh
uv run scanarena fetch malskillbench
uv run scanarena run datasets/malskillbench --by-category
```

| name | samples | source |
|------|---------|--------|
| `malskillbench` | ~3.4k malicious, ~3.9k benign skills | [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) ([paper](https://arxiv.org/abs/2606.07131)) |

Datasets are downloaded to `datasets/` and never committed. They contain real malicious code, so your antivirus may quarantine some files. Samples are only read, never executed.

## Dataset layout

```
my-dataset/
  benign/
    some-skill/        # a folder...
    another-skill.md   # ...or a single file
  malicious/
    ...
```

Each entry under `benign/` or `malicious/` is one sample. An optional `categories.json` maps sample ids (e.g. `malicious/some-skill`) to an attack category.

## Scanners

| name           | scanner | blocks a skill when |
|----------------|---------|---------------------|
| `regex`        | ScanArena's own baseline | any of its rules matches |
| `cisco`        | [Cisco AI Defense skill-scanner](https://github.com/cisco-ai-defense/skill-scanner), rules only | a finding is HIGH or CRITICAL |
| `skillspector` | [NVIDIA SkillSpector](https://github.com/NVIDIA/skillspector), `--no-llm` | it recommends `DO_NOT_INSTALL` |
| `skillshield`  | [skillshield](https://github.com/skillshield-hq/skillshield) | its risk level is HIGH or above |
| `skillhawk`    | [SkillHawk](https://github.com/Berserk-hub150/skillhawk) | a finding is high or critical |
| `razin`        | [Razin](https://github.com/theinfosecguy/razin), balanced profile | its overall severity is high |
| `cc-audit`     | [cc-audit](https://github.com/ryo-ebata/cc-audit), default config | its check fails |
| `semgrep`      | [Semgrep](https://github.com/semgrep/semgrep) with the [registry rules](https://github.com/semgrep/semgrep-rules) for Python, Bash, JS, TS and generic | a finding is ERROR |
| `bandit`       | [Bandit](https://github.com/PyCQA/bandit), Python only | an issue is HIGH severity |
| `guarddog`     | [GuardDog](https://github.com/DataDog/guarddog), PyPI rules | a high-severity rule matches |

List them with `scanarena scanners`. External scanners run as separate tools, install them first:

```sh
uv tool install cisco-ai-skill-scanner
uv tool install --python 3.13 skillspector
uv tool install skillshield
uv tool install razin
npm install -g @cc-audit/cc-audit github:Berserk-hub150/skillhawk
uv tool install semgrep bandit guarddog
git clone https://github.com/semgrep/semgrep-rules  # or point SEMGREP_RULES at a clone
```

Semgrep, Bandit and GuardDog are general code security tools. They run on the same skills so you can compare them with the skill scanners.

Cisco and SkillSpector can also use an LLM judge, which needs an API key and is not part of the weekly run. CI pins the versions it installs, see `.github/workflows/pages.yml`.

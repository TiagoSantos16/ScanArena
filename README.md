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

| name    | description                                   |
|---------|-----------------------------------------------|
| `regex` | Baseline: flags a sample when any rule matches |

List them with `scanarena scanners`.

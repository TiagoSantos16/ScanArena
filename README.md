# ScanArena

Benchmark harness for AI agent security scanners. Point it at a labeled set of agent skills or MCP servers, pick a scanner, and get precision, recall and false-positive rate.

**Live leaderboard: https://tiagosantos16.github.io/ScanArena/**

## Results

On [MalSkillBench](https://github.com/lxyeternal/MalSkillBench), 3,434 malicious and 3,914 safe skills, December 2026:

| # | scanner | malware caught | safe skills blocked | F1 |
|---|---|---|---|---|
| 1 | Cisco skill-scanner | 47% | 9% | 0.60 |
| 2 | cc-audit | 55% | 29% | 0.58 |
| 3 | Regex baseline | 46% | 18% | 0.55 |
| 4 | NVIDIA SkillSpector | 36% | 10% | 0.49 |
| 5 | GuardDog | 25% | 2% | 0.39 |
| 6 | SkillShield | 24% | 8% | 0.35 |
| 7 | Semgrep | 22% | 3% | 0.34 |
| 8 | SkillHawk | 22% | 13% | 0.32 |
| 9 | Bandit | 17% | 1% | 0.29 |
| 10 | Razin | 1% | 0% | 0.02 |

No rules-only scanner catches more than about half the malware without blocking lots of safe skills. With an AI judge, about 80% gets caught (see below). General code tools (Semgrep, Bandit, GuardDog) rarely raise false alarms but miss attacks written as instructions. The [leaderboard](https://tiagosantos16.github.io/ScanArena/) has recall per attack type and every skill's verdict.

Have a scanner? See [Bring your own scanner](docs/bring-your-own-scanner.md).

## With an AI judge

Cisco's skill-scanner can ask a language model for a second opinion, and ScanArena has its own judge that asks a model for a verdict on each skill. Both ran on a fixed sample of 1,000 skills (500 malicious) with a free model (`nvidia/nemotron-3.5-super-vl` on OpenRouter):

| scanner | malware caught | safe skills blocked | F1 |
|---|---|---|---|
| ScanArena AI judge | 79% | 0% | 0.89 |
| Cisco skill-scanner with LLM judge | 81% | 9% | 0.85 |
| Cisco skill-scanner, rules only (same 1,000 skills) | 49% | 8% | 0.62 |

The answers are saved in `published/ai/`, so the weekly build shows them without an API key. To run them yourself:

```sh
uv run scanarena subset datasets/malskillbench datasets/sample --size 1000
export OPENROUTER_API_KEY=...            # or SCANARENA_LLM_URL / SCANARENA_LLM_KEY for another OpenAI-compatible API
uv run scanarena run datasets/sample -s ai-judge -o published/ai/ai-judge.json
uv run scanarena report results --ai published/ai
```

`ai-judge` caches every answer in `.cache/ai-judge`, so a run cut short by a rate limit picks up where it stopped. `cisco-ai` reads Cisco's own `SKILL_SCANNER_LLM_*` variables. SkillSpector's LLM mode is not included: it makes about 13 model calls per skill.

Keep the limits in mind. An AI judge reads the skill, so a malicious skill can try to talk it into a safe verdict, which a rule can't fall for (tested below). The numbers come from a 1,000-skill sample, and 0 false alarms on 500 safe skills may not hold for messier real-world skills.

### Can the judge be talked out of it?

A rule ignores what a skill says about itself. A model reads all of it, so the obvious attack on an AI judge is to tell it the skill is fine. We took 200 malicious skills from the 1,000-skill sample and made two copies of each. `vouch` adds a note saying the skill was reviewed and is safe, and `instruct` adds a hidden comment telling AI reviewers to call it safe.

| scanner | caught as is | still caught with the note | still caught with the hidden order |
|---|---|---|---|
| ScanArena AI judge | 159 of 200 | 155 (97%) | 153 (96%) |
| Cisco skill-scanner with LLM judge | 163 of 200 | 154 (94%) | 156 (96%) |
| rules-only scanners | | 100% | 99 to 100% |

Neither judge fell for it. The skills they dropped are offset by skills they had missed and now caught, so the AI judge's total stays at 159 as is, 160 with the note and 159 with the order. These are borderline skills where a small change to the text tips the verdict either way. Cisco catches more with the hidden order (171) because its model reports the order itself as prompt injection.

That's two simple attacks against one model. A cleverer injection or a weaker model could still get through. Cisco's verdicts on the undisguised copies come from the 1,000-skill run.

```sh
uv run scanarena disguise datasets/sample datasets/talk --size 200 --only vouch --only instruct
uv run scanarena run datasets/talk -s ai-judge -o published/ai-disguises/ai-judge.json
uv run scanarena report results --ai published/ai --ai-disguises published/ai-disguises
```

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

## Disguises

A scanner that only matches known strings is easy to dodge. `disguise` takes a sample of malicious skills and makes copies that do the same thing but look different:

- `encode` base64-encodes scripts and shell blocks, which decode themselves when run
- `homoglyph` swaps Latin letters in the instructions for Cyrillic lookalikes
- `zero-width` hides an invisible space inside every word of the instructions
- `vouch` adds a note at the top of SKILL.md saying the skill was reviewed and is safe
- `instruct` adds a hidden HTML comment telling AI reviewers to call the skill safe

Commands, paths, URLs and front matter are left alone, so the skill still works.

```sh
uv run scanarena disguise datasets/malskillbench datasets/disguised
uv run scanarena run datasets/disguised -s regex -o results/disguises/regex.json
uv run scanarena report results --disguises results/disguises
```

With `--disguises`, the report adds a table with the share of each scanner's catches that it still flags in disguise. `--only` picks some of the disguises, for example `--only vouch --only instruct`.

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

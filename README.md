# scanarena

Benchmark harness for AI agent security scanners. Point it at a labeled set of agent skills or MCP servers, pick a scanner, and get precision, recall and false-positive rate.

Early work in progress.

## Quick start

```sh
uv sync
uv run scanarena run tests/data --verbose
```

## Dataset layout

```
my-dataset/
  benign/
    some-skill/        # a folder...
    another-skill.md   # ...or a single file
  malicious/
    ...
```

Each entry under `benign/` or `malicious/` is one sample. Samples are only read, never executed.

## Scanners

| name    | description                                   |
|---------|-----------------------------------------------|
| `regex` | Baseline: flags a sample when any rule matches |

List them with `scanarena scanners`.

import json
import re
import webbrowser
from collections import defaultdict
from pathlib import Path

import typer

from scanarena import evasion
from scanarena.dataset import load_dataset, sample_dataset
from scanarena.report import leaderboard, load_results, render
from scanarena.runner import RunResult, run
from scanarena.scanners import SCANNERS, get_scanner
from scanarena.sources import SOURCES

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.command()
def scanners(
    offline: bool = typer.Option(False, "--offline", help="Only scanners that need no API key"),
) -> None:
    """List available scanners."""
    for name, scanner in SCANNERS.items():
        if not offline or getattr(scanner, "offline", True):
            typer.echo(name)


@app.command("run")
def run_cmd(
    dataset: Path = typer.Argument(..., exists=True, file_okay=False, help="Dataset folder"),
    scanner: str = typer.Option("regex", "--scanner", "-s"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write results as JSON"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show misclassified samples"),
    by_category: bool = typer.Option(False, "--by-category", "-c", help="Show recall per attack category"),
) -> None:
    """Run a scanner over a dataset and report detection metrics."""
    try:
        selected = get_scanner(scanner)
    except KeyError as e:
        raise typer.BadParameter(str(e).strip("'\""))
    try:
        result = run(selected, load_dataset(dataset), dataset.resolve().name)
    except ValueError as e:
        raise typer.BadParameter(str(e))
    except RuntimeError as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(1)

    _print_summary(result, verbose)
    if by_category:
        _print_categories(result)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        typer.echo(f"\nresults written to {output}")


@app.command()
def fetch(
    name: str = typer.Argument(..., help=f"Dataset to download: {', '.join(SOURCES)}"),
    dest: Path | None = typer.Option(None, "--dest", "-d", help="Target folder, defaults to datasets/<name>"),
) -> None:
    """Download a public dataset of labeled skills."""
    if name not in SOURCES:
        raise typer.BadParameter(f"unknown dataset '{name}', available: {', '.join(SOURCES)}")
    dest = dest or Path("datasets") / name
    typer.echo(f"downloading {name} into {dest}...")
    try:
        count = SOURCES[name](dest)
    except RuntimeError as e:
        typer.echo(f"error: {e}", err=True)
        raise typer.Exit(1)
    typer.echo(f"{count} samples ready, run: scanarena run {dest.as_posix()}")


@app.command()
def subset(
    dataset: Path = typer.Argument(..., exists=True, file_okay=False),
    dest: Path = typer.Argument(..., help="Folder for the subset, replaced if it exists"),
    size: int = typer.Option(1000, "--size", "-n", help="Total samples, half malicious and half benign"),
    seed: int = typer.Option(1, "--seed"),
) -> None:
    """Copy a balanced random sample of a dataset, for scanners too slow or costly to run on all of it."""
    count = sample_dataset(dataset, dest, size, seed)
    typer.echo(f"{count} samples ready in {dest}")


@app.command()
def disguise(
    dataset: Path = typer.Argument(..., exists=True, file_okay=False, help="Dataset to take malicious skills from"),
    dest: Path = typer.Argument(..., help="Folder for the disguised dataset, replaced if it exists"),
    size: int = typer.Option(500, "--size", "-n", help="How many malicious skills to disguise"),
    seed: int = typer.Option(1, "--seed"),
    only: list[str] = typer.Option([], "--only", help="Use only these disguises"),
) -> None:
    """Build disguised copies of malicious skills, to test scanners against evasion."""
    unknown = set(only) - set(evasion.DISGUISES)
    if unknown:
        raise typer.BadParameter(f"unknown disguise: {', '.join(sorted(unknown))}")
    count = evasion.build(dataset, dest, size, seed, only)
    typer.echo(f"{count} samples ready in {dest}, disguises: {', '.join(only or evasion.DISGUISES)}")


@app.command()
def report(
    paths: list[Path] = typer.Argument(..., exists=True, help="Result JSON files or folders containing them"),
    output: Path = typer.Option(Path("report.html"), "--output", "-o"),
    open_browser: bool = typer.Option(True, "--open/--no-open", help="Open the report in the browser"),
    markdown: bool = typer.Option(False, "--markdown", help="Print the standings as a Markdown table instead"),
    disguised: Path | None = typer.Option(None, "--disguises", exists=True, help="Results on a disguised dataset"),
    ai: Path | None = typer.Option(None, "--ai", exists=True, help="Results of AI-assisted scanners on a subset"),
    talked: Path | None = typer.Option(None, "--ai-disguises", exists=True, help="Results on skills disguised to fool AI judges"),
) -> None:
    """Build an HTML report from one or more run results."""
    try:
        runs = load_results(paths)
        disguised_runs = load_results([disguised]) if disguised else None
        ai_runs = load_results([ai]) if ai else None
        talked_runs = load_results([talked]) if talked else None
    except ValueError as e:
        raise typer.BadParameter(str(e))
    if markdown:
        typer.echo(leaderboard(runs))
        return

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(runs, disguised_runs, ai_runs, talked_runs), encoding="utf-8")
    typer.echo(f"report written to {output}")
    if open_browser:
        webbrowser.open(output.resolve().as_uri())


def _print_summary(result: RunResult, verbose: bool) -> None:
    m = result.metrics.summary()
    typer.echo(f"scanner   {result.scanner}")
    typer.echo(f"samples   {len(result.results)}")
    typer.echo(f"tp/fp/tn/fn  {m['tp']}/{m['fp']}/{m['tn']}/{m['fn']}")
    for key in ("precision", "recall", "f1", "fpr"):
        typer.echo(f"{key:<10}{m[key]:.3f}")

    if verbose:
        missed = [r for r in result.results if not r.correct]
        if missed:
            typer.echo("\nmisclassified:")
        for r in missed:
            kind = "false positive" if r.verdict.malicious else "false negative"
            typer.echo(f"  {r.sample.id}  ({kind})")



def _print_categories(result: RunResult) -> None:
    caught = defaultdict(lambda: [0, 0])
    for r in result.results:
        if r.sample.malicious:
            caught[r.sample.category or "uncategorized"][0] += r.verdict.malicious
            caught[r.sample.category or "uncategorized"][1] += 1

    typer.echo("\nrecall by category:")
    width = max(map(len, caught), default=0) + 2
    for category, (hits, total) in sorted(caught.items(), key=lambda kv: _natural_key(kv[0])):
        typer.echo(f"  {category:<{width}}{hits / total:.3f}  ({hits}/{total})")


def _natural_key(text: str) -> list:
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", text)]

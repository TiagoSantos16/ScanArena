import json
import webbrowser
from pathlib import Path

import typer

from scanarena.dataset import load_dataset
from scanarena.report import load_results, render
from scanarena.runner import RunResult, run
from scanarena.scanners import SCANNERS, get_scanner

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.command()
def scanners() -> None:
    """List available scanners."""
    for name in SCANNERS:
        typer.echo(name)


@app.command("run")
def run_cmd(
    dataset: Path = typer.Argument(..., exists=True, file_okay=False, help="Dataset folder"),
    scanner: str = typer.Option("regex", "--scanner", "-s"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write results as JSON"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show misclassified samples"),
) -> None:
    """Run a scanner over a dataset and report detection metrics."""
    try:
        result = run(get_scanner(scanner), load_dataset(dataset), dataset.resolve().name)
    except (KeyError, ValueError) as e:
        raise typer.BadParameter(str(e).strip("'\""))

    _print_summary(result, verbose)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        typer.echo(f"\nresults written to {output}")


@app.command()
def report(
    paths: list[Path] = typer.Argument(..., exists=True, help="Result JSON files or folders containing them"),
    output: Path = typer.Option(Path("report.html"), "--output", "-o"),
    open_browser: bool = typer.Option(True, "--open/--no-open", help="Open the report in the browser"),
) -> None:
    """Build an HTML report from one or more run results."""
    try:
        runs = load_results(paths)
    except ValueError as e:
        raise typer.BadParameter(str(e))

    output.write_text(render(runs), encoding="utf-8")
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


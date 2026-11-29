from __future__ import annotations
import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .aws import create_context
from .core.scope import load_scope, enforce_identity, enforce_region, ScopeError
from .modules.recon import identity, run_recon, lambda_inventory
from .modules.lambda_analysis import analyze_lambda
from .modules.iam_analysis import analyze_iam, escalation_candidates
from .modules.s3_analysis import analyze_s3
from .intelligence.attack_paths import discover_paths

app = typer.Typer(name="cloudbreak", help="Offensive AWS CTF toolkit for explicitly authorized environments.")
lambda_app = typer.Typer(help="Lambda reconnaissance and attack-surface analysis.")
iam_app = typer.Typer(help="IAM identity and privilege-escalation analysis.")
s3_app = typer.Typer(help="S3 access-control analysis.")
paths_app = typer.Typer(help="Correlate findings into candidate attack paths.")
app.add_typer(lambda_app, name="lambda")
app.add_typer(iam_app, name="iam")
app.add_typer(s3_app, name="s3")
app.add_typer(paths_app, name="paths")
console = Console()


def save_or_print(data, output: Optional[Path]):
    rendered = json.dumps(data, indent=2, default=str)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Saved:[/green] {output.resolve()}")
    else:
        console.print_json(rendered)


def setup(profile, region, scope_path):
    try:
        scope = load_scope(scope_path)
        ctx = create_context(profile=profile, region=region or scope["regions"][0])
        ident = identity(ctx)
        enforce_identity(ident, scope)
        selected = region or scope["regions"][0]
        enforce_region(selected, scope)
        return ctx, scope, ident
    except (ScopeError, RuntimeError) as exc:
        console.print(f"[red]Scope/session validation failed:[/red] {exc}")
        raise typer.Exit(code=2)


def selected_regions(ctx, scope, all_regions):
    if not all_regions:
        return [ctx.region]
    # Do not expand beyond the explicitly configured region allowlist.
    return scope["regions"]


@app.callback()
def main():
    """CloudBreak: authorized AWS offensive reconnaissance and analysis."""
    pass


@app.command()
def version():
    console.print(f"CloudBreak {__version__}")


@app.command()
def identity_cmd(
    profile: Optional[str] = typer.Option(None, "--profile", "-p"),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
):
    """Check AWS caller identity without performing resource enumeration."""
    try:
        ctx = create_context(profile, region)
        console.print_json(json.dumps(identity(ctx), indent=2))
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)


@app.command()
def recon(
    scope: Path = typer.Option(..., "--scope", help="Competition scope YAML file."),
    profile: Optional[str] = typer.Option(None, "--profile", "-p"),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
    all_regions: bool = typer.Option(False, "--all-regions", help="Scan all regions listed in scope."),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
):
    """Enumerate scoped account identity, IAM roles, S3 buckets and Lambda functions."""
    ctx, cfg, _ = setup(profile, region, scope)
    regions = selected_regions(ctx, cfg, all_regions)
    save_or_print(run_recon(ctx, regions), output)


@lambda_app.command("enumerate")
def lambda_enumerate(
    scope: Path = typer.Option(..., "--scope"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p"),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
):
    ctx, cfg, _ = setup(profile, region, scope)
    data = lambda_inventory(ctx, ctx.region)
    save_or_print(data, output)


@lambda_app.command("analyze")
def lambda_analyze(
    scope: Path = typer.Option(..., "--scope"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p"),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
):
    """Inspect Lambda configuration metadata; never reads environment variable values."""
    ctx, cfg, _ = setup(profile, region, scope)
    save_or_print(analyze_lambda(ctx, ctx.region), output)


@iam_app.command("analyze")
def iam_analyze(
    scope: Path = typer.Option(..., "--scope"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p"),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
):
    ctx, cfg, _ = setup(profile, region, scope)
    save_or_print(analyze_iam(ctx), output)


@iam_app.command("escalation-paths")
def iam_escalation(
    scope: Path = typer.Option(..., "--scope"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p"),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
):
    """Report heuristic high-impact IAM permissions; findings require manual validation."""
    ctx, cfg, _ = setup(profile, region, scope)
    analysis = analyze_iam(ctx)
    save_or_print({"candidate_escalation_findings": escalation_candidates(analysis)}, output)


@s3_app.command("analyze")
def s3_analyze(
    scope: Path = typer.Option(..., "--scope"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p"),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
):
    ctx, cfg, _ = setup(profile, region, scope)
    save_or_print(analyze_s3(ctx), output)


@paths_app.command("discover")
def paths_discover(
    scope: Path = typer.Option(..., "--scope"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p"),
    region: Optional[str] = typer.Option(None, "--region", "-r"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
):
    """Run Lambda, IAM and S3 analysis and correlate candidate attack paths."""
    ctx, cfg, _ = setup(profile, region, scope)
    lam = analyze_lambda(ctx, ctx.region)
    iam = analyze_iam(ctx)
    s3 = analyze_s3(ctx)
    save_or_print({
        "lambda_analysis": lam, "iam_analysis": iam, "s3_analysis": s3,
        "candidate_attack_paths": discover_paths(lam, iam, s3),
        "disclaimer": "Heuristic leads only; not proof of exploitability."
    }, output)


if __name__ == "__main__":
    app()

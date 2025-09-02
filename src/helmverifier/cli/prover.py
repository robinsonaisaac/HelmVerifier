"""
Prover CLI for HelmVerifier.

The prover CLI allows organizations to submit data and rules for
zero-knowledge verification.
"""

import asyncio
import base64
import json
import uuid
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from rich.table import Table

from ..core.models import VerificationRequest, VerificationOptions
from ..core.verifier import VerificationEngine
from ..utils.logging import get_logger

app = typer.Typer(help="Prover commands - submit verification requests")
console = Console()
logger = get_logger(__name__)


@app.command("submit")
def submit_verification(
    data_file: Path = typer.Argument(..., help="Path to data file to verify"),
    rules: str = typer.Argument(..., help="Verification rules in natural language"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output file for results"),
    prover_id: str = typer.Option("cli-user", "--prover-id", help="Prover identifier"),
    confidence_threshold: float = typer.Option(
        0.8, "--confidence", "-c", help="Minimum confidence threshold"
    ),
    require_consensus: bool = typer.Option(
        True, "--consensus/--no-consensus", help="Require multi-model consensus"
    ),
    timeout: int = typer.Option(60, "--timeout", "-t", help="Timeout in seconds"),
    format: str = typer.Option("json", "--format", "-f", help="Output format (json, table)"),
) -> None:
    """Submit a verification request."""

    if not data_file.exists():
        console.print(f"❌ Data file not found: {data_file}", style="red")
        raise typer.Exit(1)

    if data_file.stat().st_size > 100 * 1024 * 1024:  # 100MB limit
        console.print("❌ Data file exceeds 100MB limit", style="red")
        raise typer.Exit(1)

    console.print(f"📋 Starting verification request", style="blue")
    console.print(f"   Data file: {data_file}")
    console.print(f"   Rules: {rules}")
    console.print(f"   Prover ID: {prover_id}")

    try:
        # Read and encode data
        with open(data_file, "rb") as f:
            data_bytes = f.read()

        encoded_data = base64.b64encode(data_bytes).decode("utf-8")

        # Create verification request
        request = VerificationRequest(
            data=encoded_data,
            rules=rules,
            prover_id=prover_id,
            request_id=str(uuid.uuid4()),
            options=VerificationOptions(
                confidence_threshold=confidence_threshold,
                require_consensus=require_consensus,
                timeout_seconds=timeout,
            ),
        )

        # Submit verification
        with Progress(
            SpinnerColumn(), TextColumn("[progress.description]{task.description}"), console=console
        ) as progress:

            task = progress.add_task("🔍 Processing verification...", total=None)

            # Run verification
            result = asyncio.run(_submit_verification_async(request))

            progress.update(task, description="✅ Verification completed")

        # Display results
        _display_results(result, format)

        # Save results if requested
        if output:
            _save_results(result, output)
            console.print(f"💾 Results saved to {output}", style="green")

    except Exception as e:
        console.print(f"❌ Verification failed: {e}", style="red")
        logger.error(f"Verification failed: {e}")
        raise typer.Exit(1)


@app.command("batch")
def batch_verification(
    config_file: Path = typer.Argument(..., help="Path to batch configuration file"),
    output_dir: Optional[Path] = typer.Option(
        None, "--output-dir", "-o", help="Output directory for results"
    ),
    parallel: int = typer.Option(1, "--parallel", "-p", help="Number of parallel verifications"),
) -> None:
    """Run batch verification from configuration file."""

    if not config_file.exists():
        console.print(f"❌ Config file not found: {config_file}", style="red")
        raise typer.Exit(1)

    try:
        # Load batch configuration
        with open(config_file, "r") as f:
            batch_config = json.load(f)

        verifications = batch_config.get("verifications", [])
        if not verifications:
            console.print("❌ No verifications found in config file", style="red")
            raise typer.Exit(1)

        console.print(f"📦 Starting batch verification of {len(verifications)} items")

        # Run batch verification
        results = asyncio.run(_run_batch_verification(verifications, parallel))

        # Display summary
        _display_batch_summary(results)

        # Save results if requested
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            for i, result in enumerate(results):
                output_file = output_dir / f"result_{i+1}_{result.verification_id}.json"
                _save_results(result, output_file)

            console.print(f"💾 Batch results saved to {output_dir}", style="green")

    except Exception as e:
        console.print(f"❌ Batch verification failed: {e}", style="red")
        logger.error(f"Batch verification failed: {e}")
        raise typer.Exit(1)


@app.command("status")
def check_status(
    verification_id: str = typer.Argument(..., help="Verification ID to check"),
) -> None:
    """Check the status of a verification request."""

    # For now, this is a placeholder - in a full implementation,
    # this would query the API server for verification status
    console.print(f"🔍 Checking status for verification: {verification_id}")
    console.print("⚠️  Status checking not implemented in CLI-only mode", style="yellow")
    console.print("💡 Use the API server for persistent verification tracking", style="blue")


async def _submit_verification_async(request: VerificationRequest):
    """Submit verification request asynchronously."""

    engine = VerificationEngine()
    result = await engine.verify(request)
    return result


async def _run_batch_verification(verifications: list, parallel: int = 1):
    """Run batch verification with parallelism."""

    engine = VerificationEngine()

    # Create verification requests
    requests = []
    for i, verification in enumerate(verifications):
        # Read data file
        data_file = Path(verification["data_file"])
        if not data_file.exists():
            console.print(f"❌ Data file not found: {data_file}", style="red")
            continue

        with open(data_file, "rb") as f:
            data_bytes = f.read()

        encoded_data = base64.b64encode(data_bytes).decode("utf-8")

        request = VerificationRequest(
            data=encoded_data,
            rules=verification["rules"],
            prover_id=verification.get("prover_id", f"batch-{i+1}"),
            request_id=str(uuid.uuid4()),
            options=VerificationOptions(
                confidence_threshold=verification.get("confidence_threshold", 0.8),
                require_consensus=verification.get("require_consensus", True),
                timeout_seconds=verification.get("timeout", 60),
            ),
        )
        requests.append(request)

    # Run verifications with limited concurrency
    semaphore = asyncio.Semaphore(parallel)

    async def verify_with_semaphore(request):
        async with semaphore:
            return await engine.verify(request)

    # Execute all verifications
    results = await asyncio.gather(
        *[verify_with_semaphore(req) for req in requests], return_exceptions=True
    )

    # Filter out exceptions
    successful_results = [r for r in results if not isinstance(r, Exception)]

    return successful_results


def _display_results(result, format: str) -> None:
    """Display verification results."""

    if format == "json":
        # JSON output
        result_dict = result.dict()
        console.print(json.dumps(result_dict, indent=2, default=str))

    elif format == "table":
        # Table output
        table = Table(title="Verification Results")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")

        # Main results
        compliance_icon = "✅" if result.compliance_achieved else "❌"
        table.add_row("Compliance", f"{compliance_icon} {result.compliance_achieved}")
        table.add_row("Confidence", f"{result.confidence:.1%}")
        table.add_row("Risk Level", result.risk_level.value)
        table.add_row("Summary", result.summary)

        # Details
        if result.details:
            table.add_row("Controls Passed", str(result.details.controls_passed))
            table.add_row("Controls Failed", str(result.details.controls_failed))
            table.add_row("Controls Total", str(result.details.controls_total))

            if result.details.processing_time_ms:
                table.add_row("Processing Time", f"{result.details.processing_time_ms:.0f} ms")

        # Metadata
        table.add_row("Verification ID", result.verification_id)
        if result.completed_at:
            table.add_row("Completed", result.completed_at.strftime("%Y-%m-%d %H:%M:%S"))

        console.print(table)

    else:
        console.print(f"❌ Unknown format: {format}", style="red")


def _display_batch_summary(results: list) -> None:
    """Display batch verification summary."""

    total = len(results)
    compliant = sum(1 for r in results if r.compliance_achieved)
    non_compliant = total - compliant

    avg_confidence = sum(r.confidence for r in results) / total if results else 0

    # Summary panel
    summary_text = f"""
    Total Verifications: {total}
    ✅ Compliant: {compliant}
    ❌ Non-Compliant: {non_compliant}
    📊 Average Confidence: {avg_confidence:.1%}
    """

    console.print(Panel(summary_text, title="Batch Verification Summary", border_style="blue"))

    # Details table
    table = Table(title="Individual Results")
    table.add_column("#", style="cyan", width=3)
    table.add_column("Compliance", style="white", width=12)
    table.add_column("Confidence", style="white", width=12)
    table.add_column("Risk Level", style="white", width=10)
    table.add_column("Summary", style="white")

    for i, result in enumerate(results[:10]):  # Show first 10
        compliance_icon = "✅" if result.compliance_achieved else "❌"
        table.add_row(
            str(i + 1),
            f"{compliance_icon} {result.compliance_achieved}",
            f"{result.confidence:.1%}",
            result.risk_level.value,
            result.summary[:50] + "..." if len(result.summary) > 50 else result.summary,
        )

    if len(results) > 10:
        table.add_row("...", f"... and {len(results) - 10} more", "", "", "")

    console.print(table)


def _save_results(result, output_file: Path) -> None:
    """Save verification results to file."""

    output_file.parent.mkdir(parents=True, exist_ok=True)

    with open(output_file, "w") as f:
        json.dump(result.dict(), f, indent=2, default=str)


if __name__ == "__main__":
    app()

"""
Verifier CLI for HelmVerifier.

The verifier CLI allows third parties to view verification results
and attestations without accessing sensitive data.
"""

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from ..utils.logging import get_logger

app = typer.Typer(help="Verifier commands - view verification results")
console = Console()
logger = get_logger(__name__)


@app.command("view")
def view_results(
    result_file: Path = typer.Argument(..., help="Path to verification result file"),
    format: str = typer.Option(
        "table", "--format", "-f", help="Output format (table, json, summary)"
    ),
    show_attestation: bool = typer.Option(
        False, "--attestation", help="Show cryptographic attestation"
    ),
) -> None:
    """View verification results."""

    if not result_file.exists():
        console.print(f"❌ Result file not found: {result_file}", style="red")
        raise typer.Exit(1)

    try:
        # Load results
        with open(result_file, "r") as f:
            result_data = json.load(f)

        # Display based on format
        if format == "json":
            console.print(json.dumps(result_data, indent=2))
        elif format == "table":
            _display_table_results(result_data)
        elif format == "summary":
            _display_summary_results(result_data)
        else:
            console.print(f"❌ Unknown format: {format}", style="red")
            raise typer.Exit(1)

        # Show attestation if requested
        if show_attestation and result_data.get("attestation"):
            _display_attestation(result_data["attestation"])

    except Exception as e:
        console.print(f"❌ Failed to view results: {e}", style="red")
        raise typer.Exit(1)


@app.command("validate")
def validate_attestation(
    result_file: Path = typer.Argument(..., help="Path to verification result file"),
    verify_signature: bool = typer.Option(
        False, "--verify-signature", help="Verify cryptographic signature"
    ),
) -> None:
    """Validate verification attestation."""

    if not result_file.exists():
        console.print(f"❌ Result file not found: {result_file}", style="red")
        raise typer.Exit(1)

    try:
        # Load results
        with open(result_file, "r") as f:
            result_data = json.load(f)

        attestation = result_data.get("attestation")
        if not attestation:
            console.print("❌ No attestation found in result file", style="red")
            raise typer.Exit(1)

        # Basic validation
        required_fields = ["signature", "timestamp", "environment_hash", "model_version", "nonce"]
        missing_fields = [field for field in required_fields if field not in attestation]

        if missing_fields:
            console.print(
                f"❌ Missing attestation fields: {', '.join(missing_fields)}", style="red"
            )
            raise typer.Exit(1)

        console.print("✅ Attestation structure is valid", style="green")

        # Display attestation details
        table = Table(title="Attestation Validation")
        table.add_column("Field", style="cyan")
        table.add_column("Status", style="white")
        table.add_column("Value", style="white")

        for field in required_fields:
            value = attestation[field]
            if field == "signature":
                value = f"{value[:16]}...{value[-8:]}"  # Truncate for display

            table.add_row(field.replace("_", " ").title(), "✅ Present", str(value))

        console.print(table)

        if verify_signature:
            # In a full implementation, this would verify the cryptographic signature
            console.print("⚠️  Signature verification not implemented in this demo", style="yellow")
            console.print("💡 In production, this would verify against trusted keys", style="blue")

    except Exception as e:
        console.print(f"❌ Attestation validation failed: {e}", style="red")
        raise typer.Exit(1)


@app.command("compare")
def compare_results(
    result1: Path = typer.Argument(..., help="First result file"),
    result2: Path = typer.Argument(..., help="Second result file"),
    fields: Optional[str] = typer.Option(
        None, "--fields", help="Comma-separated fields to compare"
    ),
) -> None:
    """Compare two verification results."""

    if not result1.exists():
        console.print(f"❌ First result file not found: {result1}", style="red")
        raise typer.Exit(1)

    if not result2.exists():
        console.print(f"❌ Second result file not found: {result2}", style="red")
        raise typer.Exit(1)

    try:
        # Load both results
        with open(result1, "r") as f:
            data1 = json.load(f)

        with open(result2, "r") as f:
            data2 = json.load(f)

        # Define fields to compare
        compare_fields = ["compliance_achieved", "confidence", "risk_level", "summary"]

        if fields:
            compare_fields = [f.strip() for f in fields.split(",")]

        # Create comparison table
        table = Table(title="Result Comparison")
        table.add_column("Field", style="cyan")
        table.add_column(f"Result 1 ({result1.name})", style="blue")
        table.add_column(f"Result 2 ({result2.name})", style="green")
        table.add_column("Match", style="white")

        matches = 0
        total_fields = len(compare_fields)

        for field in compare_fields:
            value1 = data1.get(field, "N/A")
            value2 = data2.get(field, "N/A")

            # Truncate long values
            if isinstance(value1, str) and len(value1) > 50:
                value1 = value1[:50] + "..."
            if isinstance(value2, str) and len(value2) > 50:
                value2 = value2[:50] + "..."

            match = value1 == value2
            if match:
                matches += 1

            match_icon = "✅" if match else "❌"
            table.add_row(field, str(value1), str(value2), match_icon)

        console.print(table)

        # Summary
        match_percentage = (matches / total_fields) * 100 if total_fields > 0 else 0
        summary_text = f"""
        Fields Compared: {total_fields}
        Matches: {matches}
        Differences: {total_fields - matches}
        Match Rate: {match_percentage:.1f}%
        """

        style = "green" if match_percentage >= 80 else "yellow" if match_percentage >= 50 else "red"
        console.print(Panel(summary_text, title="Comparison Summary", border_style=style))

    except Exception as e:
        console.print(f"❌ Comparison failed: {e}", style="red")
        raise typer.Exit(1)


@app.command("audit")
def audit_trail(
    result_file: Path = typer.Argument(..., help="Path to verification result file"),
    show_hashes: bool = typer.Option(False, "--show-hashes", help="Show data and rules hashes"),
) -> None:
    """Display audit trail information."""

    if not result_file.exists():
        console.print(f"❌ Result file not found: {result_file}", style="red")
        raise typer.Exit(1)

    try:
        # Load results
        with open(result_file, "r") as f:
            result_data = json.load(f)

        # Display audit information
        console.print(Panel("Audit Trail Information", style="blue"))

        table = Table()
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")

        # Basic audit fields
        audit_fields = [
            ("Verification ID", result_data.get("verification_id")),
            ("Request ID", result_data.get("request_id")),
            ("Status", result_data.get("status")),
            ("Started At", result_data.get("started_at")),
            ("Completed At", result_data.get("completed_at")),
        ]

        if show_hashes:
            audit_fields.extend(
                [
                    ("Data Hash", result_data.get("data_hash")),
                    ("Rules Hash", result_data.get("rules_hash")),
                ]
            )

        for field, value in audit_fields:
            if value:
                if field in ["Started At", "Completed At"]:
                    # Format timestamp
                    from datetime import datetime

                    try:
                        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
                        value = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                    except (ValueError, TypeError) as e:
                        # Keep original value if parsing fails
                        logger.debug(f"Failed to parse date {value}: {e}")

                table.add_row(field, str(value))

        console.print(table)

        # Processing details
        details = result_data.get("details", {})
        if details:
            console.print("\n📊 Processing Details")

            details_table = Table()
            details_table.add_column("Metric", style="cyan")
            details_table.add_column("Value", style="white")

            if details.get("processing_time_ms"):
                details_table.add_row("Processing Time", f"{details['processing_time_ms']:.0f} ms")

            if details.get("model_consensus") is not None:
                consensus_icon = "✅" if details["model_consensus"] else "❌"
                details_table.add_row(
                    "Model Consensus", f"{consensus_icon} {details['model_consensus']}"
                )

            console.print(details_table)

    except Exception as e:
        console.print(f"❌ Failed to display audit trail: {e}", style="red")
        raise typer.Exit(1)


def _display_table_results(result_data: dict) -> None:
    """Display results in table format."""

    # Main results table
    table = Table(title="Verification Results")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")

    # Compliance result with icon
    compliance = result_data.get("compliance_achieved", False)
    compliance_icon = "✅" if compliance else "❌"
    table.add_row("Compliance Achieved", f"{compliance_icon} {compliance}")

    # Confidence with percentage
    confidence = result_data.get("confidence", 0)
    table.add_row("Confidence Score", f"{confidence:.1%}")

    # Risk level with styling
    risk_level = result_data.get("risk_level", "UNKNOWN")
    risk_style = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "orange", "CRITICAL": "red"}.get(
        risk_level, "white"
    )

    risk_text = Text(risk_level, style=risk_style)
    table.add_row("Risk Level", risk_text)

    # Summary
    summary = result_data.get("summary", "No summary available")
    table.add_row("Summary", summary)

    # Processing details
    details = result_data.get("details", {})
    if details:
        table.add_row("Controls Passed", str(details.get("controls_passed", 0)))
        table.add_row("Controls Failed", str(details.get("controls_failed", 0)))
        table.add_row("Controls Total", str(details.get("controls_total", 0)))

    console.print(table)


def _display_summary_results(result_data: dict) -> None:
    """Display results in summary format."""

    compliance = result_data.get("compliance_achieved", False)
    confidence = result_data.get("confidence", 0)
    risk_level = result_data.get("risk_level", "UNKNOWN")

    # Create summary text
    compliance_text = "COMPLIANT" if compliance else "NON-COMPLIANT"
    compliance_style = "green" if compliance else "red"

    summary_text = f"""
    🔍 Verification Summary
    
    Status: {compliance_text}
    Confidence: {confidence:.1%}
    Risk Level: {risk_level}
    
    {result_data.get('summary', 'No summary available')}
    """

    console.print(Panel(summary_text, border_style=compliance_style))


def _display_attestation(attestation: dict) -> None:
    """Display cryptographic attestation."""

    console.print("\n🔐 Cryptographic Attestation")

    table = Table()
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Signature", f"{attestation['signature'][:32]}...")
    table.add_row("Timestamp", attestation.get("timestamp", "N/A"))
    table.add_row("Environment Hash", attestation.get("environment_hash", "N/A"))
    table.add_row("Model Version", attestation.get("model_version", "N/A"))
    table.add_row("Nonce", attestation.get("nonce", "N/A"))

    console.print(table)


if __name__ == "__main__":
    app()

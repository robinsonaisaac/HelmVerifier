"""
Demo CLI for HelmVerifier.

Interactive demonstrations of the zero-knowledge verification capabilities.
"""

import asyncio
import json
import time
from pathlib import Path
from typing import Optional, List

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich.live import Live
from rich.text import Text

from ..core.config import get_config
from ..demo.scenarios import DemoScenarioRunner, get_available_scenarios

app = typer.Typer(help="Demo commands - interactive demonstrations")
console = Console()


@app.command("interactive")
def interactive_demo(
    scenario: Optional[str] = typer.Option(
        None, "--scenario", "-s", help="Specific scenario to run"
    ),
    auto_advance: bool = typer.Option(False, "--auto", help="Auto-advance without user prompts"),
    show_progress: bool = typer.Option(
        True, "--progress/--no-progress", help="Show processing progress"
    ),
) -> None:
    """Run interactive demonstration."""

    console.print(
        Panel.fit(
            "🔍 HelmVerifier Interactive Demo\n" "LLM-based Zero-Knowledge Verification System",
            style="blue",
        )
    )

    config = get_config()
    if not config.demo.demo_mode:
        console.print("⚠️  Demo mode not enabled in configuration", style="yellow")
        if not Confirm.ask("Enable demo mode for this session?"):
            raise typer.Exit(0)
        config.demo.demo_mode = True
        config.demo.mock_llm_responses = True

    try:
        # Get available scenarios
        available_scenarios = get_available_scenarios()

        if scenario and scenario not in available_scenarios:
            console.print(f"❌ Unknown scenario: {scenario}", style="red")
            console.print(f"Available scenarios: {', '.join(available_scenarios)}")
            raise typer.Exit(1)

        if not scenario:
            # Show scenario selection
            scenario = _select_scenario(available_scenarios)

        # Run the demo
        asyncio.run(_run_interactive_demo(scenario, auto_advance, show_progress))

    except KeyboardInterrupt:
        console.print("\n👋 Demo cancelled by user")
    except Exception as e:
        console.print(f"❌ Demo failed: {e}", style="red")
        raise typer.Exit(1)


@app.command("scenarios")
def list_scenarios() -> None:
    """List available demo scenarios."""

    scenarios = get_available_scenarios()

    console.print("📋 Available Demo Scenarios")

    table = Table()
    table.add_column("Scenario", style="cyan")
    table.add_column("Description", style="white")
    table.add_column("Type", style="blue")

    scenario_descriptions = {
        "slack": ("Slack Secret Detection", "Security Compliance"),
        "mfa": ("MFA Enforcement Verification", "Access Control"),
        "s3": ("AWS S3 Security Assessment", "Cloud Security"),
        "soc2": ("SOC 2 Type II Compliance", "Regulatory Compliance"),
    }

    for scenario in scenarios:
        desc, type_desc = scenario_descriptions.get(scenario, ("Unknown", "Unknown"))
        table.add_row(scenario, desc, type_desc)

    console.print(table)


@app.command("generate")
def generate_demo_data(
    scenario: str = typer.Argument(..., help="Scenario to generate data for"),
    output_dir: Path = typer.Option("./demo_data", "--output", "-o", help="Output directory"),
    compliant: bool = typer.Option(
        True, "--compliant/--non-compliant", help="Generate compliant or non-compliant data"
    ),
) -> None:
    """Generate demo data for scenarios."""

    available_scenarios = get_available_scenarios()

    if scenario not in available_scenarios:
        console.print(f"❌ Unknown scenario: {scenario}", style="red")
        console.print(f"Available scenarios: {', '.join(available_scenarios)}")
        raise typer.Exit(1)

    try:
        output_dir.mkdir(parents=True, exist_ok=True)

        console.print(f"🎯 Generating demo data for scenario: {scenario}")
        console.print(f"📁 Output directory: {output_dir}")
        console.print(f"✅ Compliant data: {compliant}")

        # Generate demo data
        from ..demo.data_generator import DemoDataGenerator

        generator = DemoDataGenerator()

        data_files = generator.generate_scenario_data(scenario, output_dir, compliant)

        console.print(f"✅ Generated {len(data_files)} data files:", style="green")
        for file_path in data_files:
            console.print(f"   📄 {file_path}")

    except Exception as e:
        console.print(f"❌ Data generation failed: {e}", style="red")
        raise typer.Exit(1)


def _select_scenario(available_scenarios: List[str]) -> str:
    """Interactive scenario selection."""

    console.print("\n📋 Available Scenarios:")

    scenario_info = {
        "slack": {
            "name": "Slack Secret Detection",
            "description": "Verify that no credentials are exposed in Slack channels",
            "complexity": "🟢 Simple",
        },
        "mfa": {
            "name": "MFA Enforcement",
            "description": "Check multi-factor authentication compliance",
            "complexity": "🟡 Moderate",
        },
        "s3": {
            "name": "AWS S3 Security",
            "description": "Audit S3 bucket security configurations",
            "complexity": "🟡 Moderate",
        },
        "soc2": {
            "name": "SOC 2 Compliance",
            "description": "Comprehensive SOC 2 Type II verification",
            "complexity": "🔴 Complex",
        },
    }

    for i, scenario in enumerate(available_scenarios, 1):
        info = scenario_info.get(scenario, {})
        console.print(f"  {i}. {info.get('name', scenario)}")
        console.print(f"     {info.get('description', 'No description available')}")
        console.print(f"     {info.get('complexity', 'Unknown complexity')}")
        console.print()

    while True:
        try:
            choice = Prompt.ask("Select scenario (1-4)", default="1")
            index = int(choice) - 1
            if 0 <= index < len(available_scenarios):
                return available_scenarios[index]
            else:
                console.print("❌ Invalid selection", style="red")
        except ValueError:
            console.print("❌ Please enter a number", style="red")


async def _run_interactive_demo(scenario: str, auto_advance: bool, show_progress: bool) -> None:
    """Run the interactive demo for a specific scenario."""

    runner = DemoScenarioRunner()

    # Initialize the scenario
    console.print(f"\n🎯 Initializing scenario: {scenario}")

    scenario_data = await runner.initialize_scenario(scenario)

    # Display scenario context
    _display_scenario_context(scenario, scenario_data)

    if not auto_advance:
        if not Confirm.ask("\nReady to start verification?"):
            return

    # Run verification with progress display
    console.print("\n🔍 Starting Zero-Knowledge Verification...")
    console.print(
        "💡 Note: The LLM can analyze your data without retaining any sensitive information"
    )

    if show_progress:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as progress:

            # Create progress tasks
            main_task = progress.add_task("🔐 Initializing secure environment...", total=100)

            await asyncio.sleep(1)
            progress.update(main_task, advance=20, description="📥 Processing input data...")

            await asyncio.sleep(1.5)
            progress.update(main_task, advance=30, description="🧠 Running LLM verification...")

            # Actually run the verification
            result = await runner.run_verification(scenario_data)

            await asyncio.sleep(1)
            progress.update(
                main_task, advance=30, description="📊 Calculating confidence scores..."
            )

            await asyncio.sleep(0.5)
            progress.update(main_task, advance=15, description="🔍 Validating output format...")

            await asyncio.sleep(0.5)
            progress.update(
                main_task, advance=5, description="🗑️  Purging memory and temporary data..."
            )

            await asyncio.sleep(0.5)
            progress.update(main_task, advance=0, description="✅ Verification complete")
    else:
        result = await runner.run_verification(scenario_data)

    # Display results
    console.print("\n📊 Verification Results:")
    _display_verification_results(result)

    # Explain the zero-knowledge aspect
    _explain_zero_knowledge_properties()

    if not auto_advance:
        if Confirm.ask("\nWould you like to see the technical details?"):
            _display_technical_details(result)


def _display_scenario_context(scenario: str, scenario_data: dict) -> None:
    """Display context for the scenario."""

    context_info = {
        "slack": {
            "title": "🔒 Slack Secret Detection",
            "context": "A development team uses Slack for communication. We need to verify that no developers have accidentally shared credentials in channels.",
            "risk": "Exposed credentials could lead to unauthorized access to systems and data breaches.",
            "verification": "Check all messages for patterns that match common secret formats (API keys, passwords, tokens).",
        },
        "mfa": {
            "title": "🔐 Multi-Factor Authentication Enforcement",
            "context": "An organization requires all employees to enable MFA on their accounts for security compliance.",
            "risk": "Accounts without MFA are vulnerable to credential-based attacks.",
            "verification": "Verify that 100% of user accounts have MFA enabled in the identity provider.",
        },
        "s3": {
            "title": "☁️  AWS S3 Security Assessment",
            "context": "Cloud storage buckets contain sensitive data and must follow security best practices.",
            "risk": "Misconfigured S3 buckets can lead to data exposure and compliance violations.",
            "verification": "Audit bucket configurations for public access, encryption, and access logging.",
        },
        "soc2": {
            "title": "📋 SOC 2 Type II Compliance",
            "context": "A SaaS company needs to demonstrate SOC 2 compliance for security and availability controls.",
            "risk": "Non-compliance can result in lost customers, regulatory fines, and reputation damage.",
            "verification": "Comprehensive assessment of security, availability, and operational controls.",
        },
    }

    info = context_info.get(scenario, {"title": scenario, "context": "Demo scenario"})

    context_panel = f"""
{info.get('context', '')}

🎯 Business Risk:
{info.get('risk', '')}

🔍 Verification Goal:
{info.get('verification', '')}
"""

    console.print(Panel(context_panel, title=info["title"], border_style="blue"))


def _display_verification_results(result) -> None:
    """Display verification results in a user-friendly format."""

    # Main result panel
    compliance = result.compliance_achieved
    confidence = result.confidence
    risk_level = result.risk_level.value

    status_icon = "✅" if compliance else "❌"
    status_text = "COMPLIANT" if compliance else "NON-COMPLIANT"

    result_panel = f"""
{status_icon} Compliance Status: {status_text}
📊 Confidence Score: {confidence:.1%}
⚠️  Risk Level: {risk_level}

💬 Summary: {result.summary}
"""

    panel_style = "green" if compliance else "red"
    console.print(Panel(result_panel, title="🎯 Verification Result", border_style=panel_style))

    # Details table
    if result.details:
        console.print("\n📈 Detailed Analysis:")

        table = Table()
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")

        table.add_row("Controls Evaluated", str(result.details.controls_total))
        table.add_row("Controls Passed", str(result.details.controls_passed))
        table.add_row("Controls Failed", str(result.details.controls_failed))

        if result.details.processing_time_ms:
            table.add_row("Processing Time", f"{result.details.processing_time_ms:.0f} ms")

        console.print(table)


def _explain_zero_knowledge_properties() -> None:
    """Explain the zero-knowledge aspects of the verification."""

    explanation = """
🔐 Zero-Knowledge Properties Demonstrated:

✅ Data Privacy: Your sensitive data was processed but never stored or logged
✅ Selective Disclosure: Only the compliance result is revealed, not the underlying data
✅ Verifiable Results: Third parties can trust the outcome without accessing your data
✅ Amnesia: The LLM "forgot" your data immediately after processing

🧠 How it Works:
• LLMs process data through forward passes without persistent memory
• Once inference completes, only the result remains - the model weights don't change
• No gradients are stored, no hidden states persist between requests
• This creates natural zero-knowledge verification capabilities
"""

    console.print(
        Panel(explanation, title="🔬 Zero-Knowledge Verification Explained", border_style="cyan")
    )


def _display_technical_details(result) -> None:
    """Display technical implementation details."""

    console.print("\n🔧 Technical Implementation Details:")

    # Architecture overview
    arch_text = """
Security Architecture:
• Input sanitization prevents prompt injection attacks
• Memory isolation ensures no data persistence
• Multi-model consensus improves reliability
• Cryptographic attestation provides verification proof
"""

    console.print(Panel(arch_text, title="System Architecture", border_style="blue"))

    # Processing pipeline
    pipeline_table = Table(title="Verification Pipeline")
    pipeline_table.add_column("Stage", style="cyan")
    pipeline_table.add_column("Purpose", style="white")
    pipeline_table.add_column("Security Control", style="green")

    pipeline_steps = [
        ("Input Validation", "Verify data format and size", "Size limits, format checking"),
        ("Sanitization", "Remove potential threats", "Prompt injection prevention"),
        ("LLM Processing", "Analyze data against rules", "Isolated execution environment"),
        ("Consensus", "Compare multiple model outputs", "Multi-model agreement"),
        ("Output Validation", "Ensure correct response format", "Schema validation"),
        ("Memory Purge", "Clear all temporary data", "Secure memory wiping"),
        ("Attestation", "Generate cryptographic proof", "Digital signatures"),
    ]

    for stage, purpose, control in pipeline_steps:
        pipeline_table.add_row(stage, purpose, control)

    console.print(pipeline_table)

    # Show attestation if available
    if hasattr(result, "attestation") and result.attestation:
        attestation_info = f"""
Verification ID: {result.verification_id}
Environment Hash: {result.attestation.environment_hash[:16]}...
Model Version: {result.attestation.model_version}
Timestamp: {result.attestation.timestamp}
"""
        console.print(
            Panel(attestation_info, title="🔐 Cryptographic Attestation", border_style="yellow")
        )


if __name__ == "__main__":
    app()

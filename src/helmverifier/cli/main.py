"""
Main CLI application for HelmVerifier.

Provides the primary command-line interface with subcommands for
different workflows.
"""

import typer
from typing import Optional
from pathlib import Path

from ..core.config import get_config
from ..utils.logging import setup_logging, get_logger

app = typer.Typer(
    name="helmverifier",
    help="HelmVerifier: LLM-based Zero-Knowledge Verification System",
    add_completion=False,
)

# Import subcommands
from .prover import app as prover_app
from .verifier import app as verifier_app
from .demo import app as demo_app

# Add subcommands
app.add_typer(prover_app, name="prove")
app.add_typer(verifier_app, name="verify")
app.add_typer(demo_app, name="demo")


@app.command()
def config(
    show: bool = typer.Option(False, "--show", help="Show current configuration"),
    key: Optional[str] = typer.Option(None, "--key", help="Show specific config key"),
) -> None:
    """Manage configuration."""

    config_obj = get_config()

    if show:
        if key:
            config_dict = config_obj.to_dict()
            # Navigate to nested key
            keys = key.split(".")
            value = config_dict
            try:
                for k in keys:
                    value = value[k]
                typer.echo(f"{key}: {value}")
            except KeyError:
                typer.echo(f"Configuration key '{key}' not found", err=True)
                raise typer.Exit(1)
        else:
            # Show all config (excluding secrets)
            import json

            typer.echo(json.dumps(config_obj.to_dict(), indent=2))
    else:
        typer.echo("Use --show to display configuration")


@app.command()
def version() -> None:
    """Show version information."""

    import helmverifier

    typer.echo(f"HelmVerifier v{helmverifier.__version__}")


@app.command()
def health() -> None:
    """Check system health."""

    import asyncio
    from ..core.verifier import VerificationEngine

    async def check_health():
        engine = VerificationEngine()
        health_status = await engine.health_check()

        # Display health status
        status = health_status["status"]
        if status == "healthy":
            typer.echo("✅ System is healthy")
        else:
            typer.echo(f"⚠️  System status: {status}")

        # Display provider status
        typer.echo("\nProvider Status:")
        for provider_type, provider_info in health_status.get("providers", {}).items():
            healthy = provider_info.get("healthy", False)
            provider_name = provider_info.get("provider", "unknown")
            model = provider_info.get("model", "unknown")

            status_icon = "✅" if healthy else "❌"
            typer.echo(f"  {status_icon} {provider_type}: {provider_name} ({model})")

        # Display memory status
        memory_info = health_status.get("memory", {})
        typer.echo(f"\nMemory Status:")
        typer.echo(f"  Active sessions: {memory_info.get('active_sessions', 0)}")
        typer.echo(f"  Memory usage: {memory_info.get('memory_usage_mb', 0):.1f} MB")

    try:
        asyncio.run(check_health())
    except Exception as e:
        typer.echo(f"❌ Health check failed: {e}", err=True)
        raise typer.Exit(1)


@app.command()
def server(
    host: str = typer.Option(
        "127.0.0.1", "--host", help="Host to bind to (default: localhost only)"
    ),
    port: int = typer.Option(8000, "--port", help="Port to bind to"),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload"),
    workers: int = typer.Option(1, "--workers", help="Number of worker processes"),
) -> None:
    """Start the HelmVerifier API server."""

    import uvicorn

    typer.echo(f"Starting HelmVerifier server on {host}:{port}")

    uvicorn.run(
        "helmverifier.api.main:app",
        host=host,
        port=port,
        reload=reload,
        workers=workers,
        log_level="info",
    )


@app.callback()
def main(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose output"),
    log_level: str = typer.Option("INFO", "--log-level", help="Set log level"),
    log_format: str = typer.Option("text", "--log-format", help="Log format (text or json)"),
) -> None:
    """HelmVerifier: LLM-based Zero-Knowledge Verification System."""

    # Setup logging
    if verbose:
        log_level = "DEBUG"

    setup_logging(log_level=log_level, log_format=log_format)

    logger = get_logger(__name__)
    logger.debug("HelmVerifier CLI initialized")


if __name__ == "__main__":
    app()

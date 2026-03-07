"""CLI for Sarathyos."""

import os
import signal
import sys
import time
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from sarathyos import __version__
from sarathyos.config import (
    Config,
    get_config,
    get_data_dir,
    get_pidfile_path,
    get_token_path,
    get_log_path,
)
from sarathyos.service_manager import get_service_manager, ServiceManager, set_service_manager
from sarathyos.server import create_app, run_server
from sarathyos.services.stt import STTService
from sarathyos.services.tts import TTSService
from sarathyos.utils.logger import setup_logger


app = typer.Typer(help="Sarathyos - Host Service Framework for Sarathy")
console = Console()


def is_running() -> bool:
    """Check if service is running."""
    pidfile = get_pidfile_path()
    if not pidfile.exists():
        return False
    pid = int(pidfile.read_text().strip())
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        # Process doesn't exist
        pidfile.unlink(missing_ok=True)
        return False


def get_pid() -> int | None:
    """Get current PID if running."""
    pidfile = get_pidfile_path()
    if pidfile.exists():
        return int(pidfile.read_text().strip())
    return None


def register_services(config: Config) -> None:
    """Register all enabled services."""
    manager = get_service_manager()

    # Register STT service if enabled
    if config.services.get("stt", None) and config.services["stt"].enabled:
        stt_service = STTService(
            whisper_cli=config.paths.whisper_cli,
            model_path=config.paths.whisper_model,
            model=config.services["stt"].model,
        )
        manager.register(stt_service)

    # Register TTS service if enabled
    if config.services.get("tts", None) and config.services["tts"].enabled:
        tts_service = TTSService(
            models_dir=config.paths.models_dir,
            model_name=config.services["tts"].model,
            model_path=config.paths.tts_model,
        )
        manager.register(tts_service)


@app.command()
def start(
    config_path: str = typer.Option(None, "--config", "-c", help="Path to config file"),
    background: bool = typer.Option(False, "--background/--foreground", help="Run in background or foreground"),
):
    """Start the Sarathyos service."""
    if is_running():
        console.print(f"[yellow]Sarathyos is already running (PID: {get_pid()})[/yellow]")
        raise typer.Exit(1)

    # Load config
    config = get_config(config_path)

    # Setup logging
    logger = setup_logger(
        level=config.logging.level,
        log_file=config.logging.file,
    )

    # Ensure data directory exists
    get_data_dir().mkdir(parents=True, exist_ok=True)

    # Setup signal handlers for foreground mode
    def signal_handler(sig, frame):
        console.print("\n[yellow]Shutting down...[/yellow]")
        sys.exit(0)

    # Register services
    register_services(config)

    if background:
        # Daemonize
        pid = os.fork()
        if pid > 0:
            # Parent process
            console.print(f"[green]Sarathyos started (PID: {pid})[/green]")
            console.print(f"Token: {get_service_manager().api_key}")
            raise typer.Exit(0)

        # Child process
        os.setsid()
        pid = os.fork()
        if pid > 0:
            sys.exit(0)

        # Write PID file
        pidfile = get_pidfile_path()
        pidfile.write_text(str(os.getpid()))

        # Setup new signal handlers
        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

    # Run server
    logger.info("Starting Sarathyos server")
    try:
        run_server(config)
    except Exception as e:
        logger.error(f"Server error: {e}")
        raise typer.Exit(1)


@app.command()
def stop():
    """Stop the Sarathyos service."""
    if not is_running():
        console.print("[yellow]Sarathyos is not running[/yellow]")
        raise typer.Exit(1)

    pid = get_pid()
    try:
        os.kill(pid, signal.SIGTERM)
        # Wait for process to stop
        for _ in range(10):
            time.sleep(0.5)
            try:
                os.kill(pid, 0)
            except OSError:
                break
        else:
            # Force kill
            os.kill(pid, signal.SIGKILL)

        # Clean up PID file
        get_pidfile_path().unlink(missing_ok=True)
        console.print("[green]Sarathyos stopped[/green]")
    except Exception as e:
        console.print(f"[red]Failed to stop: {e}[/red]")
        raise typer.Exit(1)


@app.command()
def status():
    """Check if Sarathyos is running."""
    if is_running():
        pid = get_pid()
        console.print(f"[green]Sarathyos is running (PID: {pid})[/green]")

        # Try to get token
        token_path = get_token_path()
        if token_path.exists():
            console.print(f"Token: {token_path.read_text().strip()}")
    else:
        console.print("[yellow]Sarathyos is not running[/yellow]")


@app.command()
def restart(
    config_path: str = typer.Option(None, "--config", "-c", help="Path to config file"),
):
    """Restart the Sarathyos service."""
    if is_running():
        stop()
    start(config_path=config_path, background=True)


@app.command()
def capabilities():
    """List available services."""
    config = get_config()
    register_services(config)
    manager = get_service_manager()

    caps = manager.get_capabilities()

    if not caps:
        console.print("[yellow]No services registered[/yellow]")
        return

    table = Table(title="Sarathyos Capabilities")
    table.add_column("Service", style="cyan")
    table.add_column("Version", style="magenta")
    table.add_column("Description", style="green")

    for cap in caps:
        table.add_row(
            cap["name"],
            cap["version"],
            cap["description"],
        )

    console.print(table)


@app.command()
def stats():
    """Show service statistics."""
    config = get_config()
    register_services(config)
    manager = get_service_manager()

    all_stats = manager.get_all_stats()

    if not all_stats:
        console.print("[yellow]No statistics available[/yellow]")
        return

    table = Table(title="Service Statistics")
    table.add_column("Service", style="cyan")
    table.add_column("Requests", style="magenta")
    table.add_column("Errors", style="red")
    table.add_column("Avg Latency (ms)", style="green")

    for name, stat in all_stats.items():
        table.add_row(
            name,
            str(stat.request_count),
            str(stat.error_count),
            f"{stat.avg_latency_ms:.2f}",
        )

    console.print(table)


@app.command()
def logs(lines: int = typer.Option(50, "--lines", "-n", help="Number of log lines to show")):
    """Show service logs."""
    log_path = get_log_path()

    if not log_path.exists():
        console.print("[yellow]No logs found[/yellow]")
        return

    # Read last N lines
    content = log_path.read_text()
    log_lines = content.strip().split("\n")
    last_lines = log_lines[-lines:]

    for line in last_lines:
        console.print(line)


@app.command("auth")
def auth():
    """Authentication commands."""
    console.print("Use 'sarathyos auth info' to show the API token")


@app.command("auth-info")
def auth_info():
    """Show current API token."""
    token_path = get_token_path()

    if not token_path.exists():
        console.print("[yellow]No token found - service not running[/yellow]")
        console.print("Start the service first: sarathyos start")
        raise typer.Exit(1)

    token = token_path.read_text().strip()
    console.print(f"API Token: [bold]{token}[/bold]")
    console.print(f"Token file: {token_path}")


@app.command()
def version():
    """Show version information."""
    console.print(f"Sarathyos version: {__version__}")


def main():
    """Main entry point."""
    app()


if __name__ == "__main__":
    main()

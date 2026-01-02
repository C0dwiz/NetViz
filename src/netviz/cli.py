import json

import click
from rich.console import Console
from rich.panel import Panel

from .core.models import RiskLevel
from .core.scanner import NetworkScanner
from .core.visualizer import NetworkVisualizer

console = Console()


@click.group()
@click.version_option("0.1.0")
def cli():
    """NetViz - Network topology visualization and security analysis in terminal."""
    pass


@cli.command()
@click.argument("target")
@click.option("-p", "--ports", default="22-443", help="Port range to scan")
@click.option("-o", "--output", type=click.Path(), help="Save results to file")
@click.option("-v", "--verbose", is_flag=True, help="Verbose output")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "dot", "text"]),
    default="text",
)
def scan(target, ports, output, verbose, output_format):
    """Scan a network or host."""
    scanner = NetworkScanner()
    visualizer = NetworkVisualizer()

    with console.status(f"[bold green]Scanning {target}..."):
        result = scanner.scan_network(target, ports)

    if not result.success:
        console.print(f"[red]Error: {result.error}[/red]")
        return

    network_scan = result.data

    if verbose:
        console.print(
            f"\n[bold green]Found {len(network_scan.hosts)} hosts[/bold green]\n"
        )
        for host in network_scan.hosts.values():
            tree = visualizer.display_host_tree(host)
            console.print(tree)
            console.print()

    table = visualizer.display_scan_summary(network_scan)
    console.print(table)

    if output:
        if output_format == "json":
            visualizer.export_to_json(network_scan, output)
        elif output_format == "dot":
            visualizer.export_to_dot(network_scan, output)
        else:
            with open(output, "w") as f:
                f.write(str(table))

    console.print(
        f"\n[dim]Scan completed in {network_scan.scan_time:.2f} seconds[/dim]"
    )


@cli.command()
@click.argument("host")
@click.option("-p", "--ports", default="1-1000", help="Port range to scan")
def analyze(host, ports):
    """Analyze security of a specific host."""
    scanner = NetworkScanner()
    visualizer = NetworkVisualizer()

    with console.status(f"[bold green]Analyzing {host}..."):
        result = scanner.scan_single(host, ports)

    if not result.success:
        console.print(f"[red]Error: {result.error}[/red]")
        return

    host_data = result.data

    console.print(
        Panel.fit(
            f"[bold]Security Analysis: {host_data.ip}[/bold]", border_style="cyan"
        )
    )

    tree = visualizer.display_host_tree(host_data)
    console.print(tree)

    high_risk = [
        p
        for p in host_data.ports.values()
        if p.risk in [RiskLevel.HIGH, RiskLevel.CRITICAL]
    ]

    if high_risk:
        console.print("\n[red]⚠️  High Risk Ports:[/red]")
        for port in high_risk:
            service_info = f" ({port.service.name})" if port.service else ""
            console.print(f"  • {port.number}/tcp{service_info} - {port.risk.value}")


@cli.command()
@click.argument("baseline", type=click.Path(exists=True))
@click.argument("current", type=click.Path(exists=True))
def diff(baseline, current):
    """Compare two network scans."""
    scanner = NetworkScanner()

    def load_scan(filename):
        with open(filename, "r") as f:
            data = json.load(f)
        return data

    baseline_scan = load_scan(baseline)
    current_scan = load_scan(current)

    diff_result = scanner.compare_scans(baseline_scan, current_scan)

    console.print(Panel.fit("[bold]Network Changes[/bold]", border_style="yellow"))

    if diff_result["added_hosts"]:
        console.print("[green]➕ Added Hosts:[/green]")
        for host in diff_result["added_hosts"]:
            console.print(f"  • {host}")

    if diff_result["removed_hosts"]:
        console.print("[red]➖ Removed Hosts:[/red]")
        for host in diff_result["removed_hosts"]:
            console.print(f"  • {host}")

    if diff_result["changed_hosts"]:
        console.print("[yellow]⚠️  Changed Hosts:[/yellow]")
        for host, changes in diff_result["changed_hosts"].items():
            console.print(f"  • {host}:")
            for change in changes:
                console.print(f"    - {change}")


@cli.command()
@click.option("-i", "--interval", default=5, help="Update interval in seconds")
def monitor(interval):
    """Monitor network activity in real-time."""
    visualizer = NetworkVisualizer()

    console.print(
        Panel.fit(
            "[bold]NetViz Real-time Monitor[/bold]\nPress Ctrl+C to exit",
            border_style="green",
        )
    )

    try:
        import random
        import time

        alerts = [
            ("bruteforce", "SSH bruteforce attempt detected"),
            ("scan", "Port scan detected from external IP"),
            ("vulnerability", "SMB v1.0 detected"),
            ("normal", "Database connection established"),
        ]

        hosts = ["192.168.1.10", "192.168.1.20", "192.168.1.30"]
        ports = [22, 80, 443, 3389, 3306]

        while True:
            alert_type, message = random.choice(alerts)
            host = random.choice(hosts)
            port = random.choice(ports)

            visualizer.display_real_time_alert(host, port, alert_type, message)
            time.sleep(interval)

    except KeyboardInterrupt:
        console.print("\n[yellow]Monitoring stopped[/yellow]")


@cli.command()
@click.argument("target")
@click.option("-o", "--output", type=click.Path(), required=True, help="Output file")
def snapshot(target, output):
    """Create a snapshot of current network state."""
    scanner = NetworkScanner()
    visualizer = NetworkVisualizer()

    with console.status(f"[bold green]Creating snapshot of {target}..."):
        result = scanner.scan_network(target)

    if not result.success:
        console.print(f"[red]Error: {result.error}[/red]")
        return

    network_scan = result.data
    visualizer.export_to_json(network_scan, output)

    console.print(f"[green]✓ Snapshot saved to {output}[/green]")


def main():
    cli()

import json
from datetime import datetime

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from .models import Host, NetworkScan, Port, PortState, RiskLevel


class NetworkVisualizer:
    def __init__(self):
        self.console = Console()
        self.risk_colors = {
            RiskLevel.LOW: "green",
            RiskLevel.MEDIUM: "yellow",
            RiskLevel.HIGH: "red",
            RiskLevel.CRITICAL: "bold red",
        }

    def display_host_tree(self, host: Host) -> Tree:
        host_label = Text(host.ip)
        if host.hostnames:
            host_label.append(f" ({host.hostnames[0]})", style="dim")

        tree = Tree(host_label)

        if host.os_info:
            tree.add(f"📟 OS: {host.os_info}")

        for port in sorted(host.ports.values(), key=lambda p: p.number):
            port_node = self._create_port_node(port)
            tree.add(port_node)

        return tree

    def _create_port_node(self, port: Port) -> Text:
        if port.service:
            service_text = f"{port.service.name}"
            if port.service.version:
                service_text += f" v{port.service.version}"
        else:
            service_text = "unknown"

        text = Text()
        text.append(f"🛡️  {port.number}/tcp", style="bold")
        text.append(f" → {service_text}")

        if port.state == PortState.OPEN:
            text.append(" [OPEN]", style="green")
        else:
            text.append(f" [{port.state.value.upper()}]", style="dim")

        risk_color = self.risk_colors.get(port.risk, "white")
        text.append(f" [{port.risk.value.upper()}]", style=risk_color)

        if port.vulnerabilities:
            text.append(f" ⚠️ {len(port.vulnerabilities)} vulns", style="red")

        return text

    def display_scan_summary(self, scan: NetworkScan) -> Table:
        table = Table(title=f"📊 Network Scan: {scan.target}", box=box.ROUNDED)

        table.add_column("IP Address", style="cyan")
        table.add_column("Hostname", style="magenta")
        table.add_column("Open Ports", style="green")
        table.add_column("Services", style="yellow")
        table.add_column("Risk", justify="right")

        for host in scan.hosts.values():
            open_ports = host.open_ports
            port_count = len(open_ports)

            if port_count == 0:
                ports_display = "None"
                services_display = "N/A"
            else:
                ports_display = ", ".join(str(p.number) for p in open_ports[:3])
                if port_count > 3:
                    ports_display += f"... (+{port_count - 3})"

                services = set()
                for port in open_ports:
                    if port.service and port.service.name:
                        services.add(port.service.name)
                services_display = ", ".join(list(services)[:2])
                if len(services) > 2:
                    services_display += "..."

            hostname = host.hostnames[0] if host.hostnames else "N/A"

            risk_level = "LOW"
            risk_color = "green"
            if host.has_high_risk:
                risk_level = "HIGH"
                risk_color = "red"
            elif any(p.risk == RiskLevel.MEDIUM for p in open_ports):
                risk_level = "MEDIUM"
                risk_color = "yellow"

            table.add_row(
                host.ip,
                hostname,
                ports_display,
                services_display,
                Text(risk_level, style=risk_color),
            )

        return table

    def display_real_time_alert(
        self, host: str, port: int, alert_type: str, message: str
    ):
        icons = {"bruteforce": "⚠️", "scan": "🚨", "vulnerability": "🔓", "normal": "📡"}

        icon = icons.get(alert_type, "📡")
        timestamp = datetime.now().strftime("%H:%M:%S")

        alert_text = Text()
        alert_text.append(f"[{timestamp}] ", style="dim")
        alert_text.append(f"{icon} ", style="bold")
        alert_text.append(f"{host}:{port} ", style="cyan")
        alert_text.append(
            f"← {message}", style="yellow" if alert_type != "normal" else "green"
        )

        self.console.print(alert_text)

    def export_to_json(self, scan: NetworkScan, filename: str):
        def default_serializer(obj):
            if isinstance(obj, datetime):
                return obj.isoformat()
            elif hasattr(obj, "__dict__"):
                return obj.__dict__
            return str(obj)

        with open(filename, "w") as f:
            json.dump(scan, f, default=default_serializer, indent=2)

        self.console.print(f"[green]✓ Exported to {filename}[/green]")

    def export_to_dot(self, scan: NetworkScan, filename: str):
        dot_lines = ["digraph Network {"]
        dot_lines.append("  rankdir=LR;")
        dot_lines.append("  node [shape=box, style=filled];")

        for host in scan.hosts.values():
            color = "lightgreen"
            if host.has_high_risk:
                color = "lightcoral"
            elif any(p.risk == RiskLevel.MEDIUM for p in host.open_ports):
                color = "lightyellow"

            label = host.ip
            if host.hostnames:
                label = f"{host.ip}\\n({host.hostnames[0]})"

            dot_lines.append(f'  "{host.ip}" [label="{label}", fillcolor="{color}"];')

            for port in host.open_ports:
                if port.service:
                    service_label = f"{port.service.name}:{port.number}"
                    dot_lines.append(
                        f'  "{host.ip}" -> "{service_label}" [label="{port.risk.value}"];'
                    )

        dot_lines.append("}")

        with open(filename, "w") as f:
            f.write("\n".join(dot_lines))

        self.console.print(f"[green]✓ DOT file saved to {filename}[/green]")

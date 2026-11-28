import sys
import time
from typing import List, Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
    BarColumn,
    TaskProgressColumn,
    TimeRemainingColumn,
    TimeElapsedColumn
)
from rich.text import Text
from rich.prompt import Prompt, Confirm
from rich import box
from scanner.core import HostResult, PortResult
from scanner.utils import get_local_network_info

console = Console()

BANNER = """[bold cyan]
███╗   ██╗███████╗████████╗██████╗ ██╗   ██╗██╗     ███████╗███████╗
████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██║   ██║██║     ██╔════╝██╔════╝
██╔██╗ ██║█████╗     ██║   ██████╔╝██║   ██║██║     ███████╗█████╗  
██║╚██╗██║██╔══╝     ██║   ██╔═══╝ ██║   ██║██║     ╚════██║██╔══╝  
██║ ╚████║███████╗   ██║   ██║     ╚██████╔╝███████╗███████║███████╗
╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝      ╚═════╝ ╚══════╝╚══════╝╚══════╝
[/bold cyan][bold magenta]        ⚡ Next-Gen Cyber Recon & Intelligent Network Scanner ⚡[/bold magenta]
"""

def print_banner():
    console.print(BANNER)
    net_info = get_local_network_info()
    meta_text = (
        f"[bold white]Host:[/] [green]{net_info['hostname']}[/]  │  "
        f"[bold white]Local IP:[/] [cyan]{net_info['local_ip']}[/]  │  "
        f"[bold white]Detected Subnet:[/] [yellow]{net_info['suggested_subnet']}[/]"
    )
    console.print(Panel(meta_text, border_style="cyan", box=box.ROUNDED))

def print_target_header(target: str, port_count: int, threads: int, timeout: float):
    grid = Table.grid(expand=True)
    grid.add_column(justify="left")
    grid.add_column(justify="right")
    grid.add_row(
        f"[bold cyan]🎯 Target:[/] [bold white]{target}[/]",
        f"[bold magenta]⚡ Threads:[/] [white]{threads}[/] │ [bold yellow]⏱ Timeout:[/] [white]{timeout}s[/]"
    )
    grid.add_row(
        f"[bold blue]🔍 Ports to probe:[/] [bold green]{port_count:,}[/]",
        f"[bold green]Status:[/] [bold blink green]Scanning active...[/]"
    )
    console.print(Panel(grid, title="[bold white]SCAN INITIALIZATION[/bold white]", border_style="bright_blue", box=box.DOUBLE))

def print_ports_table(host_result: HostResult):
    table = Table(
        title=f"Discovered Services for [bold cyan]{host_result.ip}[/bold cyan] ({host_result.hostname or 'No DNS'})",
        box=box.HEAVY_EDGE,
        header_style="bold magenta",
        border_style="cyan",
        expand=True
    )

    table.add_column("PORT", style="bold cyan", width=10, justify="center")
    table.add_column("STATE", style="bold green", width=10, justify="center")
    table.add_column("SERVICE", style="bold white", width=14)
    table.add_column("DESCRIPTION", style="italic white")
    table.add_column("RISK", justify="center", width=12)
    table.add_column("LATENCY", justify="right", width=11)
    table.add_column("BANNER / DETAILS", style="dim white")

    risk_styles = {
        "CRITICAL": "[bold white on red] CRITICAL [/]",
        "HIGH": "[bold yellow on dark_red] HIGH [/]",
        "MEDIUM": "[bold black on yellow] MEDIUM [/]",
        "LOW": "[bold black on bright_cyan] LOW [/]",
        "SAFE": "[bold white on green] SAFE [/]",
        "INFO": "[dim cyan] INFO [/]"
    }

    if not host_result.ports:
        table.add_row(
            "-", "[bold red]CLOSED[/]", "-", "No open ports detected in selected range", "-", "-", "-"
        )
    else:
        for p in host_result.ports:
            risk_badge = risk_styles.get(p.risk, f"[white]{p.risk}[/]")
            banner_display = (p.banner[:45] + "…") if len(p.banner) > 45 else (p.banner or p.hint or "-")
            table.add_row(
                f"{p.port}/tcp",
                "[bold green]● OPEN[/]",
                p.service,
                p.desc,
                risk_badge,
                f"{p.latency_ms:.1f} ms",
                banner_display
            )

    console.print("\n")
    console.print(table)

def print_hosts_table(hosts: List[HostResult]):
    table = Table(
        title="[bold green]Active Devices Discovered On Network[/bold green]",
        box=box.ROUNDED,
        header_style="bold cyan",
        border_style="bright_green",
        expand=True
    )

    table.add_column("DEVICE IP", style="bold cyan", width=18)
    table.add_column("STATUS", style="bold green", width=12, justify="center")
    table.add_column("LATENCY", style="bold yellow", width=14, justify="right")
    table.add_column("RESOLVED HOSTNAME", style="white")

    if not hosts:
        table.add_row("-", "[bold red]NONE FOUND[/]", "-", "No live hosts responded")
    else:
        for h in hosts:
            table.add_row(
                h.ip,
                "[bold green]✔ ACTIVE[/]",
                f"{h.latency_ms:.1f} ms",
                h.hostname or "[dim]N/A (No PTR Record)[/dim]"
            )

    console.print("\n")
    console.print(table)

def interactive_wizard() -> dict:
    """
    Interactive terminal menu when user runs netscan without flags.
    """
    net_info = get_local_network_info()
    
    console.print("\n[bold yellow]⚡ Select an Operation Mode:[/bold yellow]")
    console.print(" [bold cyan]1)[/] [bold white]Local Subnet Discovery[/]   [dim](Scan your LAN for all active connected devices)[/dim]")
    console.print(" [bold cyan]2)[/] [bold white]Quick Port Scan[/]          [dim](Fast scan top 20 ports on a target host)[/dim]")
    console.print(" [bold cyan]3)[/] [bold white]Standard Port Scan[/]       [dim](Scan top 100 ports + banner grab & risk check)[/dim]")
    console.print(" [bold cyan]4)[/] [bold white]Custom Deep Port Scan[/]    [dim](Specify custom port ranges, e.g. 1-1024 or 80,443)[/dim]")
    console.print(" [bold cyan]5)[/] [bold white]Launch Web Dashboard[/]     [dim](Open interactive Cyber GUI in your browser)[/dim]")
    console.print(" [bold cyan]6)[/] [bold red]Exit[/]\n")

    choice = Prompt.ask("[bold green]Enter choice[/bold green]", choices=["1", "2", "3", "4", "5", "6"], default="1")

    if choice == "6":
        console.print("[dim]Goodbye![/dim]")
        sys.exit(0)

    if choice == "5":
        return {"mode": "web"}

    if choice == "1":
        subnet = Prompt.ask(
            "[bold cyan]Enter subnet to scan[/bold cyan]",
            default=net_info["suggested_subnet"]
        )
        return {
            "mode": "discovery",
            "target": subnet,
            "threads": 100,
            "timeout": 0.8
        }

    # Choices 2, 3, 4 require target host
    target = Prompt.ask("[bold cyan]Enter Target IP or Domain[/bold cyan]", default="127.0.0.1")
    
    if choice == "2":
        ports = "top20"
    elif choice == "3":
        ports = "top100"
    else:
        ports = Prompt.ask("[bold cyan]Enter ports (e.g. 1-1024, 80,443,8080)[/bold cyan]", default="1-1024")

    service_detect = Confirm.ask("[bold cyan]Enable Banner Grabbing & Service Detection?[/bold cyan]", default=True)
    html_report = Confirm.ask("[bold cyan]Generate Sleek HTML Security Report?[/bold cyan]", default=True)

    return {
        "mode": "port_scan",
        "target": target,
        "ports": ports,
        "threads": 100,
        "timeout": 1.0,
        "service_detect": service_detect,
        "html_report": html_report
    }

def create_scan_progress() -> Progress:
    """Creates a styled Rich Progress bar."""
    return Progress(
        SpinnerColumn(spinner_name="dots12", style="bold cyan"),
        TextColumn("[bold white]{task.description}[/]"),
        BarColumn(bar_width=40, style="blue", complete_style="bold cyan"),
        TaskProgressColumn(),
        TextColumn("[bold yellow]⚡ {task.fields[rate]}[/]"),
        TimeElapsedColumn(),
        console=console
    )

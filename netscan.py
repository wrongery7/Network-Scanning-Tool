#!/usr/bin/env python3
"""
NetPulse - Attractive, High-Performance Network & Port Scanning Tool
"""
import sys
import argparse
import time
import os
import webbrowser
from rich.console import Console

from scanner.utils import parse_targets, parse_ports, get_local_network_info
from scanner.core import NetworkScanner, HostResult, PortResult
from scanner.services import get_service_info
from scanner.ui import (
    console,
    print_banner,
    print_target_header,
    print_ports_table,
    print_hosts_table,
    interactive_wizard,
    create_scan_progress
)
from scanner.reporter import generate_html_report, generate_json_report
from scanner.web_server import start_web_server

def run_port_scan(target: str, ports_input: str, threads: int, timeout: float, banner_grab: bool, html_out: str, json_out: str):
    targets = parse_targets(target)
    if not targets:
        console.print("[bold red]❌ Error: No valid targets found for scanning.[/bold red]")
        sys.exit(1)

    ports = parse_ports(ports_input)
    print_target_header(target, len(ports), threads, timeout)

    scanner = NetworkScanner(threads=threads, timeout=timeout, grab_banners=banner_grab)
    all_results = []
    t_start = time.time()

    for ip in targets:
        with create_scan_progress() as progress:
            task = progress.add_task(f"Scanning [cyan]{ip}[/cyan]", total=len(ports), rate="0.0 p/s")
            t0 = time.time()

            def update_cb(done, total, found):
                elapsed = max(time.time() - t0, 0.001)
                rate = f"{done / elapsed:.1f} p/s"
                progress.update(task, completed=done, rate=rate)

            host_res = scanner.scan_host(ip, ports, progress_callback=update_cb)
            all_results.append(host_res)
            print_ports_table(host_res)

    total_time = time.time() - t_start
    meta = {
        "target": target,
        "ports_count": len(ports) * len(targets),
        "duration_s": total_time,
        "threads": threads
    }

    if html_out:
        generate_html_report(all_results, meta, html_out)
        console.print(f"[bold green]✔ HTML Security Report generated:[/] [bold cyan]{os.path.abspath(html_out)}[/]")

    if json_out:
        generate_json_report(all_results, meta, json_out)
        console.print(f"[bold green]✔ JSON Data exported:[/] [bold cyan]{os.path.abspath(json_out)}[/]")

    console.print(f"\n[bold green] Scan completed in [bold white]{total_time:.2f}s[/bold white]![/bold green]\n")

def run_discovery_sweep(target: str, threads: int, timeout: float, html_out: str, json_out: str):
    targets = parse_targets(target)
    if not targets:
        console.print("[bold red]❌ Error: No valid subnet or target specified.[/bold red]")
        sys.exit(1)

    console.print(f"\n[bold cyan]⚡ Running Network Discovery on[/bold cyan] [bold white]{target}[/bold white] ({len(targets)} hosts)...")
    scanner = NetworkScanner(threads=threads, timeout=timeout)
    t_start = time.time()

    with create_scan_progress() as progress:
        task = progress.add_task("Discovering live hosts", total=len(targets), rate="0.0 h/s")
        t0 = time.time()

        def update_cb(done, total, found):
            elapsed = max(time.time() - t0, 0.001)
            rate = f"{done / elapsed:.1f} h/s"
            progress.update(task, completed=done, rate=rate)

        live_hosts = scanner.discover_live_hosts(targets, progress_callback=update_cb)

    print_hosts_table(live_hosts)
    total_time = time.time() - t_start

    meta = {
        "target": target,
        "ports_count": 0,
        "duration_s": total_time,
        "threads": threads
    }

    if html_out:
        generate_html_report(live_hosts, meta, html_out)
        console.print(f"[bold green]✔ HTML Report saved to:[/] [bold cyan]{os.path.abspath(html_out)}[/]")

    if json_out:
        generate_json_report(live_hosts, meta, json_out)
        console.print(f"[bold green]✔ JSON Report saved to:[/] [bold cyan]{os.path.abspath(json_out)}[/]")

def main():
    parser = argparse.ArgumentParser(
        description="NetPulse - Attractive & High Performance Network Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    parser.add_argument("-t", "--target", help="Target IP, hostname, CIDR (e.g. 192.168.1.0/24), or range")
    parser.add_argument("-p", "--ports", default="top100", help="Ports to scan: top20, top100, web, database, all, or range 1-1024")
    parser.add_argument("-T", "--threads", type=int, default=100, help="Number of concurrent worker threads (default: 100)")
    parser.add_argument("-w", "--timeout", type=float, default=1.0, help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--sweep", action="store_true", help="Perform ping/host discovery sweep only")
    parser.add_argument("--no-banner", action="store_true", help="Disable service banner grabbing")
    parser.add_argument("--html", help="Path to save attractive HTML report")
    parser.add_argument("--json", help="Path to save JSON report")
    parser.add_argument("--web", action="store_true", help="Launch interactive browser-based Cyber Web Dashboard")
    parser.add_argument("--web-port", type=int, default=5000, help="Port for the web dashboard (default: 5000)")

    args = parser.parse_args()

    # Web Dashboard Mode
    if args.web:
        print_banner()
        url = f"http://127.0.0.1:{args.web_port}"
        console.print(f"\n[bold green]🚀 NetPulse Cyber Web Dashboard running at:[/] [bold cyan underline]{url}[/]")
        console.print("[dim]Press Ctrl+C in terminal to stop the web server.[/dim]\n")
        try:
            webbrowser.open(url)
        except Exception:
            pass
        try:
            start_web_server(port=args.web_port)
        except KeyboardInterrupt:
            console.print("\n[yellow]Web server stopped.[/yellow]")
        sys.exit(0)

    # Interactive wizard mode if no arguments provided
    if len(sys.argv) == 1:
        print_banner()
        plan = interactive_wizard()
        if plan["mode"] == "web":
            url = f"http://127.0.0.1:{args.web_port}"
            console.print(f"\n[bold green]🚀 Launching Web Dashboard at:[/] [bold cyan underline]{url}[/]")
            try:
                webbrowser.open(url)
            except Exception:
                pass
            start_web_server(port=args.web_port)
            sys.exit(0)
        elif plan["mode"] == "discovery":
            run_discovery_sweep(plan["target"], plan["threads"], plan["timeout"], None, None)
            sys.exit(0)
        else:
            html_out = "netpulse_report.html" if plan.get("html_report") else None
            run_port_scan(
                target=plan["target"],
                ports_input=plan["ports"],
                threads=plan["threads"],
                timeout=plan["timeout"],
                banner_grab=plan["service_detect"],
                html_out=html_out,
                json_out=None
            )
            sys.exit(0)

    # CLI flag execution
    print_banner()
    if not args.target:
        console.print("[bold red]❌ Error: Please specify a target with -t / --target (e.g. -t 127.0.0.1)[/bold red]")
        sys.exit(1)

    if args.sweep:
        run_discovery_sweep(args.target, args.threads, args.timeout, args.html, args.json)
    else:
        run_port_scan(
            target=args.target,
            ports_input=args.ports,
            threads=args.threads,
            timeout=args.timeout,
            banner_grab=not args.no_banner,
            html_out=args.html,
            json_out=args.json
        )

if __name__ == "__main__":
    main()

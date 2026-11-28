import json
import os
import time
from typing import List, Dict, Any
from scanner.core import HostResult, PortResult

def generate_json_report(hosts: List[HostResult], scan_meta: Dict[str, Any], filepath: str):
    """Saves scan results as formatted JSON."""
    data = {
        "scan_metadata": scan_meta,
        "results": [h.to_dict() for h in hosts]
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def generate_html_report(hosts: List[HostResult], scan_meta: Dict[str, Any], filepath: str):
    """
    Generates a stunning, self-contained Cyber-themed HTML report
    with metrics cards, risk highlights, and a filterable table.
    Works completely offline!
    """
    total_open_ports = sum(len(h.ports) for h in hosts)
    critical_risks = sum(1 for h in hosts for p in h.ports if p.risk in ["CRITICAL", "HIGH"])
    scan_date = time.strftime("%Y-%m-%d %H:%M:%S")

    # Build rows
    rows_html = ""
    for h in hosts:
        for p in h.ports:
            risk_class = f"badge-{p.risk.lower()}"
            banner_text = p.banner if p.banner else (p.hint or "-")
            rows_html += f"""
            <tr class="service-row" data-risk="{p.risk}" data-port="{p.port}" data-service="{p.service.lower()}">
                <td><span class="mono bold text-cyan">{h.ip}</span></td>
                <td><span class="mono bold text-purple">{p.port}/tcp</span></td>
                <td><span class="badge badge-open">● OPEN</span></td>
                <td><span class="bold text-white">{p.service}</span></td>
                <td><span class="text-dim">{p.desc}</span></td>
                <td><span class="badge {risk_class}">{p.risk}</span></td>
                <td class="mono">{p.latency_ms:.1f} ms</td>
                <td class="mono banner-cell">{banner_text}</td>
            </tr>
            """

    if not rows_html:
        rows_html = """<tr><td colspan="8" style="text-align:center; padding:30px; color:#64748b;">No open ports discovered during this scan.</td></tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetPulse Security Audit - {scan_meta.get('target', 'Network Scan')}</title>
    <style>
        :root {{
            --bg-base: #07090e;
            --bg-card: #0f1422;
            --bg-card-hover: #161e33;
            --border-color: #1e293b;
            --text-main: #f1f5f9;
            --text-dim: #94a3b8;
            --cyan: #00f0ff;
            --green: #10b981;
            --purple: #a855f7;
            --red: #ef4444;
            --yellow: #f59e0b;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background: var(--bg-base);
            color: var(--text-main);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            padding: 30px 20px;
            line-height: 1.5;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        
        /* Header */
        .header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 24px 30px;
            background: linear-gradient(135deg, rgba(15, 20, 34, 0.95), rgba(24, 32, 53, 0.95));
            border: 1px solid var(--border-color);
            border-radius: 12px;
            box-shadow: 0 8px 30px rgba(0, 0, 0, 0.5);
            margin-bottom: 24px;
        }}
        .logo-area h1 {{
            font-size: 26px;
            font-weight: 800;
            background: linear-gradient(90deg, #00f0ff, #a855f7);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            display: flex;
            align-items: center;
            gap: 10px;
        }}
        .logo-area p {{ color: var(--text-dim); font-size: 13px; margin-top: 4px; }}
        .header-meta {{ text-align: right; color: var(--text-dim); font-size: 13px; }}

        /* Metrics Grid */
        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .metric-card {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 10px;
            padding: 20px;
            position: relative;
            overflow: hidden;
        }}
        .metric-card::before {{
            content: '';
            position: absolute;
            top: 0; left: 0; right: 0; height: 3px;
            background: var(--accent-color, var(--cyan));
        }}
        .metric-title {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-dim); }}
        .metric-value {{ font-size: 28px; font-weight: 700; margin-top: 8px; color: var(--text-main); }}

        /* Table Card */
        .card {{
            background: var(--bg-card);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 24px;
            box-shadow: 0 4px 20px rgba(0,0,0,0.3);
        }}
        .table-toolbar {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 18px;
            gap: 12px;
            flex-wrap: wrap;
        }}
        .search-box {{
            background: #080c14;
            border: 1px solid var(--border-color);
            border-radius: 6px;
            padding: 10px 14px;
            color: #fff;
            font-size: 14px;
            width: 280px;
            outline: none;
        }}
        .search-box:focus {{ border-color: var(--cyan); }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 14px;
        }}
        th {{
            background: #111827;
            color: #94a3b8;
            text-align: left;
            padding: 12px 14px;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            border-bottom: 2px solid var(--border-color);
        }}
        td {{
            padding: 12px 14px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
            vertical-align: middle;
        }}
        tr:hover td {{ background: var(--bg-card-hover); }}

        /* Badges */
        .badge {{
            display: inline-block;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }}
        .badge-open {{ background: rgba(16, 185, 129, 0.2); color: #10b981; border: 1px solid rgba(16, 185, 129, 0.4); }}
        .badge-critical {{ background: rgba(239, 68, 68, 0.25); color: #ef4444; border: 1px solid #ef4444; }}
        .badge-high {{ background: rgba(245, 158, 11, 0.2); color: #f59e0b; border: 1px solid #f59e0b; }}
        .badge-medium {{ background: rgba(234, 179, 8, 0.15); color: #eab308; border: 1px solid #eab308; }}
        .badge-low {{ background: rgba(6, 182, 212, 0.2); color: #06b6d4; border: 1px solid #06b6d4; }}
        .badge-safe {{ background: rgba(16, 185, 129, 0.15); color: #10b981; border: 1px solid #10b981; }}
        .badge-info {{ background: rgba(148, 163, 184, 0.15); color: #94a3b8; border: 1px solid #94a3b8; }}

        .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
        .bold {{ font-weight: 600; }}
        .text-cyan {{ color: var(--cyan); }}
        .text-purple {{ color: var(--purple); }}
        .text-white {{ color: #ffffff; }}
        .text-dim {{ color: var(--text-dim); }}
        .banner-cell {{ max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #cbd5e1; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="logo-area">
                <h1>⚡ NetPulse Recon Report</h1>
                <p>Automated Vulnerability & Network Service Analysis</p>
            </div>
            <div class="header-meta">
                <div>Scan Generated: <strong>{scan_date}</strong></div>
                <div>Duration: <strong>{scan_meta.get('duration_s', 0):.2f}s</strong></div>
            </div>
        </div>

        <div class="metrics-grid">
            <div class="metric-card" style="--accent-color: var(--cyan);">
                <div class="metric-title">Primary Target</div>
                <div class="metric-value text-cyan mono" style="font-size: 22px;">{scan_meta.get('target', 'N/A')}</div>
            </div>
            <div class="metric-card" style="--accent-color: var(--green);">
                <div class="metric-title">Open Services</div>
                <div class="metric-value text-green">{total_open_ports}</div>
            </div>
            <div class="metric-card" style="--accent-color: var(--red);">
                <div class="metric-title">High/Critical Exposure</div>
                <div class="metric-value" style="color: {'#ef4444' if critical_risks > 0 else '#10b981'};">{critical_risks}</div>
            </div>
            <div class="metric-card" style="--accent-color: var(--purple);">
                <div class="metric-title">Ports Probed</div>
                <div class="metric-value text-purple">{scan_meta.get('ports_count', 0):,}</div>
            </div>
        </div>

        <div class="card">
            <div class="table-toolbar">
                <h3 style="font-size: 16px;">Detected Network Services</h3>
                <input type="text" class="search-box" id="tableFilter" placeholder="Filter by port, service, or IP..." onkeyup="filterTable()">
            </div>

            <div style="overflow-x: auto;">
                <table id="servicesTable">
                    <thead>
                        <tr>
                            <th>Host IP</th>
                            <th>Port</th>
                            <th>State</th>
                            <th>Service</th>
                            <th>Description</th>
                            <th>Risk Assessment</th>
                            <th>Latency</th>
                            <th>Banner / Details</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows_html}
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <script>
        function filterTable() {{
            const query = document.getElementById("tableFilter").value.toLowerCase();
            const rows = document.querySelectorAll("#servicesTable tbody tr.service-row");
            rows.forEach(row => {{
                const text = row.innerText.toLowerCase();
                row.style.display = text.includes(query) ? "" : "none";
            }});
        }}
    </script>
</body>
</html>
"""
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)

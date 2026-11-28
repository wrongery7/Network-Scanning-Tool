import json
import threading
import time
import socket
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Dict, Any, List
from scanner.core import NetworkScanner, HostResult, PortResult
from scanner.utils import parse_targets, parse_ports, get_local_network_info
from scanner.reporter import generate_html_report, generate_json_report

# Shared scan state for web interface
current_scan_state: Dict[str, Any] = {
    "status": "idle", # "idle", "scanning", "completed", "error"
    "target": "",
    "ports_total": 0,
    "ports_completed": 0,
    "current_ip": "",
    "found_ports": [],
    "live_hosts": [],
    "error_message": "",
    "start_time": 0,
    "elapsed_s": 0
}

scan_lock = threading.Lock()
abort_requested = False

WEB_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetPulse - Cyber Network Scanner</title>
    <style>
        :root {
            --bg-dark: #0a0e17;
            --bg-card: #121927;
            --bg-card-alt: #1a2336;
            --border: #222f46;
            --primary: #00f0ff;
            --secondary: #9d4edd;
            --success: #00f59b;
            --danger: #ff0055;
            --warning: #ffb703;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            background-color: var(--bg-dark);
            color: var(--text-main);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            padding: 24px;
            min-height: 100vh;
        }
        .container { max-width: 1280px; margin: 0 auto; }

        /* Cyber Header */
        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 20px 28px;
            background: linear-gradient(135deg, rgba(18, 25, 39, 0.9), rgba(26, 35, 54, 0.9));
            border: 1px solid var(--border);
            border-radius: 12px;
            box-shadow: 0 0 25px rgba(0, 240, 255, 0.08);
            margin-bottom: 24px;
        }
        .brand h1 {
            font-size: 24px;
            font-weight: 800;
            background: linear-gradient(90deg, var(--primary), var(--secondary));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            letter-spacing: 0.05em;
        }
        .brand p { font-size: 13px; color: var(--text-muted); margin-top: 4px; }
        .lan-badge {
            font-family: var(--font-mono);
            font-size: 13px;
            background: rgba(0, 240, 255, 0.1);
            color: var(--primary);
            padding: 6px 14px;
            border-radius: 6px;
            border: 1px solid rgba(0, 240, 255, 0.3);
        }

        /* Dashboard Layout */
        .grid-main {
            display: grid;
            grid-template-columns: 360px 1fr;
            gap: 24px;
        }
        @media (max-width: 960px) { .grid-main { grid-template-columns: 1fr; } }

        /* Cards */
        .card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
        }
        .card-title {
            font-size: 16px;
            font-weight: 700;
            color: var(--primary);
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        /* Form Controls */
        .form-group { margin-bottom: 18px; }
        label { display: block; font-size: 13px; font-weight: 600; color: var(--text-muted); margin-bottom: 6px; }
        input[type="text"], input[type="number"], select {
            width: 100%;
            background: #090d16;
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 10px 14px;
            color: #fff;
            font-size: 14px;
            outline: none;
            transition: all 0.2s;
            font-family: var(--font-mono);
        }
        input:focus { border-color: var(--primary); box-shadow: 0 0 10px rgba(0, 240, 255, 0.2); }

        /* Presets Pills */
        .preset-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 8px; }
        .preset-btn {
            background: var(--bg-card-alt);
            border: 1px solid var(--border);
            color: var(--text-muted);
            padding: 6px 10px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
            text-align: center;
            transition: all 0.2s;
        }
        .preset-btn:hover, .preset-btn.active {
            background: rgba(0, 240, 255, 0.15);
            border-color: var(--primary);
            color: var(--primary);
        }

        /* Buttons */
        .btn {
            width: 100%;
            padding: 12px 18px;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 700;
            cursor: pointer;
            border: none;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            transition: all 0.2s;
        }
        .btn-scan {
            background: linear-gradient(90deg, #00f0ff, #00a8ff);
            color: #050811;
            box-shadow: 0 0 15px rgba(0, 240, 255, 0.3);
        }
        .btn-scan:hover { filter: brightness(1.15); transform: translateY(-1px); }
        .btn-stop {
            background: rgba(255, 0, 85, 0.2);
            color: var(--danger);
            border: 1px solid var(--danger);
            margin-top: 10px;
        }
        .btn-stop:hover { background: var(--danger); color: #fff; }

        /* Stats Bar */
        .stats-bar {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            margin-bottom: 24px;
        }
        .stat-box {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 16px;
        }
        .stat-label { font-size: 12px; color: var(--text-muted); text-transform: uppercase; }
        .stat-value { font-size: 24px; font-weight: 700; margin-top: 4px; font-family: var(--font-mono); }

        /* Progress Bar */
        .progress-wrapper {
            background: #090d16;
            border: 1px solid var(--border);
            border-radius: 8px;
            height: 16px;
            overflow: hidden;
            margin-bottom: 24px;
            position: relative;
        }
        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg, var(--secondary), var(--primary));
            width: 0%;
            transition: width 0.3s ease;
            box-shadow: 0 0 12px var(--primary);
        }

        /* Results Table */
        table { width: 100%; border-collapse: collapse; font-size: 14px; }
        th {
            background: #0c121e;
            color: var(--text-muted);
            text-align: left;
            padding: 12px 14px;
            font-size: 12px;
            text-transform: uppercase;
            border-bottom: 2px solid var(--border);
        }
        td {
            padding: 12px 14px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
            font-family: var(--font-mono);
        }
        tr:hover td { background: var(--bg-card-alt); }

        /* Badges */
        .badge {
            display: inline-block;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }
        .badge-open { background: rgba(0, 245, 155, 0.15); color: var(--success); border: 1px solid var(--success); }
        .badge-critical { background: rgba(255, 0, 85, 0.2); color: var(--danger); border: 1px solid var(--danger); }
        .badge-high { background: rgba(255, 183, 3, 0.2); color: var(--warning); border: 1px solid var(--warning); }
        .badge-low { background: rgba(0, 240, 255, 0.15); color: var(--primary); border: 1px solid var(--primary); }
        .badge-safe { background: rgba(0, 245, 155, 0.15); color: var(--success); border: 1px solid var(--success); }
        .badge-info { background: rgba(148, 163, 184, 0.15); color: var(--text-muted); border: 1px solid var(--border); }
    </style>
</head>
<body>
    <div class="container">
        <header class="header">
            <div class="brand">
                <h1>⚡ NetPulse Recon Web</h1>
                <p>Cyber Network Scanner & Live Port Enumeration</p>
            </div>
            <div id="lanInfo" class="lan-badge">Detecting Network...</div>
        </header>

        <div class="grid-main">
            <!-- Sidebar Controls -->
            <div class="card">
                <div class="card-title">🎯 Scan Parameters</div>

                <div class="form-group">
                    <label>Target IP / Hostname / Subnet</label>
                    <input type="text" id="targetInput" value="127.0.0.1" placeholder="e.g. 192.168.1.1 or 127.0.0.1">
                </div>

                <div class="form-group">
                    <label>Ports to Scan</label>
                    <input type="text" id="portsInput" value="top100" placeholder="e.g. 80,443,8000-8080 or top100">
                    <div class="preset-grid">
                        <button type="button" class="preset-btn" onclick="setPreset('top20')">Top 20</button>
                        <button type="button" class="preset-btn active" onclick="setPreset('top100')">Top 100</button>
                        <button type="button" class="preset-btn" onclick="setPreset('web')">Web (80/443)</button>
                        <button type="button" class="preset-btn" onclick="setPreset('database')">Database</button>
                        <button type="button" class="preset-btn" onclick="setPreset('1-1024')">1-1024</button>
                        <button type="button" class="preset-btn" onclick="setPreset('all')">Full 65k</button>
                    </div>
                </div>

                <div class="form-group" style="display: flex; gap: 12px;">
                    <div style="flex: 1;">
                        <label>Threads</label>
                        <input type="number" id="threadsInput" value="100" min="10" max="300">
                    </div>
                    <div style="flex: 1;">
                        <label>Timeout (s)</label>
                        <input type="number" id="timeoutInput" value="1.0" step="0.2" min="0.2" max="5.0">
                    </div>
                </div>

                <button class="btn btn-scan" id="startBtn" onclick="startScan()">
                    🚀 Initiate Network Scan
                </button>
                <button class="btn btn-stop" id="stopBtn" style="display:none;" onclick="stopScan()">
                    ⏹ Terminate Scan
                </button>
            </div>

            <!-- Main Results Area -->
            <div>
                <div class="stats-bar">
                    <div class="stat-box">
                        <div class="stat-label">Scan Status</div>
                        <div class="stat-value" id="statusVal" style="color: var(--primary);">IDLE</div>
                    </div>
                    <div class="stat-box">
                        <div class="stat-label">Open Ports Found</div>
                        <div class="stat-value" id="openCountVal" style="color: var(--success);">0</div>
                    </div>
                    <div class="stat-box">
                        <div class="stat-label">Elapsed Time</div>
                        <div class="stat-value" id="elapsedVal">0.0s</div>
                    </div>
                    <div class="stat-box">
                        <div class="stat-label">High Risk Alerts</div>
                        <div class="stat-value" id="riskVal" style="color: var(--danger);">0</div>
                    </div>
                </div>

                <div class="progress-wrapper">
                    <div class="progress-fill" id="progressBar"></div>
                </div>

                <div class="card">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
                        <div class="card-title" style="margin-bottom: 0;">📡 Live Service Feed</div>
                        <span id="currentProbeText" style="font-size: 13px; color: var(--text-muted); font-family: var(--font-mono);"></span>
                    </div>

                    <div style="overflow-x: auto; max-height: 480px;">
                        <table id="portsTable">
                            <thead>
                                <tr>
                                    <th>Port</th>
                                    <th>State</th>
                                    <th>Service</th>
                                    <th>Risk</th>
                                    <th>Latency</th>
                                    <th>Banner / Fingerprint</th>
                                </tr>
                            </thead>
                            <tbody id="portsBody">
                                <tr><td colspan="6" style="text-align:center; color:#64748b; padding:40px;">No scan active. Configure parameters and click Initiate.</td></tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script>
        let pollTimer = null;

        // Fetch network info on load
        fetch('/api/info')
            .then(res => res.json())
            .then(data => {
                document.getElementById('lanInfo').innerText = `Host: ${data.hostname} | LAN: ${data.local_ip}`;
            });

        function setPreset(val) {
            document.getElementById('portsInput').value = val;
            document.querySelectorAll('.preset-btn').forEach(b => b.classList.remove('active'));
            event.target.classList.add('active');
        }

        function startScan() {
            const target = document.getElementById('targetInput').value.trim();
            const ports = document.getElementById('portsInput').value.trim();
            const threads = parseInt(document.getElementById('threadsInput').value) || 100;
            const timeout = parseFloat(document.getElementById('timeoutInput').value) || 1.0;

            if (!target) return alert('Please enter target IP or hostname');

            document.getElementById('startBtn').style.display = 'none';
            document.getElementById('stopBtn').style.display = 'block';
            document.getElementById('portsBody').innerHTML = '';
            document.getElementById('statusVal').innerText = 'SCANNING';
            document.getElementById('statusVal').style.color = '#00f0ff';

            fetch('/api/scan', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({target, ports, threads, timeout, service_detect: true})
            }).then(() => {
                if (pollTimer) clearInterval(pollTimer);
                pollTimer = setInterval(pollStatus, 500);
            });
        }

        function stopScan() {
            fetch('/api/stop', {method: 'POST'});
        }

        function pollStatus() {
            fetch('/api/status')
                .then(res => res.json())
                .then(data => {
                    const pct = data.ports_total > 0 ? Math.round((data.ports_completed / data.ports_total) * 100) : 0;
                    document.getElementById('progressBar').style.width = pct + '%';
                    document.getElementById('elapsedVal').innerText = data.elapsed_s.toFixed(1) + 's';
                    document.getElementById('currentProbeText').innerText = data.current_ip ? `Scanning ${data.current_ip} (${pct}%)` : '';

                    if (data.status === 'completed' || data.status === 'idle') {
                        clearInterval(pollTimer);
                        document.getElementById('startBtn').style.display = 'block';
                        document.getElementById('stopBtn').style.display = 'none';
                        document.getElementById('statusVal').innerText = 'COMPLETED';
                        document.getElementById('statusVal').style.color = '#00f59b';
                    }

                    renderPorts(data.found_ports);
                });
        }

        function renderPorts(ports) {
            document.getElementById('openCountVal').innerText = ports.length;
            let criticalCount = 0;

            if (ports.length === 0) return;

            let html = '';
            ports.forEach(p => {
                if (p.risk === 'CRITICAL' || p.risk === 'HIGH') criticalCount++;
                const badgeClass = `badge-${p.risk.toLowerCase()}`;
                html += `<tr>
                    <td style="color:#00f0ff; font-weight:700;">${p.port}/tcp</td>
                    <td><span class="badge badge-open">● OPEN</span></td>
                    <td style="color:#fff; font-weight:600;">${p.service}</td>
                    <td><span class="badge ${badgeClass}">${p.risk}</span></td>
                    <td>${p.latency_ms.toFixed(1)} ms</td>
                    <td style="color:#cbd5e1; max-width:300px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${p.banner || p.hint || '-'}</td>
                </tr>`;
            });
            document.getElementById('riskVal').innerText = criticalCount;
            document.getElementById('portsBody').innerHTML = html;
        }
    </script>
</body>
</html>
"""

class NetPulseWebHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Suppress noisy HTTP request logging in terminal
        return

    def do_GET(self):
        global current_scan_state
        if self.path == "/" or self.path == "/index.html":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(WEB_HTML.encode("utf-8"))
        elif self.path == "/api/info":
            info = get_local_network_info()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(info).encode("utf-8"))
        elif self.path == "/api/status":
            with scan_lock:
                if current_scan_state["status"] == "scanning":
                    current_scan_state["elapsed_s"] = time.time() - current_scan_state["start_time"]
                data = dict(current_scan_state)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        global current_scan_state, abort_requested
        if self.path == "/api/scan":
            content_len = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(body)
            except Exception:
                payload = {}

            target_str = payload.get("target", "127.0.0.1")
            ports_str = payload.get("ports", "top100")
            threads = int(payload.get("threads", 100))
            timeout = float(payload.get("timeout", 1.0))

            targets = parse_targets(target_str)
            ports = parse_ports(ports_str)

            with scan_lock:
                abort_requested = False
                current_scan_state = {
                    "status": "scanning",
                    "target": target_str,
                    "ports_total": len(ports) * len(targets),
                    "ports_completed": 0,
                    "current_ip": targets[0] if targets else "",
                    "found_ports": [],
                    "live_hosts": [],
                    "error_message": "",
                    "start_time": time.time(),
                    "elapsed_s": 0
                }

            threading.Thread(target=self._run_background_scan, args=(targets, ports, threads, timeout), daemon=True).start()

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "started"}).encode("utf-8"))

        elif self.path == "/api/stop":
            with scan_lock:
                abort_requested = True
                current_scan_state["status"] = "idle"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "stopped"}).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def _run_background_scan(self, targets: List[str], ports: List[int], threads: int, timeout: float):
        global current_scan_state, abort_requested
        scanner = NetworkScanner(threads=threads, timeout=timeout, grab_banners=True)

        for target in targets:
            if abort_requested:
                break
            with scan_lock:
                current_scan_state["current_ip"] = target

            def progress_cb(completed: int, total: int, port_res: PortResult):
                if abort_requested:
                    return
                with scan_lock:
                    current_scan_state["ports_completed"] += 1
                    if port_res:
                        current_scan_state["found_ports"].append(port_res.to_dict())

            scanner.scan_host(target, ports, progress_callback=progress_cb)

        with scan_lock:
            current_scan_state["status"] = "completed"
            current_scan_state["elapsed_s"] = time.time() - current_scan_state["start_time"]

def start_web_server(host: str = "127.0.0.1", port: int = 5000):
    server = HTTPServer((host, port), NetPulseWebHandler)
    server.serve_forever()

# ⚡ NetPulse - Cyber Recon & High-Performance Network Scanner

**NetPulse** is a modern, attractive, and fast network reconnaissance and port scanning tool built in Python. Designed for security professionals, penetration testers, network administrators, and cybersecurity enthusiasts, NetPulse combines **raw scanning speed** with a **cyberpunk aesthetic UI**, an **interactive terminal menu**, and a **built-in browser-based Web GUI**.

---

## ✨ Features

- 🎨 **Attractive Cyberpunk Terminal UI**:
  - Glowing ASCII banner with auto-detected LAN network configuration.
  - Multi-colored Rich tables with service breakdown, status badges, and latency.
  - Animated live progress bars displaying real-time scan rates (`ports/second`) and estimated time.
- ⚡ **High-Speed Multi-Threaded Engine**:
  - Scans hundreds of ports per second using configurable thread pools (`ThreadPoolExecutor`).
  - Supports custom timeouts and aggressive scanning modes.
- 🔍 **Service Fingerprinting & Banner Grabbing**:
  - Automatically identifies active services (HTTP, HTTPS, SSH, FTP, SMTP, MySQL, SMB, etc.).
  - Grabs HTTP Server headers, SSH version banners, and protocol banners.
- 🛡️ **Intelligent Risk & Vulnerability Scoring**:
  - Flags plaintext and high-risk exposed protocols (Telnet, FTP, unencrypted HTTP, exposed databases, SMB, ADB, VNC, RDP).
  - Assigns severity badges: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `SAFE`, `INFO`.
- 🌐 **Subnet & Live Host Discovery (Ping & TCP Sweep)**:
  - Scans entire subnets (e.g. `192.168.1.0/24` or `10.0.0.1-50`) to find alive devices.
  - Dual-mode discovery using ICMP ping and high-speed TCP SYN/connect probes (effective even when ICMP is firewalled).
  - Reverse DNS hostname resolution for discovered devices.
- 📊 **Standalone HTML & JSON Reports**:
  - Generates a sleek, dark-mode cybersecurity dashboard report with metric cards and filterable tables.
  - Works 100% offline with zero external dependencies.
- 🚀 **Embedded Web Dashboard (GUI Mode)**:
  - Run `python netscan.py --web` to launch a responsive, browser-based web dashboard.
  - Real-time scanning controls, presets, live service feeds, and export capabilities without installing Node.js or external servers.
- 🧙 **Interactive Menu Mode**:
  - Running `python netscan.py` without arguments launches an interactive terminal wizard.

---

## 🚀 Quick Start

### 1. Installation
Install the only dependency (`rich`):

```bash
pip install -r requirements.txt
```

### 2. Interactive Mode (Zero flags needed)
Just run:
```bash
python netscan.py
```
This launches the interactive wizard where you can choose between Subnet Discovery, Quick Scan, Standard Scan, Deep Scan, or Web Dashboard.

---

## 🛠️ Command-Line Usage

### Fast Port Scan (Top 100 Ports)
```bash
python netscan.py -t 192.168.1.1
```

### Quick Scan (Top 20 Ports)
```bash
python netscan.py -t 192.168.1.50 -p top20
```

### Custom Port Range
```bash
python netscan.py -t 192.168.1.1 -p 80,443,8000-8080,8443
```

### Scan Specific Categories
```bash
# Scan common web ports
python netscan.py -t scanme.nmap.org -p web

# Scan common database ports
python netscan.py -t 192.168.1.10 -p database

# Scan all 65,535 ports
python netscan.py -t 192.168.1.1 -p all -T 250
```

### LAN Host Discovery Sweep (Find all live machines)
```bash
python netscan.py -t 192.168.1.0/24 --sweep
```

### Export Beautiful HTML and JSON Reports
```bash
python netscan.py -t 192.168.1.1 -p top100 --html audit_report.html --json audit_report.json
```

---

## 🌐 Web Dashboard Mode

Launch the built-in Cyber Web Dashboard:
```bash
python netscan.py --web
```
Or specify a custom port:
```bash
python netscan.py --web --web-port 8080
```
Then navigate to `http://127.0.0.1:5000` in your web browser.

---

## 📋 Command-Line Arguments Reference

| Flag | Short | Description | Default |
|------|-------|-------------|---------|
| `--target` | `-t` | Target IP, domain, range (`1.1.1.1-20`), or CIDR (`192.168.1.0/24`) | *Required for CLI* |
| `--ports` | `-p` | Port range, list, or preset (`top20`, `top100`, `web`, `database`, `all`) | `top100` |
| `--threads` | `-T` | Number of concurrent worker threads | `100` |
| `--timeout` | `-w` | Connection timeout in seconds | `1.0` |
| `--sweep` | | Perform ping/host discovery sweep only | `False` |
| `--no-banner` | | Disable service banner grabbing & fingerprinting | `False` |
| `--html` | | Generate a standalone HTML report file | `None` |
| `--json` | | Export results into structured JSON file | `None` |
| `--web` | | Launch the interactive Web GUI server | `False` |
| `--web-port` | | Port for the Web GUI server | `5000` |

---

## 📁 Project Architecture

```
offensive project/
├── netscan.py            # Main entry point & CLI controller
├── requirements.txt      # Project dependencies (rich)
├── README.md             # Documentation and usage guide
├── scanner/              # Core scanning package
│   ├── __init__.py       # Package definition
│   ├── core.py           # Multi-threaded scanning engine & host discovery
│   ├── services.py       # Port mapping, banner grabbing, and risk scoring
│   ├── utils.py          # IP/CIDR/range parsing & LAN interface detection
│   ├── ui.py             # Rich terminal UI, cyberpunk banners & interactive wizard
│   ├── reporter.py       # HTML & JSON report generator
│   └── web_server.py     # Built-in lightweight Cyber Web Dashboard
```

---

## 🔒 Security & Ethical Notice
This tool is intended for authorized security audits, educational purposes, and network administration on systems you own or have explicit permission to test.

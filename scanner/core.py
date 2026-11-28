import socket
import time
import subprocess
import platform
import concurrent.futures
from typing import List, Dict, Any, Callable, Optional, Tuple
from scanner.services import get_service_info, grab_banner

class PortResult:
    def __init__(self, port: int, state: str, latency_ms: float, service: str, desc: str, risk: str, hint: str, banner: str = ""):
        self.port = port
        self.state = state
        self.latency_ms = latency_ms
        self.service = service
        self.desc = desc
        self.risk = risk
        self.hint = hint
        self.banner = banner

    def to_dict(self) -> Dict[str, Any]:
        return {
            "port": self.port,
            "state": self.state,
            "latency_ms": round(self.latency_ms, 2),
            "service": self.service,
            "desc": self.desc,
            "risk": self.risk,
            "hint": self.hint,
            "banner": self.banner
        }

class HostResult:
    def __init__(self, ip: str, hostname: str = "", is_up: bool = False, latency_ms: float = 0.0):
        self.ip = ip
        self.hostname = hostname
        self.is_up = is_up
        self.latency_ms = latency_ms
        self.ports: List[PortResult] = []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "is_up": self.is_up,
            "latency_ms": round(self.latency_ms, 2),
            "ports": [p.to_dict() for p in self.ports]
        }

class NetworkScanner:
    """
    High-performance multi-threaded network scanner with host discovery,
    port scanning, banner grabbing, and latency measurements.
    """
    def __init__(self, threads: int = 100, timeout: float = 1.0, grab_banners: bool = True):
        self.threads = min(threads, 300)
        self.timeout = timeout
        self.grab_banners = grab_banners

    def ping_host(self, host: str) -> Tuple[bool, float]:
        """
        Pings a host using OS ping or TCP fallback on standard ports.
        Returns (is_up, latency_ms).
        """
        start_time = time.time()
        # Fast TCP ping probe first (reliable on modern networks where ICMP is blocked)
        probe_ports = [80, 443, 22, 135, 445, 8080]
        for port in probe_ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.4)
                code = s.connect_ex((host, port))
                s.close()
                if code == 0:
                    latency = (time.time() - start_time) * 1000
                    return True, latency
            except Exception:
                pass

        # Fallback to ICMP ping
        is_windows = platform.system().lower() == "windows"
        cmd = ["ping", "-n", "1", "-w", "500", host] if is_windows else ["ping", "-c", "1", "-W", "1", host]
        
        try:
            t0 = time.time()
            proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            latency = (time.time() - t0) * 1000
            if proc.returncode == 0:
                return True, latency
        except Exception:
            pass

        return False, 0.0

    def resolve_hostname(self, host: str) -> str:
        """Attempts reverse DNS resolution."""
        try:
            name, _, _ = socket.gethostbyaddr(host)
            return name
        except Exception:
            return ""

    def scan_single_port(self, host: str, port: int) -> Optional[PortResult]:
        """
        Scans a single TCP port on target host.
        """
        t_start = time.time()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            res = s.connect_ex((host, port))
            s.close()
            
            if res == 0:
                latency = (time.time() - t_start) * 1000
                svc = get_service_info(port)
                banner = ""
                if self.grab_banners:
                    banner = grab_banner(host, port, timeout=min(self.timeout, 1.2))

                return PortResult(
                    port=port,
                    state="open",
                    latency_ms=latency,
                    service=svc["name"],
                    desc=svc["desc"],
                    risk=svc["risk"],
                    hint=svc["hint"],
                    banner=banner
                )
        except Exception:
            pass
        return None

    def scan_host(self, host: str, ports: List[int], progress_callback: Optional[Callable[[int, int, Optional[PortResult]], None]] = None) -> HostResult:
        """
        Scans a list of ports on a specific host.
        Calls progress_callback(completed_count, total_count, last_found_port) on each port.
        """
        hostname = self.resolve_hostname(host)
        is_up, ping_latency = self.ping_host(host)
        
        host_result = HostResult(
            ip=host,
            hostname=hostname,
            is_up=is_up,
            latency_ms=ping_latency
        )

        total_ports = len(ports)
        completed = 0

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_port = {executor.submit(self.scan_single_port, host, p): p for p in ports}
            for future in concurrent.futures.as_completed(future_to_port):
                completed += 1
                try:
                    port_res = future.result()
                    if port_res:
                        host_result.ports.append(port_res)
                        host_result.is_up = True
                    if progress_callback:
                        progress_callback(completed, total_ports, port_res)
                except Exception:
                    if progress_callback:
                        progress_callback(completed, total_ports, None)

        # Sort found ports numerically
        host_result.ports.sort(key=lambda p: p.port)
        return host_result

    def discover_live_hosts(self, targets: List[str], progress_callback: Optional[Callable[[int, int, Optional[HostResult]], None]] = None) -> List[HostResult]:
        """
        Performs fast host discovery across a subnet or list of targets.
        """
        live_hosts: List[HostResult] = []
        total = len(targets)
        completed = 0

        def check_host(ip: str) -> Optional[HostResult]:
            up, lat = self.ping_host(ip)
            if up:
                hname = self.resolve_hostname(ip)
                return HostResult(ip=ip, hostname=hname, is_up=True, latency_ms=lat)
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(self.threads, 120)) as executor:
            future_to_ip = {executor.submit(check_host, ip): ip for ip in targets}
            for future in concurrent.futures.as_completed(future_to_ip):
                completed += 1
                try:
                    res = future.result()
                    if res:
                        live_hosts.append(res)
                    if progress_callback:
                        progress_callback(completed, total, res)
                except Exception:
                    if progress_callback:
                        progress_callback(completed, total, None)

        # Sort by IP address
        try:
            live_hosts.sort(key=lambda h: socket.inet_aton(h.ip))
        except Exception:
            live_hosts.sort(key=lambda h: h.ip)
        return live_hosts

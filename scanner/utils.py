import socket
import ipaddress
import re
from typing import List, Tuple, Optional

# Top Ports Presets
TOP_20_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 8080]

TOP_100_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 119, 123, 135, 137, 138, 139, 143,
    161, 162, 179, 389, 443, 445, 465, 500, 514, 515, 520, 587, 631, 636, 873, 902, 989, 990,
    993, 995, 1025, 1080, 1194, 1433, 1434, 1521, 1723, 1812, 1813, 2049, 2082, 2083, 2086,
    2087, 2181, 2222, 2375, 2376, 3000, 3128, 3306, 3389, 3690, 4333, 4444, 5000, 5222, 5432,
    5555, 5601, 5672, 5900, 5985, 5986, 6000, 6379, 7001, 8000, 8080, 8081, 8443, 8888, 9000,
    9042, 9090, 9092, 9200, 9300, 9418, 9999, 10000, 11211, 27017, 27018, 27019, 28017, 50000
]

def parse_targets(target_input: str) -> List[str]:
    """
    Parses various target input formats:
    - Single IP: "192.168.1.1"
    - Hostname: "scanme.nmap.org" or "localhost"
    - CIDR: "192.168.1.0/24"
    - IP Range: "192.168.1.1-192.168.1.30"
    - Comma-separated: "192.168.1.1, 192.168.1.5, example.com"
    """
    target_input = target_input.strip()
    if not target_input:
        return []

    targets = []
    parts = [p.strip() for p in target_input.split(",") if p.strip()]

    for part in parts:
        # Check for range e.g. 192.168.1.1-192.168.1.20 or 192.168.1.1-20
        if "-" in part:
            range_parts = part.split("-")
            start_str = range_parts[0].strip()
            end_str = range_parts[1].strip()
            
            try:
                start_ip = ipaddress.IPv4Address(start_str)
                if "." in end_str:
                    end_ip = ipaddress.IPv4Address(end_str)
                else:
                    # e.g. 192.168.1.1 - 20
                    base_parts = start_str.split(".")
                    base_parts[-1] = end_str
                    end_ip = ipaddress.IPv4Address(".".join(base_parts))
                
                cur_int = int(start_ip)
                end_int = int(end_ip)
                if cur_int > end_int:
                    cur_int, end_int = end_int, cur_int
                
                # Limit range to max 512 IPs per batch for safety
                count = end_int - cur_int + 1
                if count > 512:
                    end_int = cur_int + 511
                
                for ip_int in range(cur_int, end_int + 1):
                    targets.append(str(ipaddress.IPv4Address(ip_int)))
                continue
            except Exception:
                pass

        # Check for CIDR e.g. 192.168.1.0/24
        if "/" in part:
            try:
                net = ipaddress.IPv4Network(part, strict=False)
                # Limit /16 or larger to first 512 for responsive scanning
                hosts = list(net.hosts())
                if len(hosts) > 512:
                    hosts = hosts[:512]
                targets.extend([str(h) for h in hosts])
                continue
            except Exception:
                pass

        # Check single IP or resolve hostname
        try:
            ip = ipaddress.IPv4Address(part)
            targets.append(str(ip))
        except ValueError:
            # Assume it's a domain/hostname
            try:
                resolved_ip = socket.gethostbyname(part)
                targets.append(resolved_ip)
            except Exception:
                # Keep original part for error reporting
                targets.append(part)

    # Return unique targets while preserving order
    seen = set()
    unique_targets = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            unique_targets.append(t)
    return unique_targets

def parse_ports(port_input: str) -> List[int]:
    """
    Parses port input string:
    - Presets: "top20", "top100", "common", "web", "all"
    - Ranges: "1-1024"
    - Comma-separated: "21,22,80,443,8000-8080"
    """
    cleaned = str(port_input).strip().lower()
    if cleaned in ["top20", "quick", "fast"]:
        return sorted(list(set(TOP_20_PORTS)))
    if cleaned in ["top100", "standard", "default", "common"]:
        return sorted(list(set(TOP_100_PORTS)))
    if cleaned == "web":
        return [80, 443, 8000, 8008, 8080, 8443, 8888, 9000]
    if cleaned == "database":
        return [1433, 1521, 3306, 5432, 6379, 9042, 27017]
    if cleaned == "all":
        return list(range(1, 65536))

    ports = set()
    parts = cleaned.split(",")
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            sub = part.split("-")
            try:
                p_start = int(sub[0].strip())
                p_end = int(sub[1].strip())
                if p_start > p_end:
                    p_start, p_end = p_end, p_start
                p_start = max(1, p_start)
                p_end = min(65535, p_end)
                ports.update(range(p_start, p_end + 1))
            except ValueError:
                pass
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
            except ValueError:
                pass

    return sorted(list(ports)) if ports else TOP_20_PORTS

def get_local_network_info() -> dict:
    """
    Detects local machine IP, default gateway subnet suggestion, and hostname.
    """
    hostname = socket.gethostname()
    local_ip = "127.0.0.1"
    try:
        # Use dummy UDP socket to find outbound interface IP without sending data
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
    except Exception:
        try:
            local_ip = socket.gethostbyname(hostname)
        except Exception:
            pass

    # Suggest subnet CIDR
    if local_ip.startswith("192.168.") or local_ip.startswith("10.") or local_ip.startswith("172."):
        ip_parts = local_ip.split(".")
        suggested_subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
    else:
        suggested_subnet = "192.168.1.0/24"

    return {
        "hostname": hostname,
        "local_ip": local_ip,
        "suggested_subnet": suggested_subnet
    }

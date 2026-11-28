import socket
import ssl
import re
from typing import Dict, Any, Tuple

# Comprehensive port to service dictionary
COMMON_SERVICES: Dict[int, Dict[str, Any]] = {
    21: {"name": "FTP", "desc": "File Transfer Protocol", "risk": "HIGH", "hint": "Plaintext credentials"},
    22: {"name": "SSH", "desc": "Secure Shell", "risk": "LOW", "hint": "Check authentication & key settings"},
    23: {"name": "Telnet", "desc": "Telnet Protocol", "risk": "CRITICAL", "hint": "Insecure unencrypted remote console"},
    25: {"name": "SMTP", "desc": "Simple Mail Transfer", "risk": "MEDIUM", "hint": "Mail relay check needed"},
    53: {"name": "DNS", "desc": "Domain Name System", "risk": "LOW", "hint": "Check for open DNS recursion"},
    67: {"name": "DHCP", "desc": "DHCP Server", "risk": "LOW", "hint": "Network configuration"},
    68: {"name": "DHCP", "desc": "DHCP Client", "risk": "LOW", "hint": "Network configuration"},
    69: {"name": "TFTP", "desc": "Trivial FTP", "risk": "HIGH", "hint": "No authentication"},
    80: {"name": "HTTP", "desc": "Hypertext Transfer Protocol", "risk": "LOW", "hint": "Unencrypted web traffic"},
    88: {"name": "Kerberos", "desc": "Kerberos Auth", "risk": "MEDIUM", "hint": "Active Directory service"},
    110: {"name": "POP3", "desc": "Post Office Protocol", "risk": "MEDIUM", "hint": "Plaintext mail access"},
    111: {"name": "RPC", "desc": "RPCbind / Portmapper", "risk": "HIGH", "hint": "Information disclosure"},
    119: {"name": "NNTP", "desc": "Network News Protocol", "risk": "LOW", "hint": "Usenet news"},
    123: {"name": "NTP", "desc": "Network Time Protocol", "risk": "LOW", "hint": "Time synchronization"},
    135: {"name": "MSRPC", "desc": "Microsoft RPC Endpoint", "risk": "HIGH", "hint": "Common attack surface on Windows"},
    137: {"name": "NetBIOS-NS", "desc": "NetBIOS Name Service", "risk": "MEDIUM", "hint": "NetBIOS leaks hostnames"},
    138: {"name": "NetBIOS-DGM", "desc": "NetBIOS Datagram", "risk": "MEDIUM", "hint": "Local network sharing"},
    139: {"name": "NetBIOS-SSN", "desc": "NetBIOS Session Service", "risk": "HIGH", "hint": "Legacy file sharing"},
    143: {"name": "IMAP", "desc": "Internet Message Access", "risk": "MEDIUM", "hint": "Check TLS encryption"},
    161: {"name": "SNMP", "desc": "SNMP Agent", "risk": "HIGH", "hint": "Check default public/private strings"},
    389: {"name": "LDAP", "desc": "Lightweight Directory Access", "risk": "MEDIUM", "hint": "Directory queries"},
    443: {"name": "HTTPS", "desc": "HTTP over TLS/SSL", "risk": "SAFE", "hint": "Encrypted secure web"},
    445: {"name": "SMB", "desc": "Microsoft SMB Active Directory", "risk": "HIGH", "hint": "Check SMBv1 and anonymous shares"},
    465: {"name": "SMTPS", "desc": "Secure SMTP", "risk": "SAFE", "hint": "Encrypted email delivery"},
    500: {"name": "IKE", "desc": "IPSec Key Exchange", "risk": "LOW", "hint": "VPN tunnel negotiation"},
    514: {"name": "Syslog", "desc": "System Logging", "risk": "MEDIUM", "hint": "Logs transmission"},
    587: {"name": "Submission", "desc": "SMTP Submission", "risk": "LOW", "hint": "STARTTLS supported"},
    631: {"name": "IPP/CUPS", "desc": "Internet Printing Protocol", "risk": "MEDIUM", "hint": "Printer sharing interface"},
    636: {"name": "LDAPS", "desc": "Secure LDAP", "risk": "SAFE", "hint": "Encrypted directory service"},
    873: {"name": "Rsync", "desc": "Rsync File Transfer", "risk": "HIGH", "hint": "Check for open sync modules"},
    993: {"name": "IMAPS", "desc": "Secure IMAP", "risk": "SAFE", "hint": "Encrypted mail access"},
    995: {"name": "POP3S", "desc": "Secure POP3", "risk": "SAFE", "hint": "Encrypted mail retrieval"},
    1080: {"name": "SOCKS", "desc": "SOCKS Proxy", "risk": "HIGH", "hint": "Proxy gateway"},
    1194: {"name": "OpenVPN", "desc": "OpenVPN Server", "risk": "SAFE", "hint": "Virtual Private Network"},
    1433: {"name": "MSSQL", "desc": "Microsoft SQL Server", "risk": "HIGH", "hint": "Database server - check auth"},
    1521: {"name": "Oracle", "desc": "Oracle Database", "risk": "HIGH", "hint": "Database listener"},
    1723: {"name": "PPTP", "desc": "PPTP VPN", "risk": "HIGH", "hint": "Deprecated weak encryption"},
    2049: {"name": "NFS", "desc": "Network File System", "risk": "HIGH", "hint": "Check for unauthenticated exports"},
    2082: {"name": "cPanel", "desc": "cPanel Web Hosting", "risk": "LOW", "hint": "Hosting management"},
    2083: {"name": "cPanel-SSL", "desc": "cPanel Secure Admin", "risk": "SAFE", "hint": "Hosting admin console"},
    2181: {"name": "ZooKeeper", "desc": "Apache ZooKeeper", "risk": "HIGH", "hint": "Cluster coordination"},
    2222: {"name": "SSH-Alt", "desc": "Alternative SSH", "risk": "LOW", "hint": "Custom SSH port"},
    2375: {"name": "Docker", "desc": "Docker Daemon (Insecure)", "risk": "CRITICAL", "hint": "Root API access without auth"},
    2376: {"name": "Docker-SSL", "desc": "Docker Daemon (TLS)", "risk": "MEDIUM", "hint": "Encrypted Docker API"},
    3000: {"name": "Node/React", "desc": "Development Web Server", "risk": "LOW", "hint": "Common web app port"},
    3128: {"name": "Squid", "desc": "Squid Proxy Cache", "risk": "MEDIUM", "hint": "Web caching proxy"},
    3306: {"name": "MySQL", "desc": "MySQL Database", "risk": "HIGH", "hint": "Check root remote access"},
    3389: {"name": "RDP", "desc": "Remote Desktop Protocol", "risk": "HIGH", "hint": "Brute-force target, check NLA"},
    4444: {"name": "Metasploit", "desc": "Default Shell/Payload", "risk": "CRITICAL", "hint": "Suspicious backdoor indicator"},
    5000: {"name": "Flask/UPnP", "desc": "Python Flask / UPnP", "risk": "LOW", "hint": "Web app or router UPnP"},
    5432: {"name": "PostgreSQL", "desc": "PostgreSQL Database", "risk": "HIGH", "hint": "Database engine"},
    5555: {"name": "Android-ADB", "desc": "ADB Remote Debugging", "risk": "CRITICAL", "hint": "Device root debug bridge"},
    5601: {"name": "Kibana", "desc": "Elasticsearch Kibana", "risk": "MEDIUM", "hint": "Log analytics dashboard"},
    5672: {"name": "RabbitMQ", "desc": "AMQP Message Broker", "risk": "LOW", "hint": "Message queue service"},
    5900: {"name": "VNC", "desc": "Virtual Network Computing", "risk": "HIGH", "hint": "Remote desktop screen sharing"},
    5985: {"name": "WinRM-HTTP", "desc": "Windows Remote Mgmt", "risk": "HIGH", "hint": "PowerShell remoting over HTTP"},
    5986: {"name": "WinRM-HTTPS", "desc": "Windows Remote Mgmt TLS", "risk": "LOW", "hint": "Secure PowerShell remoting"},
    6379: {"name": "Redis", "desc": "Redis In-Memory Store", "risk": "HIGH", "hint": "Often configured without password"},
    7001: {"name": "WebLogic", "desc": "Oracle WebLogic", "risk": "HIGH", "hint": "Enterprise Java middleware"},
    8000: {"name": "HTTP-Alt", "desc": "Alternative HTTP / Django", "risk": "LOW", "hint": "Development web service"},
    8080: {"name": "HTTP-Proxy", "desc": "HTTP Alternate / Tomcat", "risk": "LOW", "hint": "Web server or application proxy"},
    8081: {"name": "HTTP-Alt2", "desc": "Alternative HTTP Service", "risk": "LOW", "hint": "Secondary web service"},
    8443: {"name": "HTTPS-Alt", "desc": "HTTPS Alternate Service", "risk": "SAFE", "hint": "SSL web portal"},
    8888: {"name": "Jupyter/HTTP", "desc": "Jupyter Notebook / Web", "risk": "MEDIUM", "hint": "Interactive data science notebook"},
    9000: {"name": "PHP-FPM/Sonar", "desc": "FastCGI / SonarQube", "risk": "LOW", "hint": "Backend web engine"},
    9090: {"name": "Cockpit/Prom", "desc": "Cockpit / Prometheus", "risk": "LOW", "hint": "Monitoring / Linux admin UI"},
    9092: {"name": "Kafka", "desc": "Apache Kafka Broker", "risk": "LOW", "hint": "Event streaming platform"},
    9200: {"name": "Elasticsearch", "desc": "Elasticsearch REST API", "risk": "HIGH", "hint": "Check unauthenticated index access"},
    10000: {"name": "Webmin", "desc": "Webmin Admin Panel", "risk": "MEDIUM", "hint": "Linux server management"},
    11211: {"name": "Memcached", "desc": "Memcached Memory Cache", "risk": "HIGH", "hint": "DDoS amplification risk"},
    27017: {"name": "MongoDB", "desc": "MongoDB Database", "risk": "HIGH", "hint": "No-SQL database endpoint"}
}

def get_service_info(port: int) -> Dict[str, Any]:
    """Returns standard service mapping or generic fallback."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    return {
        "name": f"PORT-{port}",
        "desc": "Unknown Service",
        "risk": "INFO",
        "hint": "Custom or uncommon port"
    }

def grab_banner(host: str, port: int, timeout: float = 1.2) -> str:
    """
    Attempts banner grabbing from the service running on host:port.
    Handles HTTP, SSH, FTP, SMTP, and generic socket read.
    """
    banner = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))

        # Check if HTTP/HTTPS
        if port in [80, 443, 8000, 8080, 8443, 8888, 5000, 3000]:
            try:
                # Wrap with SSL if HTTPS
                sock_to_use = s
                if port in [443, 8443]:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock_to_use = ctx.wrap_socket(s, server_hostname=host)

                http_req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetPulse/1.0\r\nConnection: close\r\n\r\n"
                sock_to_use.sendall(http_req.encode("utf-8", errors="ignore"))
                response = sock_to_use.recv(1024).decode("utf-8", errors="ignore")

                # Extract Server header or status code
                server_match = re.search(r"Server:\s*([^\r\n]+)", response, re.IGNORECASE)
                status_match = re.search(r"HTTP/\d\.\d\s+(\d+\s+[^\r\n]+)", response)
                
                parts = []
                if status_match:
                    parts.append(status_match.group(1).strip())
                if server_match:
                    parts.append(f"Server: {server_match.group(1).strip()}")
                
                if parts:
                    banner = " | ".join(parts)
                else:
                    banner = "HTTP Service Active"
                
                sock_to_use.close()
                return banner
            except Exception:
                pass

        # For SSH, FTP, SMTP, and others that send an initial greeting
        try:
            raw = s.recv(512)
            if raw:
                cleaned = raw.decode("utf-8", errors="ignore").strip().replace("\r", " ").replace("\n", " ")
                cleaned = re.sub(r"\s+", " ", cleaned)
                if cleaned:
                    s.close()
                    return cleaned[:100]
        except socket.timeout:
            # Send a generic probe if passive wait timed out
            try:
                s.sendall(b"\r\n\r\nHELP\r\n")
                raw = s.recv(512)
                if raw:
                    cleaned = raw.decode("utf-8", errors="ignore").strip().replace("\r", " ").replace("\n", " ")
                    cleaned = re.sub(r"\s+", " ", cleaned)
                    if cleaned:
                        s.close()
                        return cleaned[:100]
            except Exception:
                pass

        s.close()
    except Exception:
        pass

    return banner

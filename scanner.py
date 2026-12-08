"""Core TCP connect scanner with service lookup, banner grabbing and risk rating."""
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

# port: (service, risk, advice)
SERVICES = {
    21: ("FTP", "High", "FTP sends credentials in plain text. Use SFTP instead."),
    22: ("SSH", "Medium", "Use key-based login and disable root login."),
    23: ("Telnet", "High", "Telnet is unencrypted. Disable it and use SSH."),
    25: ("SMTP", "Medium", "Close it unless this machine is a mail server."),
    53: ("DNS", "Low", "Restrict to trusted clients if not a DNS server."),
    80: ("HTTP", "Low", "Redirect traffic to HTTPS where possible."),
    110: ("POP3", "Medium", "Unencrypted mail retrieval. Prefer POP3S."),
    135: ("MS-RPC", "High", "Block at the firewall. Common attack target."),
    139: ("NetBIOS", "High", "Disable NetBIOS over TCP/IP if unused."),
    143: ("IMAP", "Medium", "Unencrypted mail access. Prefer IMAPS."),
    443: ("HTTPS", "Low", "Keep TLS certificates and server software updated."),
    445: ("SMB", "High", "Exposed SMB enables ransomware spread. Block externally."),
    1433: ("MS SQL", "High", "Databases should not be reachable from outside."),
    3306: ("MySQL", "High", "Bind to localhost or restrict by firewall."),
    3389: ("RDP", "High", "Use a VPN and strong credentials. Heavily attacked."),
    5432: ("PostgreSQL", "High", "Bind to localhost or restrict by firewall."),
    5900: ("VNC", "High", "Weak authentication. Tunnel through SSH or a VPN."),
    6379: ("Redis", "High", "Often has no password. Bind to localhost."),
    8000: ("HTTP-alt", "Low", "Development server? Close it when not in use."),
    8080: ("HTTP-proxy", "Low", "Check what is running and whether it is needed."),
    8443: ("HTTPS-alt", "Low", "Keep software updated."),
    27017: ("MongoDB", "High", "Require authentication and restrict access."),
}
COMMON_PORTS = sorted(SERVICES)
MAX_PORTS = 5000


def is_allowed_target(host, localnet_only=True):
    """Resolve host and, by default, allow only loopback/private addresses."""
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        raise ValueError(f"Cannot resolve '{host}'.")
    addr = ipaddress.ip_address(ip)
    if localnet_only and not (addr.is_private or addr.is_loopback):
        raise PermissionError(
            "Only localhost and private-network addresses can be scanned. "
            "Scan only systems you own or are authorized to test.")
    return ip


def parse_ports(spec):
    """'common', '1-1024' or '22,80,443' -> sorted port list."""
    spec = (spec or "common").strip().lower()
    if spec == "common":
        return COMMON_PORTS
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
            ports.update(range(a, b + 1))
        elif part:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("Ports must be between 1 and 65535.")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"Scan at most {MAX_PORTS} ports at once.")
    return sorted(ports)


def grab_banner(sock):
    try:
        sock.settimeout(0.6)
        return sock.recv(100).decode(errors="ignore").strip()[:80]
    except Exception:
        return ""


def scan_port(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        code = s.connect_ex((ip, port))
        if code == 0:
            state, banner = "open", grab_banner(s)
        elif code in (111, 61, 10061):  # connection refused (Linux/mac/Windows)
            state, banner = "closed", ""
        else:
            state, banner = "filtered", ""
    except socket.timeout:
        state, banner = "filtered", ""
    except OSError:
        state, banner = "filtered", ""
    finally:
        s.close()
    svc = SERVICES.get(port)
    if not svc:
        try:
            svc = (socket.getservbyport(port), "Medium" if state == "open" else "Low",
                   "Confirm this service is needed; close it if not.")
        except OSError:
            svc = ("unknown", "Medium" if state == "open" else "Low",
                   "Unknown service. Identify it and close it if unneeded.")
    return {"port": port, "state": state, "service": svc[0],
            "risk": svc[1] if state == "open" else "None",
            "advice": svc[2] if state == "open" else "", "banner": banner}


def run_scan(host, ports, timeout=0.5, workers=200, localnet_only=True):
    ip = is_allowed_target(host, localnet_only)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(lambda p: scan_port(ip, p, timeout), ports))
    summary = {s: sum(r["state"] == s for r in results)
               for s in ("open", "closed", "filtered")}
    summary["high_risk"] = sum(r["risk"] == "High" for r in results)
    return {"host": host, "ip": ip, "results": results, "summary": summary}

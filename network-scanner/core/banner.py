"""Banner grabbing and service detection."""
import socket

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    8000: "HTTP", 8080: "HTTP",135: "MSRPC",
}
HTTP_PORTS = {80, 8000, 8080, 8180}


def grab_banner(host, port, timeout=2.0):
    """Return what the service says about itself, or an empty string."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            if port in HTTP_PORTS:
                request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n"
                s.sendall(request.encode())
            data = s.recv(1024).decode(errors="replace")
    except OSError:
        return ""

    if data.startswith("HTTP/"):
        for line in data.splitlines():
            if line.lower().startswith("server:"):
                return line.strip()
    lines = data.strip().splitlines()
    if not lines:
        return ""
    return "".join(c for c in lines[0] if c.isprintable())[:200]


def identify_service(port, banner):
    """Trust the banner first, then fall back to the port number."""
    text = banner.lower()
    if text.startswith("ssh-"):
        return "SSH"
    if text.startswith("server:") or text.startswith("http/"):
        return "HTTPS" if port == 443 else "HTTP"
    if text.startswith("220") and "ftp" in text:
        return "FTP"
    if text.startswith("220") and "smtp" in text:
        return "SMTP"
    return SERVICES.get(port, "unknown")

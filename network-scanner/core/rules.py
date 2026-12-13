"""Simple risk checks. A flag means "look at this", not "proven vulnerable"."""
import ftplib
import re

RISKY_SERVICES = {
    "Telnet": "Telnet sends passwords in plain text",
    "FTP": "FTP sends passwords in plain text",
    "SMB": "SMB should not be exposed beyond a trusted network",
    "RDP": "Remote Desktop exposed; restrict access",
    "VNC": "VNC exposed; check that it needs a strong password",
}

OLD_VERSIONS = [
    (r"vsftpd[ _]2\.3\.4", "vsftpd 2.3.4 release had a known backdoor"),
    (r"openssh[_ ][1-6]\.", "Old OpenSSH version (older than 7.0)"),
    (r"apache/2\.[0-2]\.", "Apache 2.2 or older is end of life"),
    (r"proftpd 1\.3\.[0-3]", "Old ProFTPD version"),
]


def allows_anonymous_ftp(host, port, timeout=3.0):
    try:
        with ftplib.FTP() as ftp:
            ftp.connect(host, port, timeout=timeout)
            ftp.login()  # logs in as "anonymous"
            return True
    except ftplib.all_errors:
        return False


def check_risks(host, port, service, banner):
    flags = []
    if service in RISKY_SERVICES:
        flags.append(RISKY_SERVICES[service])
    for pattern, message in OLD_VERSIONS:
        if re.search(pattern, banner, re.IGNORECASE):
            flags.append(message)
    if service == "FTP" and allows_anonymous_ftp(host, port):
        flags.append("Anonymous FTP login is allowed")
    return flags

#!/usr/bin/env python3
"""Command-line entry point. Only scan systems you have permission to scan."""
import argparse
import ipaddress
import socket
import sys
import time
from datetime import datetime

from core.banner import grab_banner, identify_service
from core.rules import check_risks
from core.scan import scan_ports
from report.generate import write_html, write_json


def parse_ports(text):
    """Turn '22,80,1000-1010' into a sorted list of ports."""
    ports = set()
    try:
        for part in text.split(","):
            start, _, end = part.partition("-")
            first, last = int(start), int(end or start)
            if not 1 <= first <= last <= 65535:
                raise ValueError
            ports.update(range(first, last + 1))
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port list: {text!r}")
    return sorted(ports)


def positive_int(text):
    value = int(text)
    if not 1 <= value <= 500:
        raise argparse.ArgumentTypeError("must be between 1 and 500")
    return value


def show_progress(done, total):
    if done % 50 == 0 or done == total:
        print(f"\rScanned {done}/{total}", end="", file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description="Multithreaded TCP port scanner")
    parser.add_argument("target", help="IP address or hostname")
    parser.add_argument("-p", "--ports", type=parse_ports, default="1-1024")
    parser.add_argument("-t", "--threads", type=positive_int, default=100)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--report", action="store_true", help="save HTML and JSON")
    parser.add_argument("--authorized", action="store_true",
                        help="confirm you have permission to scan a public target")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")

    try:
        ip = socket.gethostbyname(args.target)
    except (OSError, UnicodeError):
        parser.error(f"cannot resolve host: {args.target}")

    address = ipaddress.ip_address(ip)
    local = address.is_private or address.is_loopback
    if not (local or args.target == "scanme.nmap.org" or args.authorized):
        parser.error("public target: add --authorized only if you have permission")

    print(f"Scanning {args.target} ({ip}), {len(args.ports)} ports")
    start = time.perf_counter()
    open_ports = scan_ports(ip, args.ports, args.threads, args.timeout, show_progress)
    duration = round(time.perf_counter() - start, 2)
    print(file=sys.stderr)

    results = []
    for port in open_ports:
        banner = grab_banner(ip, port)
        service = identify_service(port, banner)
        risks = check_risks(ip, port, service, banner)
        results.append({"port": port, "service": service,
                        "banner": banner, "risks": risks})
        print(f"{port:>5}/tcp  {service:<12} {banner}")
        for risk in risks:
            print(f"           [!] {risk}")

    print(f"{len(results)} open port(s), scan took {duration} s")
    if not results:
        print("No open ports found. Check that the host is up and reachable.")

    if args.report:
        data = {"target": args.target, "ip": ip,
                "time": datetime.now().isoformat(timespec="seconds"),
                "ports_scanned": len(args.ports),
                "duration_seconds": duration, "results": results}
        write_json(data, "report.json")
        write_html(data, "report.html")
        print("Saved report.json and report.html")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nScan cancelled.")

"""TCP connect scanning."""
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


def check_port(host, port, timeout=1.0):
    """Return True if a TCP connection to host:port succeeds."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def scan_ports(host, ports, threads=100, timeout=1.0, progress=None):
    """Scan ports in parallel and return the open ones, sorted."""
    open_ports = []
    pool = ThreadPoolExecutor(max_workers=threads)
    try:
        futures = {pool.submit(check_port, host, p, timeout): p for p in ports}
        for done, future in enumerate(as_completed(futures), 1):
            if future.result():
                open_ports.append(futures[future])
            if progress:
                progress(done, len(futures))
    finally:
        # On Ctrl+C, drop the queued ports instead of scanning them all.
        pool.shutdown(wait=True, cancel_futures=True)
    return sorted(open_ports)

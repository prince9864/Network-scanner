import socket
import unittest

from core.banner import identify_service
from core.scan import scan_ports
from scanner import parse_ports


class ScannerTests(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])

    def test_finds_open_port(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            port = server.getsockname()[1]
            self.assertEqual(scan_ports("127.0.0.1", [port]), [port])

    def test_identify_service(self):
        self.assertEqual(identify_service(2222, "SSH-2.0-OpenSSH_9.6"), "SSH")


if __name__ == "__main__":
    unittest.main()

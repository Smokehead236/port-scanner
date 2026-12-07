"""Tests for the legal port scanner (target checks, port parsing, localhost scan)."""

import socket
import sys
import unittest
from pathlib import Path

# Add the project folder to the path so we can import port_scanner.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from port_scanner import (
    check_target_is_allowed,
    is_allowed_ip,
    is_port_open,
    parse_ports,
    scan_ports,
)


class TargetValidationTests(unittest.TestCase):
    def test_loopback_and_private_addresses_are_allowed(self):
        self.assertTrue(is_allowed_ip("127.0.0.1"))
        self.assertTrue(is_allowed_ip("192.168.1.10"))
        self.assertTrue(is_allowed_ip("10.0.0.5"))
        self.assertTrue(is_allowed_ip("172.16.0.1"))
        self.assertTrue(is_allowed_ip("::1"))

    def test_public_addresses_are_refused(self):
        self.assertFalse(is_allowed_ip("8.8.8.8"))
        self.assertFalse(is_allowed_ip("1.1.1.1"))
        self.assertFalse(is_allowed_ip("2606:4700::1111"))

    def test_special_addresses_are_refused(self):
        # These are not a normal "this computer" or home-network target.
        self.assertFalse(is_allowed_ip("0.0.0.0"))
        self.assertFalse(is_allowed_ip("169.254.1.1"))
        self.assertFalse(is_allowed_ip("100.64.0.1"))

    def test_localhost_name_is_allowed(self):
        decision = check_target_is_allowed("localhost")
        self.assertTrue(decision["allowed"])
        self.assertTrue(is_allowed_ip(decision["address"]))

    def test_public_ip_target_is_refused_with_a_message(self):
        decision = check_target_is_allowed("8.8.8.8")
        self.assertFalse(decision["allowed"])
        self.assertIsNone(decision["address"])
        self.assertIn("refused", decision["message"].lower())
        self.assertIn("private", decision["message"].lower())
        self.assertIn("written permission", decision["message"].lower())


class PortParsingTests(unittest.TestCase):
    def test_common_list_contains_well_known_ports(self):
        ports = parse_ports("common")
        self.assertIn(22, ports)
        self.assertIn(80, ports)
        self.assertIn(443, ports)
        self.assertIn(3389, ports)

    def test_empty_choice_uses_common_list(self):
        self.assertEqual(parse_ports(""), parse_ports("common"))

    def test_comma_list(self):
        self.assertEqual(parse_ports("22, 80, 443"), [22, 80, 443])

    def test_one_port(self):
        self.assertEqual(parse_ports("443"), [443])

    def test_range(self):
        ports = parse_ports("20-22")
        self.assertEqual(ports, [20, 21, 22])

    def test_range_of_1024_ports_is_allowed(self):
        ports = parse_ports("1-1024")
        self.assertEqual(len(ports), 1024)
        self.assertEqual(ports[0], 1)
        self.assertEqual(ports[-1], 1024)

    def test_range_too_big_is_refused(self):
        with self.assertRaises(ValueError):
            parse_ports("1-1025")

    def test_invalid_ports_are_refused(self):
        for bad in ("0", "65536", "abc", "80,", "10-1", "1-2-3"):
            with self.assertRaises(ValueError):
                parse_ports(bad)


class LocalhostScanTests(unittest.TestCase):
    def test_open_port_on_temporary_localhost_socket(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            self.assertTrue(is_port_open("127.0.0.1", port, 0.5))
            results = scan_ports("127.0.0.1", [port], 0.5)
            self.assertEqual(len(results), 1)
            self.assertTrue(results[0]["open"])
        finally:
            server.close()

    def test_closed_port_on_localhost(self):
        # Open a socket to reserve a port, then close it so nothing is listening.
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        server.close()
        self.assertFalse(is_port_open("127.0.0.1", port, 0.5))


if __name__ == "__main__":
    unittest.main()

import struct
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from vpncheck.controller import Controller, default_checks
from vpncheck.model import Result, State
from vpncheck.modules.dns import Adapter, DNSCheck, DNSReading, Monitor, probe_in_packet, wire_name
from vpncheck.modules.ipv4 import IPv4Check, IPReading


NIC = (Adapter(7, "Ethernet", "192.0.2.4"),)
IP_BASE = IPReading(("192.0.2.10",) * 2, 2)
IP_VPN = IPReading(("198.51.100.4",) * 5, 5)
DNS_BASE = DNSReading(2, NIC, 2, 2)
DNS_VPN = DNSReading(5, NIC, 0, 5)
MARKER = wire_name("npis-123.example.com")


def packet(tcp=False, ipv6=False, port=53, flags=0x0100, name=MARKER):
    query = struct.pack("!6H", 12, flags, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
    if tcp:
        data = struct.pack("!HHIIBBHHHH", 43000, port, 1, 1, 80, 24, 512, 0, 0, len(query)) + query
    else:
        data = struct.pack("!HHHH", 43000, port, 8 + len(query), 0) + query
    if ipv6:
        return data
    return struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(data), 1, 0, 64,
                       6 if tcp else 17, 0, b"", b"") + data


class Packets(unittest.TestCase):
    def test_transport_variants(self):
        for v6 in (True, False):
            for tcp in (True, False):
                p = packet(tcp=tcp, ipv6=v6, name=MARKER.upper())
                self.assertEqual(probe_in_packet(p, v6, [MARKER]), MARKER)

    def test_reject_other_traffic(self):
        for p in [packet(flags=0x8100), packet(port=443), packet(name=wire_name("example.org")),
                  packet(tcp=True)[:-1], b""]:
            self.assertIsNone(probe_in_packet(p, False, [MARKER]))

    def test_monitor_offline(self):
        # Exercise duplicate queries and the receive loop without raw socket rights.
        monitor = Monitor((), [MARKER])
        reader = Mock()
        reader.recv.side_effect = [packet(), packet(tcp=True)]
        monitor.sockets[reader] = False
        def ready(*args):
            monitor.stop.set()
            return [reader, reader], [], []
        with patch("vpncheck.capture.select.select", side_effect=ready):
            monitor.listen()
        self.assertEqual(monitor.hits, {MARKER})


class Decisions(unittest.TestCase):
    def setUp(self):
        self.ip = IPv4Check()
        self.dns = DNSCheck(True)

    def test_clear(self):
        self.assertEqual(self.ip.evaluate(IP_BASE, IP_VPN).state, State.OK)
        self.assertEqual(self.dns.evaluate(DNS_BASE, DNS_VPN).state, State.OK)

    def test_single_hit_even_when_incomplete(self):
        ips = IP_VPN.ips[:2] + IP_BASE.ips[:1]
        result = self.ip.evaluate(IP_BASE, replace(IP_VPN, ips=ips))
        self.assertEqual(result.state, State.LEAK)
        self.assertEqual(result.values, (ips[0], ips[-1]))
        dns = self.dns.evaluate(DNS_BASE, replace(DNS_VPN, hits=1, replies=1))
        self.assertEqual(dns.state, State.LEAK)

    def test_no_false_pass(self):
        for s in (replace(IP_BASE, ips=()), replace(IP_BASE, ips=("1.1.1.1", "8.8.8.8"))):
            self.assertEqual(self.ip.evaluate(s, IP_VPN).state, State.UNKNOWN)
        incomplete = replace(IP_VPN, ips=IP_VPN.ips[:4])
        self.assertEqual(self.ip.evaluate(IP_BASE, incomplete).state, State.UNKNOWN)
        self.assertEqual(self.dns.evaluate(replace(DNS_BASE, hits=0), DNS_VPN).state, State.UNKNOWN)
        for s in (replace(DNS_VPN, replies=4), replace(DNS_VPN, adapters=()),
                  replace(DNS_VPN, error="Нет доступа")):
            self.assertEqual(self.dns.evaluate(DNS_BASE, s).state, State.UNKNOWN)

    @patch("vpncheck.modules.dns.resolve", return_value=True)
    @patch("vpncheck.modules.dns.physical_adapters")
    def test_no_admin_no_capture(self, adapters, resolve):
        dns = DNSCheck(False)
        self.assertTrue(dns.measure(2).error)
        self.assertEqual(dns.health().state, State.LIMITED)
        adapters.assert_not_called()
        resolve.assert_called_once()

    @patch("vpncheck.modules.dns.physical_adapters", side_effect=PermissionError())
    def test_failed_capture_still_measures_ip(self, adapters):
        with patch.object(IPv4Check, "measure", return_value=IP_BASE):
            results = Controller(default_checks(True)).measure()
            self.assertEqual(results["ipv4"].state, State.READY)
            self.assertEqual(results["dns"].state, State.UNKNOWN)

    def test_health_reaches_services(self):
        with patch("vpncheck.modules.ipv4.public_ip", return_value="198.51.100.4") as ip, \
             patch.object(self.dns, "measure", return_value=DNSReading(1, NIC, 0, 1)):
            status = Controller([self.ip, self.dns]).health()
            ip.assert_called_once()
            self.assertIn("198.51.100.4", status["ipv4"].note)
            self.assertEqual(status["dns"].state, State.READY)

    def test_health_failure(self):
        with patch("vpncheck.modules.ipv4.public_ip", side_effect=OSError()), \
             patch("vpncheck.modules.dns.resolve", return_value=False):
            status = Controller(default_checks(False)).health()
            self.assertEqual(status["ipv4"].state, State.ERROR)
            self.assertEqual(status["dns"].state, State.ERROR)


class Sessions(unittest.TestCase):
    def test_failed_control_can_be_retried(self):
        ip = IPv4Check()
        session = Controller([ip])
        with patch.object(ip, "measure", side_effect=[IPReading((), 2), IP_BASE]):
            session.measure()
            self.assertFalse(session.has_baseline)
            self.assertEqual(session.measure()["ipv4"].state, State.READY)
            self.assertFalse(session.after)

    def test_health_and_repeats_keep_control(self):
        module = IPv4Check()
        session = Controller([module])
        with patch.object(module, "measure", side_effect=[IP_BASE, IP_VPN, IP_BASE]), \
             patch.object(module, "health", return_value=Result(State.ERROR, "test")):
            baseline = session.measure()
            session.health()
            self.assertEqual(session.before, baseline)
            self.assertFalse(session.after)
            self.assertEqual(session.measure()["ipv4"].state, State.OK)
            self.assertEqual(session.measure()["ipv4"].state, State.LEAK)
            session.reset()
            self.assertFalse(session.has_baseline)
            self.assertFalse(session.before or session.after)

    def test_isolate_unavailable_module(self):
        broken = Mock(key="extra")
        broken.measure.side_effect = [RuntimeError("offline"), "sample"]
        with patch.object(IPv4Check, "measure", side_effect=[IP_BASE, IP_VPN]):
            session = Controller([IPv4Check(), broken])
            self.assertEqual(session.measure()["extra"].state, State.ERROR)
            result = session.measure()
            self.assertEqual(result["ipv4"].state, State.OK)
            self.assertEqual(result["extra"].state, State.UNKNOWN)
            broken.evaluate.assert_not_called()

    def test_duplicate_key(self):
        with self.assertRaises(ValueError):
            Controller([IPv4Check(), IPv4Check()])


if __name__ == "__main__":
    unittest.main()

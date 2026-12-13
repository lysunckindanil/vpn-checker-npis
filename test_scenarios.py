import socket
import ssl
import struct
import threading
import unittest
from unittest.mock import patch, Mock

from vpncheck.controller import Controller
from vpncheck.model import State, Result
from vpncheck.processes import Process, ProcessGroup, ProcessSelection, group_processes
from vpncheck.modules.trackers import Observation, server_name, classify, TrackerCheck


ORIGINAL = "192.0.2.11"
EXIT = "203.0.113.10"


def frame(payload, port=443, flags=0x18):
    ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 40+len(payload), 0, 0, 64, 6, 0,
                     socket.inet_aton(ORIGINAL), socket.inet_aton(EXIT))
    tcp = struct.pack("!HHIIBBHHH", 40000, port, 1, 1, 80, flags, 512, 0, 0)
    return ip + tcp + payload


def hello(name):
    # Generate a real ClientHello locally. No network or certificates required.
    outgoing = ssl.MemoryBIO()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=name)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


CLIENT = ProcessGroup("Custom VPN.exe", frozenset({50, 51}))
SELECTED = ProcessSelection((CLIENT,))


class CombinedChecks(unittest.TestCase):
    def test_baseline_then_parallel_checks(self):
        controller = Controller.windows(True)
        ip, dns = controller.checks
        ready = threading.Event()
        reported = {}

        def receive(key, result):
            reported[key] = result
            if "ipv4" in reported and "dns" in reported:
                ready.set()

        def watch(process, stop, progress):
            if not ready.wait(2):
                raise TimeoutError("IPv4 and DNS were held until the end")
            return Result(State.CONTACT, str(process))

        with patch("vpncheck.modules.ipv4.public_ip", side_effect=[ORIGINAL]*2 + [EXIT]*5) as query, \
             patch("vpncheck.modules.ipv4.time.sleep"), patch.object(controller.trackers, "run", side_effect=watch) as observe, \
             patch.object(dns, "measure", return_value="sample"), \
             patch.object(dns, "evaluate", side_effect=[Result(State.READY,""), Result(State.OK,"")]):
            self.assertEqual(set(controller.measure()), {"ipv4", "dns"})
            self.assertEqual(query.call_count, 2)
            observe.assert_not_called()
            results = controller.measure(SELECTED, on_result=receive)
            self.assertEqual(query.call_count, 7)
            self.assertEqual(reported, controller.after)
            self.assertEqual(list(reported)[-1], "trackers")
            self.assertEqual(results["trackers"], Result(State.CONTACT, str(CLIENT)))
            self.assertEqual(results["ipv4"].state, State.OK)
            self.assertEqual(results["dns"].state, State.OK)

    def test_failure_cannot_discard_ip_or_previous_baseline(self):
        controller = Controller.windows(False)
        with patch("vpncheck.modules.ipv4.public_ip", side_effect=[ORIGINAL]*2 + [EXIT]*10), \
             patch("vpncheck.modules.ipv4.time.sleep"):
            before = controller.measure()
            self.assertEqual(controller.measure()["trackers"].state, State.LIMITED)
            with patch.object(controller.trackers, "run", side_effect=OSError):
                after = controller.measure(SELECTED)
            self.assertEqual(after["ipv4"].state, State.OK)
            self.assertEqual(after["trackers"].state, State.ERROR)
            self.assertEqual(controller.before, before)


class Trackers(unittest.TestCase):
    def test_catalogue_domain_boundaries(self):
        self.assertIn("Google", classify("WWW.GOOGLE-ANALYTICS.COM."))
        for fake in ("notgoogle-analytics.com", "google-analytics.com.example.org", "example.org"):
            self.assertIsNone(classify(fake))

    def test_parse_only_tls_extension(self):
        blob = hello("api2.amplitude.com")
        self.assertEqual(server_name(blob), "api2.amplitude.com")
        for cut in range(44):
            self.assertIsNone(server_name(blob[:cut]))
        self.assertIsNone(server_name(b"data api2.amplitude.com"))

    def test_group_by_exact_name_and_search_by_either_pid(self):
        groups = group_processes([Process(50, CLIENT.name), Process(51, CLIENT.name.upper()),
                                  Process(52, "Custom VPN-service.exe")])
        self.assertEqual(len(groups), 2)
        self.assertIn(CLIENT, groups)
        self.assertTrue(CLIENT.matches("custom vpn"))
        self.assertTrue(CLIENT.matches("50"))
        self.assertTrue(CLIENT.matches("51"))
        self.assertFalse(CLIENT.matches("52"))
        self.assertEqual(str(CLIENT), CLIENT.name)

    def test_group_survives_restart(self):
        replacement = Process(999, CLIENT.name.upper())
        with patch("vpncheck.processes.running_processes", return_value=[replacement]), \
             patch.object(Process, "running", autospec=True, side_effect=lambda p: p.pid == 999):
            self.assertTrue(CLIENT.running())

    def test_all_existing_and_new_owners_but_no_recycled_pid(self):
        packet = frame(hello("mc.yandex.ru"))
        for owner, valid, expected in [(50, True, State.CONTACT), (51, True, State.CONTACT),
                                       (999, True, State.CONTACT), (999, False, State.UNKNOWN),
                                       (50, False, State.UNKNOWN), (None, True, State.UNKNOWN)]:
            observation = Observation(SELECTED)
            with patch("vpncheck.modules.trackers.connection_owner", return_value=owner), \
                 patch("vpncheck.modules.trackers.process_name", return_value=CLIENT.name if valid else "other.exe"):
                observation.observe(packet, False)
                observation.observe(packet, False)
            self.assertEqual(observation.result().state, expected)
            if expected == State.CONTACT:
                self.assertEqual(len(observation.contacts), 1)

    def test_no_visible_traffic_is_inconclusive(self):
        o = Observation(SELECTED)
        self.assertEqual(o.result().state, State.UNKNOWN)
        with patch("vpncheck.modules.trackers.connection_owner", return_value=50), \
             patch("vpncheck.modules.trackers.process_name", return_value=CLIENT.name):
            o.observe(frame(hello("example.org")), False)
            self.assertEqual(o.result().state, State.OK)
            o.observe(frame(hello("example.org")[:36]), False)
            self.assertEqual(o.result().state, State.UNKNOWN)

    def test_multiple_names_share_one_monitor_and_keep_attribution(self):
        service = ProcessGroup("Custom VPN-service.exe", frozenset({52}))
        o = Observation(ProcessSelection((CLIENT, service)))
        with patch("vpncheck.modules.trackers.connection_owner", return_value=99), \
             patch("vpncheck.modules.trackers.process_name",
                   side_effect=["other.exe", CLIENT.name.upper(), service.name, CLIENT.name]):
            o.observe(frame(hello("mc.yandex.ru")), False)
            self.assertEqual(o.result().state, State.UNKNOWN)
            o.observe(frame(hello("example.org")), False)
            self.assertEqual(o.result().state, State.LIMITED)
            o.observe(frame(hello("mc.yandex.ru")), False)
            o.observe(frame(hello("mc.yandex.ru")), False)
        result = o.result()
        self.assertEqual(result.state, State.CONTACT)
        self.assertIn(f"{CLIENT.name} → mc.yandex.ru", result.note)
        self.assertIn(f"{service.name} → mc.yandex.ru", result.note)
        self.assertNotIn("other.exe", result.note)

    def test_stopped_never_passes(self):
        event = threading.Event()
        with patch("vpncheck.modules.trackers.ipv4_adapters", return_value=()), \
             patch("vpncheck.modules.trackers.PacketMonitor") as monitor, \
             patch.object(Process, "running", return_value=True):
            monitor.return_value.__enter__.return_value.error = ""
            progress = Mock(side_effect=lambda left: event.set())
            result = TrackerCheck().run(SELECTED, event, progress)
            progress.assert_called_once_with(60)
            self.assertEqual(result.state, State.UNKNOWN)
            self.assertIn(str(CLIENT), result.note)

    def test_lost_process(self):
        with patch.object(ProcessGroup, "running", return_value=False), \
             patch("vpncheck.modules.trackers.ipv4_adapters") as adapters:
            result = TrackerCheck().run(SELECTED, threading.Event(), Mock())
            adapters.assert_not_called()
            self.assertEqual(result.state, State.UNKNOWN)

    def test_full_countdown_returns_observed_domain(self):
        stop = threading.Event()
        elapsed = [0]
        stop.wait = lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)
        ticks = []
        packet = frame(hello("api2.amplitude.com"))
        with patch("vpncheck.modules.trackers.ipv4_adapters", return_value=()), \
             patch("vpncheck.modules.trackers.PacketMonitor") as monitor, \
             patch("vpncheck.modules.trackers.time.monotonic", side_effect=lambda: elapsed[0]), \
             patch("vpncheck.modules.trackers.connection_owner", return_value=999), \
             patch("vpncheck.modules.trackers.process_name", return_value=CLIENT.name), \
             patch.object(Process, "running", return_value=True):
            monitor.return_value.__enter__.return_value.error = ""
            def progress(left):
                ticks.append(left)
                if left == 18:
                    monitor.call_args.args[1](packet, False)
            result = TrackerCheck().run(SELECTED, stop, progress)
        self.assertEqual(ticks, list(range(60, 0, -1)))
        self.assertEqual(result.state, State.CONTACT)
        self.assertIn("api2.amplitude.com", result.note)
        self.assertIn(str(CLIENT), result.note)

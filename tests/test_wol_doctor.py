import contextlib
import io
import json
import socket
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch, mock_open
import wol_doctor as w

FIXTURE = Path(__file__).parents[1] / "fixtures" / "demo.json"
MAC = "02:00:00:00:00:01"


class PacketTests(unittest.TestCase):
    def test_exact_packet(self):
        target = bytes.fromhex("020000000001")
        self.assertEqual(w.magic_packet(MAC), b"\xff"*6 + target*16)
        self.assertEqual(len(w.magic_packet(MAC)), 102)

    def test_mac_formats(self):
        for form in (MAC, "020000000001", "02-00-00-00-00-01"):
            self.assertEqual(w.magic_packet(form), w.magic_packet(MAC))

    def test_malformed_mac(self):
        for mac in ("01:00:00:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00",
                    "02:00-00:00:00:01", "0200", "02:00:00:00:00:01\n", "$(whoami)"):
            with self.subTest(mac=mac), self.assertRaises(ValueError):
                w.magic_packet(mac)

    def test_verify_captured_payload(self):
        self.assertTrue(w.verify_packet(MAC, w.magic_packet(MAC)))
        self.assertFalse(w.verify_packet(MAC, w.magic_packet(MAC)[:-1]))
        self.assertFalse(w.verify_packet(MAC, w.magic_packet("02:00:00:00:00:02")))

    def test_private_subnet(self):
        n = w.validate_local_network("192.168.1.2", "192.168.1.9", 24)
        self.assertEqual(str(n.broadcast_address), "192.168.1.255")

    def test_nonlocal_and_reserved_rejected(self):
        cases = [("192.168.1.2", "192.168.2.9", 24), ("8.8.8.8", "8.8.8.9", 24),
                 ("192.168.1.2", "192.168.1.0", 24), ("192.168.1.2", "192.168.1.255", 24),
                 ("192.168.1.2", "192.168.1.2", 24), ("192.168.1.2", "192.168.1.9", 0),
                 ("10.0.0.1", "10.0.0.0", 31), ("::1", "::2", 24),
                 ("172.16.0.1", "172.16.0.2", 8)]
        for args in cases:
            with self.subTest(args=args), self.assertRaises(ValueError):
                w.validate_local_network(*args)

    def test_never_sends_or_reveals_identifiers(self):
        with patch.object(socket, "socket", side_effect=AssertionError("unexpected network")):
            r = w.packet_check(Namespace(mac=MAC, sender_ip="192.168.1.2", target_ip="192.168.1.9",
                                         prefix=24, captured_hex=w.magic_packet(MAC).hex()))
        self.assertTrue(r["supplied_payload_matches"])
        self.assertEqual(r["packet_sent"], "no")
        self.assertEqual(r["wake_verified"], "unknown")
        self.assertNotIn(MAC, json.dumps(r))
        self.assertNotIn("192.168", json.dumps(r))

    def test_bad_capture_length(self):
        with self.assertRaises(ValueError):
            w.packet_check(Namespace(mac=MAC, sender_ip="192.168.1.2", target_ip="192.168.1.9",
                                     prefix=24, captured_hex="00"))


class ReportTests(unittest.TestCase):
    def snapshot(self):
        return json.loads(FIXTURE.read_text())

    def test_fixture_labeled(self):
        r = w.assess(self.snapshot())
        self.assertIn("SYNTHETIC EXAMPLE", w.render(r))
        self.assertIn("СИНТЕТИЧЕСКИЙ", w.render(r, "ru"))
        self.assertEqual(r["wake_evidence"]["boot_observation"], "unknown")

    def test_settings_different_sources(self):
        s = self.snapshot()
        s["adapters"][0].update(magic_power="disabled", magic_driver="enabled")
        codes = [f["code"] for f in w.assess(s)["findings"]]
        self.assertIn("power_setting_disabled", codes)
        self.assertIn("driver_setting_enabled", codes)

    def test_unavailable_unknown(self):
        s = self.snapshot()
        s.update(adapter_query="unavailable", adapters=[], fast_startup_registry="unknown")
        r = w.assess(s)
        codes = {f["code"]: f["level"] for f in r["findings"]}
        self.assertEqual(codes["adapters_unavailable"], "unknown")
        self.assertEqual(codes["firmware_and_sleep_state_unverified"], "unknown")
        self.assertEqual(codes["fast_startup_registry_unknown"], "unknown")

    def test_inconsistent_snapshot_reports_unknown(self):
        s = self.snapshot()
        s["adapters"][0]["wake_armed"] = "listed"
        r = w.assess(s)
        self.assertEqual(r["snapshot"]["adapters"][0]["wake_armed"], "unknown")
        s["adapter_query"] = "unavailable"
        r = w.assess(s)
        self.assertEqual(r["snapshot"]["adapters"], [])
        self.assertNotIn("driver_setting_enabled", [f["code"] for f in r["findings"]])

    def test_not_listed_is_unknown(self):
        s = self.snapshot()
        s["adapters"][0]["wake_armed"] = "not_listed"
        self.assertEqual(w.assess(s)["snapshot"]["adapters"][0]["wake_armed"], "unknown")

    def test_boot_is_not_implied_by_ping_or_arp(self):
        s = self.snapshot()
        s.update(ping=True, arp="reachable", wake_evidence={"boot_observation": "verified"})
        self.assertEqual(w.assess(s)["wake_evidence"]["boot_observation"], "unknown")

    def test_boot_is_not_implied_by_reported_send_or_receive(self):
        r = w.assess(self.snapshot(), observed_send=True, observed_receive=True)
        self.assertEqual(r["wake_evidence"]["packet_send"], "user_reported")
        self.assertEqual(r["wake_evidence"]["packet_receipt"], "user_reported")
        self.assertEqual(r["wake_evidence"]["boot_observation"], "unknown")

    def test_observed_boot_is_not_verified_cause(self):
        r = w.assess(self.snapshot(), observed_boot=True)
        self.assertEqual(r["wake_evidence"]["boot_observation"], "user_reported")
        self.assertEqual(r["wake_evidence"]["wake_causality"], "unknown")
        self.assertEqual(r["wake_evidence"]["packet_send"], "unknown")

    def test_drop_arbitrary_identifiers_even_in_known_fields(self):
        s = self.snapshot()
        s.update(hostname="test-host-538", username="fake-user", ip="192.168.111.11",
                 token="example-secret-917", fast_startup_registry="example-secret-917")
        s["adapters"][0].update(mac=MAC, name="fake-user", medium="192.168.111.11")
        r = w.assess(s)
        output = json.dumps(r) + w.render(r)
        for secret in ("test-host-538", "fake-user", "192.168.111.11", MAC, "example-secret-917"):
            self.assertNotIn(secret, output)
        self.assertEqual(r["snapshot"]["adapters"][0]["medium"], "unknown")

    def test_reject_bad_schema_or_rows(self):
        for obj in ({}, {"schema_version": True, "adapters": []},
                    {"schema_version": 1, "adapters": [{}]*65},
                    {"schema_version": 1, "adapters": ["private data"]}):
            with self.subTest(obj=obj), self.assertRaises(ValueError):
                w.assess(obj)

    def test_cli_no_network(self):
        with patch.object(socket, "socket", side_effect=AssertionError("unexpected network")):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                rc = w.main(["report", str(FIXTURE), "--json", "--observed-send"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(output.getvalue())["wake_evidence"]["packet_send"], "user_reported")

    def test_missing_file_does_not_leak_path(self):
        with contextlib.redirect_stderr(io.StringIO()) as error:
            rc = w.main(["report","my-private-path-secret.json"])
        self.assertEqual(rc, 2)
        self.assertNotIn("my-private-path-secret", error.getvalue())

    def test_bad_arguments_dont_echo_identifiers(self):
        with contextlib.redirect_stderr(io.StringIO()) as error:
            with self.assertRaises(SystemExit) as exc:
                w.main(["packet-check", "--mac", MAC, "--sender-ip", "192.168.1.2",
                        "--target-ip", "192.168.1.9", "--prefix", "private-identifier"])
        self.assertEqual(exc.exception.code, 2)
        self.assertNotIn("private-identifier", error.getvalue())

    def test_enabled_and_armed_not_proof_of_wake_from_any_state(self):
        source = w.load_snapshot(FIXTURE.with_name("enabled.json"))
        for state in ("S3", "S4", "S5", "S0ix"):
            with self.subTest(state=state):
                # State claims made outside the allowlist are not treated as verified.
                source["claimed_power_state"] = state
                r = w.assess(source)
                self.assertIn("firmware_and_sleep_state_unverified", [f["code"] for f in r["findings"]])
                self.assertEqual(r["wake_evidence"]["wake_causality"], "unknown")

    def test_unavailable_fixture(self):
        r = w.assess(w.load_snapshot(FIXTURE.with_name("unavailable.json")))
        self.assertTrue(all(f["level"] == "unknown" for f in r["findings"]))

    def test_deeply_nested_json_has_bounded_error(self):
        bad = b"[" * 10000 + b"null" + b"]" * 10000
        with patch.object(Path, "open", mock_open(read_data=bad)):
            with contextlib.redirect_stderr(io.StringIO()) as error:
                rc = w.main(["report", "secret-location.json"])
        self.assertEqual(rc, 2)
        self.assertNotIn("Traceback", error.getvalue())
        self.assertNotIn("secret-location", error.getvalue())

    def test_explicit_unc_path_rejected_before_io(self):
        name = chr(92) * 2 + "private-host" + chr(92) + "share.json"
        with patch.object(Path, "open", side_effect=AssertionError("unexpected file open")):
            with contextlib.redirect_stderr(io.StringIO()) as error:
                rc = w.main(["report", name])
        self.assertEqual(rc, 2)
        self.assertNotIn("private-host", error.getvalue())

    def test_synthetic_fixture_load(self):
        self.assertEqual(w.load_snapshot(FIXTURE)["origin"], "synthetic_fixture")


if __name__ == "__main__":
    unittest.main()

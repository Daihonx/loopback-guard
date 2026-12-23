"""Read-only tests and mocks. No persistent filter, UAC, app activation or public traffic."""

import contextlib
import hashlib
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from loopguard.config import Stop

IS_WINDOWS = sys.platform == "win32" and sys.maxsize > 2**32
if IS_WINDOWS:
    from loopguard import elevated as e
    from loopguard import windows as w


@unittest.skipUnless(IS_WINDOWS, "Windows x64 only")
class FilterTests(unittest.TestCase):
    def test_helper_integrity(self):
        self.assertEqual(
            hashlib.sha256(w.HELPER.read_bytes().replace(b"\r\n", b"\n")).hexdigest(), w.HELPER_HASH
        )

    def test_real_identity_encoding(self):
        for kind, identity in [
            (e.BLOB, e.app_id(sys.executable)),
            (e.SID, e.package_id(e.DESKTOP["claude"][0][0])),
        ]:
            items = list(e.policy("fixture", kind, identity))
            self.assertEqual(len({bytes(f.id) for f in items}), 4)
            for f in items:
                self.assertEqual(f.action.type, e.BLOCK)
                self.assertEqual(f.flags, e.PERSIST)
                self.assertIn(identity, [v[-1] for v in e.signature(f)])

    def test_tcp_only_truth_table(self):
        rules = list(e.policy("demo", e.BLOB, b"fixture", 19123))
        for addr in (0x7F000001, 0x7F000002, 0xC0000201):
            for port in (19123, 443, 7897):
                for proto in (6, 17, 1):
                    world = {bytes(e.IP): addr, bytes(e.DEST): port, bytes(e.PROTO): proto}
                    blocked = False
                    for f in rules:
                        if bytes(f.layer) == bytes(e.V6):
                            self.assertEqual(f.count, 1)
                            continue
                        self.assertEqual(bytes(f.layer), bytes(e.V4))
                        self.assertEqual(f.count, 2)
                        cond = f.conditions[1]
                        self.assertEqual(cond.op, e.NE)
                        blocked |= world[bytes(cond.field)] != e.condition_bytes(cond.value)
                    self.assertEqual(blocked, (addr, port, proto) != (0x7F000001, 19123, 6))

    def test_test_filters_are_temporary_and_source_scoped(self):
        for f in e.policy("test", e.BLOB, b"python", 19123, 35212):
            self.assertEqual(f.flags, 0)
            self.assertIn((bytes(e.SOURCE), e.EQ, e.U16, 35212), e.signature(f))

    def test_firewall_address_union(self):
        v6 = "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        v4 = "0.0.0.0-126.255.255.255,128.0.0.0/1"
        self.assertTrue(e.valid_addresses(v4 + "," + v6))
        self.assertFalse(e.valid_addresses(v4))
        self.assertFalse(e.valid_addresses(v4.replace("126.", "125.") + "," + v6))

    def test_udp_control_and_detect_actual_delivery(self):
        with contextlib.ExitStack() as ctx:
            tcp = e.bind(ctx, listener=True)
            canary = e.UdpCanary(ctx, tcp.getsockname()[1], set())
            canary.control()
            # Normal local transport should deliver even a "forbidden" marker
            # when no filters exist. The canary must report a hard failure.
            canary.probe(canary.probes[0], False)
            with self.assertRaisesRegex(e.Fail, "restricted UDP"):
                canary.receive()

    def test_udp_does_not_accept_other_errors(self):
        sock = Mock()
        sock.getsockname.return_value = ("127.0.0.1", 20000)
        sock.sendto.side_effect = socket.timeout()
        fake = Mock(dest=("127.0.0.1", 20001), trials=set())
        with self.assertRaises(e.Fail):
            e.UdpCanary.probe(fake, sock, False)

    def test_package_manifest_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            family = e.DESKTOP["claude"][0][0]
            name, vendor = family.split("_")
            root = Path(tmp) / "WindowsApps" / f"{name}_1.2.3.4_x64__{vendor}"
            root.mkdir(parents=True)
            (root / "Claude.exe").touch()
            manifest = root / "AppxManifest.xml"
            xml = f'<Package><Identity Name="{name}"/><Applications><Application Id="Claude" Executable="Claude.exe"/></Applications></Package>'
            manifest.write_text(xml, encoding="utf-8")
            self.assertEqual(e.desktop("claude", root, family).activation, family + "!Claude")
            manifest.write_text(xml.replace('Id="Claude"', 'Id="Other"'), encoding="utf-8")
            with self.assertRaises(e.Fail):
                e.desktop("claude", root, family)

    def test_native_target_restricts_known_path(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, USERPROFILE=tmp):
            with self.assertRaises(e.Fail):
                e.discover("claude-code")
            path = Path(tmp) / ".local/bin/claude.exe"
            path.parent.mkdir(parents=True)
            path.touch()
            self.assertEqual(e.discover("claude-code").paths, (path,))

    def test_only_loopback_listener(self):
        with patch.object(w, "connections", return_value=[("0.0.0.0:17897", "*", "LISTENING", 6)]):
            with self.assertRaises(Stop):
                w.owner(17897)
        with patch.object(w, "connections", return_value=[("127.0.0.1:17897", "*", "LISTENING", 6)]):
            self.assertEqual(w.owner(17897), 6)

    def test_windows_firewall_syntax(self):
        code = """$errors=$null
[void][System.Management.Automation.Language.Parser]::ParseInput($env:LG_SOURCE,[ref]$null,[ref]$errors)
$errors.Count"""
        self.assertEqual(e.ps(code, {"LG_SOURCE": e.FIREWALL}), "0")

    def test_wrong_user_fails_before_any_changes(self):
        with (
            patch.object(e, "current_sid", return_value="S-1-5-21-999"),
            patch.object(e, "firewall") as firewall,
            patch.object(e, "engine") as engine,
        ):
            with self.assertRaises(e.Fail):
                e.run("remove", "claude", "S-1-5-21-123", "-", 0, 0, "-")
            firewall.assert_not_called()
            engine.assert_not_called()

    def test_generated_settings_round_trip_and_pin(self):
        import json

        from loopguard import runtime
        from tools.fixtures import apply, profile, settings

        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(runtime, "home", return_value=Path(folder) / "private"),
        ):
            core = Path(folder) / "mihomo.exe"
            core.write_bytes(b"unexecutable synthetic fixture")
            cfg = Path(folder) / "fixture.yaml"
            data = settings() | dict(
                version=1,
                core_path=str(core),
                config_path=str(cfg),
                core_sha256=runtime.fingerprint(core),
                expected_ip="1.1.1.1",
            )
            cfg.write_text(json.dumps(apply(profile(), data)), encoding="utf-8")
            runtime.save(data)
            self.assertEqual(runtime.load(), data)
            self.assertNotIn(
                str(core), (runtime.home() / "guard.generated.js").read_text(encoding="utf-8")
            )
            core.write_bytes(b"changed")
            with self.assertRaises(Stop):
                runtime.load()

    def test_install_and_verify_plans_with_fake_backend(self):
        caller = "S-1-5-21-123"
        target = e.Target((Path("fixture.exe"),), e.DESKTOP["claude"][0][0], "fixture")
        with (
            patch.object(e, "current_sid", return_value=caller),
            patch.object(e.c.windll.shell32, "IsUserAnAdmin", return_value=1),
            patch.object(e, "discover", return_value=target),
            patch.object(e, "check_core"),
            patch.object(e, "app_id", return_value=b"app-id"),
            patch.object(e, "package_id", return_value=b"pkg-id"),
            patch.object(e, "canary") as canary,
            patch.object(e, "engine"),
            patch.object(e, "transaction"),
            patch.object(e, "sublayer"),
            patch.object(e, "ensure_filter") as ensure,
            patch.object(e, "firewall") as fw,
        ):
            e.run("install", "claude", caller, target.digest(), 17897, 99, "mock-hash")
            canary.assert_called_once_with(17897)
            self.assertEqual([c.args[2] for c in ensure.call_args_list], [True] * 8 + [False] * 8)
            self.assertEqual([c.args[0] for c in fw.call_args_list], ["install", "verify"])
            ensure.reset_mock()
            fw.reset_mock()
            canary.side_effect = e.Fail("controlled failure")
            with self.assertRaises(e.Fail):
                e.run("install", "claude", caller, target.digest(), 17897, 99, "mock-hash")
            ensure.assert_not_called()
            fw.assert_not_called()

    def test_approved_removal_is_scoped_to_one_role(self):
        caller = "S-1-5-21-123"
        with (
            patch.object(e, "current_sid", return_value=caller),
            patch.object(e.c.windll.shell32, "IsUserAnAdmin", return_value=1),
            patch.object(e, "engine"),
            patch.object(e, "transaction"),
            patch.object(e, "remove_group") as remove,
            patch.object(e, "firewall") as fw,
            patch.object(e, "discover") as discover,
        ):
            e.run("remove", "claude", caller, "-", 0, 0, "-")
            discover.assert_not_called()
            fw.assert_called_once_with("remove", "claude", caller)
            self.assertEqual(remove.call_args.args[1], "claude:v1:" + caller)

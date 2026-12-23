"""No network, no application or admin helper is used by these tests."""

import contextlib
import io
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from loopguard import runtime as r
from loopguard.config import HOSTS, Stop, expected_ip
from tools.fixtures import settings


class TraceTests(unittest.TestCase):
    def check(self, payload, status=200):
        with patch.object(r.http.client, "HTTPSConnection") as client:
            conn = client.return_value
            resp = conn.getresponse.return_value
            resp.status = status
            resp.read.return_value = payload
            try:
                r.trace("claude.ai", 17897, expected_ip("1.1.1.1"))
            finally:
                self.assertEqual(client.call_args.args, ("127.0.0.1", 17897))
                self.assertTrue(client.call_args.kwargs["context"].check_hostname)
                conn.set_tunnel.assert_called_once_with("claude.ai", 443)
                self.assertEqual(conn.request.call_args.args, ("GET", "/cdn-cgi/trace"))
                conn.close.assert_called_once()

    def test_connect_to_localhost_only(self):
        self.check(b"h=claude.ai\nip=1.1.1.1\n")

    def test_reject_ambiguous_endpoint(self):
        good = b"h=claude.ai\nip=1.1.1.1\n"
        for payload, code in [
            (good, 302),
            (good, 403),
            (good * 2, 200),
            (good + b"x" * 8192, 200),
            (b"h=other\nip=1.1.1.1", 200),
            (b"h=claude.ai\nip=1.0.0.1", 200),
        ]:
            with self.assertRaises(Stop):
                self.check(payload, code)


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.platform = Mock()
        self.target = SimpleNamespace(
            activation="Test", paths=["fixture.exe"], digest=Mock(return_value="digest")
        )
        self.platform.inventory.return_value = self.target
        self.platform.owner.return_value = 42
        self.settings = settings() | {"expected_ip": "1.1.1.1", "core_sha256": "mock"}
        self.load = self.enterContext(patch.object(r, "load", return_value=self.settings))
        self.data = self.enterContext(patch.object(r, "config_bytes", return_value=b"mode: rule"))
        self.enterContext(patch.object(r, "check_config"))
        self.trace = self.enterContext(patch.object(r, "trace"))

    def action(self, mode):
        return r.execute(mode, "claude", self.platform)

    def test_doctor_offline(self):
        self.action("doctor")
        self.platform.admin.assert_not_called()
        self.trace.assert_not_called()

    def test_install_never_starts_or_probes(self):
        self.action("install")
        self.platform.shortcut.assert_called_once_with("claude")
        self.trace.assert_not_called()
        self.platform.start.assert_not_called()

    def test_closed_on_admin_denial(self):
        self.platform.admin.side_effect = Stop("denied")
        with self.assertRaises(Stop):
            self.action("launch")
        self.trace.assert_not_called()
        self.platform.start.assert_not_called()

    def test_closed_on_exit_failure(self):
        self.trace.side_effect = [None, OSError("sensitive address")]
        with self.assertRaises(Stop) as failure:
            self.action("launch")
        self.assertNotIn("sensitive", str(failure.exception))
        self.assertEqual(self.trace.call_count, 2)
        self.platform.start.assert_not_called()
        self.assertEqual(self.platform.admin.call_count, 1)

    def test_pid_replaced_mid_request(self):
        self.platform.owner.side_effect = [42, 42, 42, 99]
        with self.assertRaises(Stop):
            self.action("launch")
        self.platform.start.assert_not_called()

    def test_application_updated(self):
        self.target.digest.side_effect = ["original", "changed"]
        with self.assertRaises(Stop):
            self.action("launch")
        self.platform.start.assert_not_called()

    def test_reject_late_configuration_change(self):
        self.data.side_effect = [b"mode: rule"] * 5 + [b"mode: direct"]
        with self.assertRaises(Stop):
            self.action("launch")
        self.assertEqual(self.trace.call_count, 3)
        self.platform.start.assert_not_called()

    def test_all_pass_then_activate(self):
        self.action("launch")
        self.assertEqual([c.args[0] for c in self.trace.call_args_list], list(HOSTS["claude"]))
        self.platform.start.assert_called_once_with(self.target, 17897)
        self.platform.observe.assert_called_once_with("claude", 17897, 42)

    def test_probe_never_activates(self):
        self.action("probe")
        self.assertEqual(self.trace.call_count, 3)
        self.platform.start.assert_not_called()

    def test_remove_without_configuration(self):
        self.load.side_effect = FileNotFoundError()
        self.action("remove")
        self.load.assert_not_called()
        self.platform.inventory.assert_not_called()
        self.platform.admin.assert_called_once_with("remove", "claude")
        self.platform.shortcut.assert_called_once_with("claude", remove=True)

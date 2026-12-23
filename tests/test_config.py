"""Policy tests use real JavaScript, mock proxy definitions and no Internet."""

import copy
import json
import unittest

from loopguard.config import GROUP, HOSTS, Stop, check_config, expected_ip, parse_config, render, spec
from tools.fixtures import apply, node, profile, settings


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.opts = settings(True)
        cls.base = apply(profile(True), cls.opts)

    def test_single_and_relay(self):
        for via in (True, False):
            opts = settings(via, 28453)
            cfg = apply(profile(via), opts)
            check_config(parse_config(json.dumps(cfg).encode()), opts)
            self.assertEqual(cfg["listeners"][-1]["proxy"], GROUP)
            self.assertEqual(cfg["proxies"][0].get("dialer-proxy", ""), opts["relay"])
            self.assertEqual(cfg["rules"][-1], "MATCH,DIRECT")

    def test_multiple_profiles(self):
        opts = settings()
        opts["targets"] = ["claude", "claude-code", "chatgpt", "codex"]
        cfg = apply(profile(), opts)
        check_config(cfg, opts)
        self.assertIn("DOMAIN-SUFFIX,chatgpt.com,LG-Locked", cfg["rules"])
        self.assertNotIn("node.exe", str(cfg).lower())
        self.assertNotIn("chrome.exe", str(cfg).lower())
        self.assertEqual(len(HOSTS["chatgpt"]), 3)

    def test_reject_ambiguous_or_unavailable(self):
        for edit in (
            lambda p: p.update(proxies=[]),
            lambda p: p["proxies"].append(node()),
            lambda p: p["proxies"][0].update(type="direct"),
            lambda p: p["proxies"][0].update({"skip-cert-verify": True}),
            lambda p: p["proxy-groups"][0]["proxies"].append("DIRECT"),
            lambda p: p["proxy-groups"][0].update({"include-all": True}),
            lambda p: p["proxy-groups"][0].update(use=["provider"]),
            lambda p: p["proxy-groups"][0].update(proxies=[]),
            lambda p: p["proxies"][1].update({"dialer-proxy": "nested"}),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                source = profile(True)
                edit(source)
                cfg = apply(source, self.opts)
                self.assertEqual(cfg["proxy-groups"][0]["proxies"], ["REJECT"])
                with self.assertRaises(Stop):
                    check_config(cfg, self.opts)

    def test_no_duplicate_install(self):
        with self.assertRaises(ValueError):
            apply(self.base, self.opts)
        with self.assertRaises(ValueError):
            apply(profile(), settings(port=7897))

    def test_refuse_changes_after_generation(self):
        for edit in (
            lambda c: c.update(mode="direct"),
            lambda c: c.update({"allow-lan": True}),
            lambda c: c["listeners"][0].update(listen="0.0.0.0"),
            lambda c: c["listeners"][0].update(proxy="DIRECT"),
            lambda c: c["listeners"][0].update(rule="other"),
            lambda c: c["listeners"].append(dict(name="x", port=17897)),
            lambda c: c["proxy-groups"][0].update({"include-all": True}),
            lambda c: c["proxy-groups"][0]["proxies"].append("DIRECT"),
            lambda c: c["proxy-groups"][1]["proxies"].append("REJECT"),
            lambda c: c["proxies"][0].update({"dialer-proxy": ""}),
            lambda c: c["proxies"][0].update(udp=True),
            lambda c: c["tun"].update({"strict-route": False}),
            lambda c: c["dns"].update(fallback=["system"]),
            lambda c: c["dns"].update({"proxy-server-nameserver": ["system"]}),
            lambda c: c["dns"]["nameserver-policy"].update({"api.anthropic.com": ["system"]}),
            lambda c: c["rules"].insert(0, "MATCH,DIRECT"),
            lambda c: c["rules"].pop(1),
        ):
            with self.subTest(line=edit.__code__.co_firstlineno):
                cfg = copy.deepcopy(self.base)
                edit(cfg)
                with self.assertRaises(Stop):
                    check_config(cfg, self.opts)

    def test_invalid_names_or_ports(self):
        for patch in (
            {"port": True},
            {"port": 443},
            {"port": 65536},
            {"exit": "DIRECT"},
            {"exit": "https://example.org"},
            {"relay": "GLOBAL"},
            {"targets": ["browser"]},
            {"targets": []},
            {"targets": ["claude", "claude"]},
        ):
            with self.assertRaises(Stop):
                spec(settings() | patch)

    def test_no_local_metadata_or_code_injection(self):
        opts = settings() | dict(
            exit='Exit "测试"; throw 1; //', expected_ip="private-value", core_path="private-path"
        )
        source = profile()
        source["proxies"][0]["name"] = opts["exit"]
        self.assertNotIn("private-", render(opts))
        check_config(apply(source, opts), opts)

    def test_yaml_rejects_ambiguity(self):
        for payload in (b"mode: rule\nmode: direct", b"!!python/tuple []", b"[]", b"", b"broken: ["):
            with self.assertRaises(Stop):
                parse_config(payload)

    def test_expected_exit_validation(self):
        for bad in (
            True,
            None,
            0,
            "localhost",
            "127.0.0.1",
            "198.18.1.1",
            "192.0.2.1",
            "224.0.0.1",
            "::1",
            "fe80::1%3",
            "::ffff:1.1.1.1",
        ):
            with self.assertRaises(Stop):
                expected_ip(bad)

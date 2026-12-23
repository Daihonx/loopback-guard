"""Portable, read-only checks for generated Mihomo configuration."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

GROUP = "LG-Locked"
LISTENER = "LG-Local"
LOCAL = "127.0.0.1"
DEFAULT_PORT = 17897
NODE_TYPES = ("socks5", "http", "ss", "vmess", "vless", "trojan", "hysteria2", "tuic")
BOOTSTRAP = [f"https://{ip}/dns-query" for ip in ("1.1.1.1", "1.0.0.1")]
DOH = [f"{url}#{GROUP}" for url in BOOTSTRAP]
LABELS = {"claude": "Claude", "chatgpt": "ChatGPT", "claude-code": "Claude Code", "codex": "Codex"}
IMAGES = {
    "claude": (
        "claude.exe",
        "claude-desktop.exe",
        "claude-code.exe",
        "claude_code.exe",
        "claude-native.exe",
        "claudecode.exe",
    ),
    "chatgpt": ("ChatGPT.exe", "codex.exe"),
    "claude-code": ("claude.exe", "claude-code.exe"),
    "codex": ("codex.exe",),
}
HOSTS = {
    "claude": ("claude.ai", "api.anthropic.com", "platform.claude.com"),
    "chatgpt": ("chatgpt.com", "api.openai.com", "auth.openai.com"),
}
DOMAINS = {
    "claude": (
        "anthropic.com",
        "claude.ai",
        "claude.com",
        "claude.app",
        "claudeusercontent.com",
        "claudemcpcontent.com",
        "claude.io",
        "claude.gg",
    ),
    "chatgpt": (
        "openai.com",
        "chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "oaistatsig.com",
        "openaimerge.com",
        "ai.com",
        "openaiapi-site.azureedge.net",
        "openaicom.imgix.net",
        "openaicomproductionae4b.blob.core.windows.net",
        "openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net",
    ),
}
DYNAMIC = (
    "use",
    "include-all",
    "include-all-providers",
    "include-all-proxies",
    "dialer-proxy",
    "filter",
    "exclude-filter",
    "exclude-type",
)
RESERVED = {"DIRECT", "GLOBAL", "COMPATIBLE", "PASS", "REJECT", "REJECT-DROP", GROUP}
MARKER = "/* LOOPBACK_GUARD_SETTINGS */ null"


class Stop(Exception):
    """Only stable, non-sensitive messages are safe for the console."""


def require(condition, message):
    if not condition:
        raise Stop(message)


def family(role):
    require(role in LABELS, "Unknown target.")
    return "claude" if role in ("claude", "claude-code") else "chatgpt"


def expected_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise Stop("Expected exit must be one trusted, fixed public IP.") from None
    require(
        isinstance(value, str)
        and address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and not getattr(address, "ipv4_mapped", None)
        and "%" not in value,
        "Invalid public exit IP. Never use the local ISP address or a sample.",
    )
    return address


def spec(settings):
    roles = settings["targets"]
    port = settings["port"]
    exit_name = settings["exit"]
    relay = settings["relay"]
    require(
        isinstance(roles, list)
        and 0 < len(roles) <= len(LABELS)
        and all(r in LABELS for r in roles)
        and len(set(roles)) == len(roles),
        "Choose one or more distinct supported targets.",
    )
    require(type(port) is int and 1024 <= port <= 65535, "Invalid loopback port.")
    require(isinstance(relay, str) and exit_name and exit_name != relay, "Invalid exit or relay.")
    for name in (exit_name, relay):
        require(
            isinstance(name, str)
            and name.isprintable()
            and name == name.strip()
            and len(name) <= 160
            and name.upper() not in {r.upper() for r in RESERVED}
            and "://" not in name,
            "Use a plain node or group name. Reserved targets and URLs are not allowed.",
        )
    return {
        "group": GROUP,
        "listener": LISTENER,
        "port": port,
        "exit": exit_name,
        "relay": relay,
        "apps": list(dict.fromkeys(n for role in roles for n in IMAGES[role])),
        "domains": list(dict.fromkeys(n for role in roles for n in DOMAINS[family(role)])),
        "doh": DOH,
        "types": list(NODE_TYPES),
    }


def render(settings):
    source = (Path(__file__).resolve().parents[1] / "mihomo" / "guard.js").read_text(encoding="utf-8")
    require(source.count(MARKER) == 1, "Invalid JS template.")
    # Only serialise routing names. Never include IP, local paths or credentials.
    return source.replace(MARKER, json.dumps(spec(settings), ensure_ascii=True))


def rules(data):
    out = [f"IN-NAME,{LISTENER},{GROUP}"]
    terms = ["PROCESS-NAME," + n for n in data["apps"]] + ["DOMAIN-SUFFIX," + d for d in data["domains"]]
    for cond in terms:
        out.extend([f"AND,((NETWORK,UDP),({cond})),REJECT", f"{cond},{GROUP}", f"{cond},REJECT"])
    return out


def parse_config(payload):
    try:
        import yaml
    except ImportError:
        raise Stop("Install PyYAML first. See requirements.txt.") from None

    class UniqueLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            self.flatten_mapping(node)
            keys = [self.construct_object(k, deep=False) for k, _ in node.value]
            require(len(set(keys)) == len(keys), "Duplicate YAML key in generated configuration.")
            return super().construct_mapping(node, deep=deep)

    require(0 < len(payload) <= 32 * 1024 * 1024, "Configuration is empty or too large.")
    try:
        result = yaml.load(payload, Loader=UniqueLoader)
    except (yaml.YAMLError, UnicodeError, TypeError, RecursionError, ValueError):
        raise Stop("Cannot read generated YAML. Check its syntax locally.") from None
    require(isinstance(result, dict), "Expected a Mihomo configuration object.")
    return result


def check_config(config, settings):
    s = spec(settings)
    port = s["port"]
    require(
        config.get("mode") == "rule"
        and config.get("allow-lan") is False
        and config.get("bind-address") == LOCAL
        and config.get("ipv6") is False
        and config.get("find-process-mode") == "always",
        "Mihomo must use rule mode with process matching and LAN/IPv6 disabled.",
    )
    require(
        all(
            str(config.get(k)) != str(port)
            for k in ("mixed-port", "port", "socks-port", "redir-port", "tproxy-port")
        ),
        "Shared proxy port collision.",
    )
    selected = [
        x
        for x in config.get("listeners", [])
        if x.get("name") == LISTENER or str(x.get("port")) == str(port)
    ]
    require(
        len(selected) == 1
        and set(selected[0]) == {"type", "name", "listen", "port", "proxy"}
        and all(
            selected[0].get(k) == v
            for k, v in {
                "type": "http",
                "name": LISTENER,
                "listen": LOCAL,
                "port": port,
                "proxy": GROUP,
            }.items()
        ),
        "A unique, pinned HTTP listener on loopback is required.",
    )
    groups = config.get("proxy-groups", [])
    nodes = config.get("proxies", [])

    def unique(items, name):
        hits = [x for x in items if x.get("name") == name]
        require(
            len(hits) == 1 and sum(x.get("name") == name for x in groups + nodes) == 1,
            "Missing or ambiguous policy name.",
        )
        return hits[0]

    def node(name):
        n = unique(nodes, name)
        require(
            name not in RESERVED
            and n.get("type") in NODE_TYPES
            and isinstance(n.get("server"), str)
            and n["server"].strip()
            and type(n.get("port")) is int
            and 1 <= n["port"] <= 65535
            and not n.get("skip-cert-verify")
            and not n.get("dialer-proxy-provider"),
            "Unsafe or unknown outbound.",
        )
        return n

    locked = unique(groups, GROUP)
    require(
        locked.get("type") == "select"
        and locked.get("proxies") == [s["exit"]]
        and locked.get("empty-fallback") == "REJECT"
        and locked.get("disable-udp") is True
        and not any(locked.get(k) for k in DYNAMIC),
        "Guard is blocking traffic or has extra exit candidates.",
    )
    final = node(s["exit"])
    require(
        final.get("udp") is False and (final.get("dialer-proxy") or "") == s["relay"],
        "Exit or upstream differs.",
    )
    if s["relay"]:
        relay = unique(groups, s["relay"])
        require(
            relay.get("type") == "url-test"
            and relay.get("empty-fallback") == "REJECT"
            and isinstance(relay.get("proxies"), list)
            and relay["proxies"]
            and not any(relay.get(k) for k in DYNAMIC),
            "Unknown or dynamic upstream group.",
        )
        for candidate in relay["proxies"]:
            require(
                candidate != s["exit"] and not node(candidate).get("dialer-proxy"),
                "Nested upstream group.",
            )
    prefix = rules(s)
    require(config.get("rules", [])[: len(prefix)] == prefix, "Protected rules are missing or shadowed.")
    tun = config.get("tun", {})
    require(
        all(
            tun.get(k) is True for k in ("enable", "auto-route", "strict-route", "auto-detect-interface")
        )
        and {"any:53", "tcp://any:53"} <= set(tun.get("dns-hijack", [])),
        "Check TUN, strict routing and DNS capture.",
    )
    dns = config.get("dns", {})
    require(
        dns.get("enable") is True
        and dns.get("ipv6") is False
        and dns.get("enhanced-mode") == "fake-ip"
        and not dns.get("fallback")
        and not dns.get("respect-rules")
        and not dns.get("prefer-h3")
        and dns.get("proxy-server-nameserver") == BOOTSTRAP,
        "DNS mode or fallback changed.",
    )
    policy = dns.get("nameserver-policy", {})
    for d in s["domains"]:
        require(policy.get("+." + d) == DOH, "Protected DNS policy missing.")
        for k, v in policy.items():
            key = k.lower().rstrip(".").lstrip("+*.")
            require(not (key == d or key.endswith("." + d)) or v == DOH, "Conflicting DNS override.")

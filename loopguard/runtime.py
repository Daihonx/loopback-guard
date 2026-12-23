"""Non-admin gate. No endpoint or application arguments come from untrusted URLs."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import tempfile
from pathlib import Path
from typing import NamedTuple

from .config import (
    HOSTS,
    LOCAL,
    Stop,
    check_config,
    expected_ip,
    family,
    parse_config,
    render,
    require,
    spec,
)

SETTINGS_KEYS = {
    "version",
    "targets",
    "exit",
    "relay",
    "port",
    "expected_ip",
    "config_path",
    "core_path",
    "core_sha256",
}
CORE_NAMES = ("verge-mihomo.exe", "verge-mihomo-alpha.exe", "mihomo.exe")


def home():
    return Path(os.environ["LOCALAPPDATA"]) / "LoopbackGuard"


def atomic_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    require(not path.is_symlink(), "Refusing a symbolic link.")
    with tempfile.NamedTemporaryFile(
        mode="w", prefix=".tmp-", dir=path.parent, delete=False, encoding="utf-8", newline="\n"
    ) as tmp:
        tmp.write(content)
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def local_path(text):
    require(
        isinstance(text, str) and re.match(r"^[A-Za-z]:[\\/]", text) and ":" not in text[2:],
        "Use an absolute local drive path.",
    )
    p = Path(text)
    require(p.is_file() and not p.is_symlink(), "Local file unavailable or symlinked.")
    return p


def fingerprint(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def validate(settings):
    require(
        isinstance(settings, dict) and set(settings) == SETTINGS_KEYS and settings["version"] == 1,
        "Invalid settings schema. See docs/setup.md.",
    )
    spec(settings)
    expected_ip(settings["expected_ip"])
    core = local_path(settings["core_path"])
    require(
        core.name.lower() in CORE_NAMES and fingerprint(core) == settings["core_sha256"],
        "Mihomo changed. Verify the new binary independently, then repeat init.",
    )
    cfg = local_path(settings["config_path"])
    require(cfg.suffix.lower() in (".yaml", ".yml", ".json"), "Select the generated YAML file.")
    return settings


def unique_keys(pairs):
    require(len(dict(pairs)) == len(pairs), "Duplicate local settings key.")
    return dict(pairs)


def load():
    path = home() / "settings.json"
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size < 65536,
        "Run init first. Local settings are missing or invalid.",
    )
    return validate(json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys))


def save(settings):
    validate(settings)
    js = render(settings)
    atomic_write(home() / "settings.json", json.dumps(settings, ensure_ascii=False, indent=2) + "\n")
    atomic_write(home() / "guard.generated.js", js)


def trace(host, port, expected):
    """Explicit CONNECT to loopback. No redirect, environment proxy, retry or direct fallback."""
    require(host in HOSTS["claude"] + HOSTS["chatgpt"], "Unexpected diagnostic host.")
    conn = http.client.HTTPSConnection(LOCAL, port, timeout=10, context=ssl.create_default_context())
    try:
        conn.set_tunnel(host, 443)
        conn.request(
            "GET",
            "/cdn-cgi/trace",
            headers={"Host": host, "Connection": "close", "Accept": "text/plain"},
        )
        response = conn.getresponse()
        require(response.status == 200, "HTTPS diagnostic unavailable.")
        data = response.read(8193)
        require(0 < len(data) <= 8192, "Invalid trace length.")
        fields = {}
        for line in data.decode("ascii").splitlines():
            key, sep, value = line.partition("=")
            if key in ("h", "ip"):
                require(sep and key not in fields, "Ambiguous trace.")
                fields[key] = value
        require(
            fields.get("h") == host and expected_ip(fields.get("ip", "")) == expected,
            "Exit address or diagnostic host does not match.",
        )
    finally:
        conn.close()


def probes(settings, role, unchanged):
    expected = expected_ip(settings["expected_ip"])
    for host in HOSTS[family(role)]:
        unchanged()
        try:
            trace(host, settings["port"], expected)
        except (Stop, ValueError, OSError, http.client.HTTPException):
            raise Stop(f"{host} 出口无法确认，已中止。检查节点、证书、诊断端点和预期出口。") from None
        print("HTTPS OK", host)


class Snapshot(NamedTuple):
    config_hash: str
    pid: int
    digest: str


def config_bytes(settings):
    with local_path(settings["config_path"]).open("rb") as handle:
        data = handle.read(32 * 1024 * 1024 + 1)
    require(0 < len(data) <= 32 * 1024 * 1024, "Unexpected YAML size.")
    return data


def inspect(settings, role, platform):
    require(role in settings["targets"], "该目标未列入 settings.json。请更新配置并重新应用脚本。")
    data = config_bytes(settings)
    check_config(parse_config(data), settings)
    target = platform.inventory(role)
    before = Snapshot(
        hashlib.sha256(data).hexdigest(), platform.owner(settings["port"]), target.digest()
    )
    return target, before


def execute(action, role, platform):
    family(role)
    require(
        action in ("install", "verify", "doctor", "launch", "probe", "observe", "remove"),
        "Unknown operation.",
    )
    if action == "remove":
        platform.idle(role)
        platform.admin("remove", role)
        platform.shortcut(role, remove=True)
        print("已撤销该目标的系统限制。配置脚本和本地设置保留，请按文档恢复。")
        return
    settings = load()
    target, before = inspect(settings, role, platform)
    print(f"本地配置、监听地址和目标识别通过。程序路径数 {len(target.paths)}。")
    if action == "doctor":
        print("只读预检完成。尚未核验系统规则、代理二进制身份或公网出口。")
        return

    def unchanged():
        now = Snapshot(
            hashlib.sha256(config_bytes(settings)).hexdigest(),
            platform.owner(settings["port"]),
            platform.inventory(role).digest(),
        )
        require(
            now == before and load() == settings,
            "配置、目标或代理进程已更改。请关闭目标应用并重新核验。",
        )

    if action == "observe":
        platform.observe(role, settings["port"], before.pid)
        unchanged()
        return
    if action != "verify":
        platform.idle(role)
    platform.admin(
        "install" if action == "install" else "verify",
        role,
        before.digest,
        settings["port"],
        before.pid,
        settings["core_sha256"],
    )
    unchanged()
    print("Windows 筛选规则和代理进程文件核验通过。")
    if action == "install":
        platform.shortcut(role)
        print("安装完成。尚未测试公网。请使用 launch 安全启动。")
        return
    if action == "verify":
        print("本次没有测试公网出口。")
        return
    probes(settings, role, unchanged)
    unchanged()
    platform.idle(role)
    print("本次三个 HTTPS 诊断请求的出口均与预设值一致。")
    if action == "launch":
        result = platform.start(target, settings["port"])
        if target.activation:
            platform.observe(role, settings["port"], before.pid)
            unchanged()
        return result

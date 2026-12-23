"""Loopback Guard 0.1.0 | Windows 11 | Clash Verge Rev / Mihomo"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from loopguard import runtime  # noqa: E402
from loopguard.config import DEFAULT_PORT, LABELS, Stop, require, spec  # noqa: E402

ACTIONS = {
    "init": "生成本地设置和专用分流脚本",
    "generate": "按已编辑的本地设置重新生成脚本",
    "doctor": "只读检查本地配置、程序和监听地址",
    "install": "安装或更新系统限制和安全启动入口",
    "verify": "核验已生效的系统规则和监听进程",
    "probe": "核验系统规则并测试三个 HTTPS 出口",
    "launch": "安全启动，包含系统核验和 HTTPS 测试",
    "observe": "只读采样目标应用的 TCP 连接",
    "remove": "撤销所选目标的系统限制和启动入口",
}


def choose(items):
    options = list(items)
    for i, key in enumerate(options, 1):
        print(f"{i:2}. {items[key]}   [{key}]")
    answer = input("请选择编号，按回车退出  ").strip()
    if not answer:
        raise SystemExit(0)
    require(answer.isascii() and answer.isdigit() and 1 <= int(answer) <= len(options), "无效选择。")
    return options[int(answer) - 1]


def confirm(text):
    require(input("请输入 " + text + " 确认，其他输入取消  ").strip() == text, "已取消。")


def init():
    print("请先退出受保护程序。从可信来源确认固定的代理出口公网 IP。")
    print("本地设置以明文保存在当前用户目录。勿输入订阅链接、代理密码或本机真实 IP。")
    if (runtime.home() / "settings.json").exists():
        print("已有设置。此操作会覆盖本地设置与生成脚本，已安装的系统规则不会随之变化。")
        confirm("REPLACE")
    roles = (
        input("保护目标，可用逗号分隔 claude,chatgpt,claude-code,codex [claude]  ").strip() or "claude"
    )
    settings = {
        "version": 1,
        "targets": [r.strip().lower() for r in roles.split(",")],
        "exit": input("订阅中已有的固定出口节点名称  ").strip(),
        "relay": input("可选前置 url-test 组名，无则回车  ").strip(),
        "port": int(input(f"专用回环端口 [{DEFAULT_PORT}]  ").strip() or DEFAULT_PORT),
    }
    spec(settings)
    require(sys.stdin.isatty(), "请在交互式 Windows 终端中初始化。")
    settings["expected_ip"] = getpass.getpass("预期代理公网 IP，输入不回显  ").strip()
    default = (
        Path(os.environ["APPDATA"]) / "io.github.clash-verge-rev.clash-verge-rev" / "clash-verge.yaml"
    )
    settings["config_path"] = input(
        "Mihomo 实际生成的配置路径，默认使用 Clash Verge Rev 生成文件  "
    ).strip().strip('"') or str(default)
    settings["core_path"] = input("可信内核文件完整路径，通常是 verge-mihomo.exe  ").strip().strip('"')
    settings["core_sha256"] = runtime.fingerprint(runtime.local_path(settings["core_path"]))
    print("内核文件 SHA-256", settings["core_sha256"])
    print("核对来源后再保存。脚本将影响整个配置的 TUN、DNS、IPv6、局域网共享和相关域名。")
    confirm("SAVE")
    runtime.save(settings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=list(ACTIONS), nargs="?")
    parser.add_argument("target", choices=list(LABELS), nargs="?")
    parser.add_argument("--pause", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    require(
        sys.platform == "win32" and sys.version_info >= (3, 11) and sys.maxsize > 2**32,
        "需要 Windows 11 和 Python 3.11 或更新的 64 位版本。",
    )
    from loopguard import windows

    windows.check_platform()
    print(__doc__)
    action = args.action or choose(ACTIONS)
    if action in ("init", "generate"):
        require(args.target is None, "此命令不接受目标参数。")
        if action == "init":
            init()
        else:
            runtime.save(runtime.load())
        print("已保存。手动备份当前配置后，在 Clash Verge Rev 中应用以下脚本一次。")
        print(runtime.home() / "guard.generated.js")
        print("未自动修改 Clash。应用后请运行 doctor。")
        return
    role = args.target or choose(LABELS)
    print(ACTIONS[action], LABELS[role])
    if action == "install":
        print("目标应用仅保留到专用代理端口的 TCP。规则持久生效，可能影响其他用户、语音、本地服务。")
        print("请先退出对应应用。安装失败可能留下阻断规则，不会自动撤销。")
        confirm("INSTALL")
    elif action == "remove":
        print("撤销后可能恢复真实 IP 直连。请先完全退出目标应用，并在操作后按文档恢复配置。")
        confirm("REMOVE")
    elif action in ("probe", "launch"):
        print("将经专用端口请求三个固定域名的 HTTPS 诊断信息。任何一项无法确认都会中止。")
    return runtime.execute(action, role, windows)


if __name__ == "__main__":
    try:
        status = main() or 0
    except Stop as exc:
        print("已停止。", exc)
        status = 1
    except (KeyboardInterrupt, EOFError):
        print("已取消，未自动撤销限制。")
        status = 1
    except Exception as exc:
        # Never dump paths, YAML lines, server responses, environment or credentials.
        print("操作未完成。", type(exc).__name__, "请检查本地设置和 docs/setup.md。")
        status = 1
    if status:
        print("状态未确认时请关闭目标应用，保留系统限制。")
        if "--pause" in sys.argv:
            try:
                input("按回车退出  ")
            except (KeyboardInterrupt, EOFError):
                pass
    raise SystemExit(status)

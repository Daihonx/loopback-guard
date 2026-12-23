"""Ordinary-user Windows operations. Never activate a target from the UAC helper."""

from __future__ import annotations

import ctypes as c
import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path

from . import elevated as win
from .config import IMAGES, LABELS, LOCAL, Stop, family, require

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "loopguard" / "elevated.py"
HELPER_HASH = "4abbacfebb1403ef7fafebc274dff8db6c06124bb92f821ee565ebe7ec73da65"


def check_platform():
    require(
        sys.getwindowsversion().build >= 22000 and c.sizeof(c.c_void_p) == 8,
        "需要 Windows 11 和 64 位 Python。",
    )
    require(not c.windll.shell32.IsUserAnAdmin(), "请从普通权限终端运行，系统步骤会单独请求 UAC。")


def inventory(role):
    try:
        return win.discover(role)
    except (ValueError, win.Fail, OSError, subprocess.SubprocessError):
        raise Stop("无法唯一识别目标程序。请核对支持的安装方式和版本。") from None


def active(role):
    names = "|".join(Path(image).stem for image in IMAGES[family(role)])
    raw = win.ps(
        """$names=$env:LG_NAMES.Split('|')
Get-Process | Where-Object { $names -contains $_.ProcessName } | ForEach-Object { $_.Id }""",
        {"LG_NAMES": names},
    )
    return {int(value) for value in raw.splitlines()}


def idle(role):
    require(not active(role), "请保存工作并完全退出对应桌面应用及 CLI，然后重试。")


def connections():
    result = subprocess.run(
        [str(win.SYS / "netstat.exe"), "-ano"],
        timeout=15,
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    require(result.returncode == 0, "无法核对 TCP 连接。")
    for line in result.stdout.decode("ascii", "ignore").splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[0] == "TCP" and fields[4].isdigit():
            yield fields[1], fields[2], fields[3], int(fields[4])


def owner(port):
    rows = [
        (src, pid)
        for src, _, state, pid in connections()
        if state == "LISTENING" and src.endswith(":" + str(port))
    ]
    require(
        len(rows) == 1 and rows[0][0] == f"{LOCAL}:{port}" and rows[0][1] > 0,
        "未能确认专用 TCP 端口仅由一个进程在回环地址监听。",
    )
    return rows[0][1]


def observe(role, port, core_pid):
    expected = f"{LOCAL}:{port}"
    for _ in range(6):
        time.sleep(1.2)
        require(owner(port) == core_pid, "监听进程已变化。请退出目标应用。")
        pids = active(role)
        view = [(a, b, pid) for a, b, state, pid in connections() if state == "ESTABLISHED"]
        peers = [(a, b) for a, b, pid in view if pid in pids]
        require(
            all(b == expected for a, b in peers), "发现非专用端口连接，请立即退出应用，保留规则并排查。"
        )
        if peers and all((b, a, core_pid) in view for a, b in peers):
            print("本次采样中，匹配进程的已建立 TCP 连接均与专用端口配对。")
            return
    raise Stop("未观察到可核实的双向 TCP 连接。若应用已启动，请关闭并检查规则及代理支持。")


def admin(mode, role, expected="-", port=0, pid=0, core_hash="-"):
    require(mode in {"install", "verify", "remove"} and role in LABELS, "Unknown action.")
    require(
        not HELPER.is_symlink()
        and hashlib.sha256(HELPER.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == HELPER_HASH,
        "管理员脚本完整性校验失败。请使用同一版本的完整源码。",
    )
    args = [
        "-I",
        "-S",
        "-B",
        "-X",
        "utf8",
        str(HELPER),
        mode,
        role,
        win.current_sid(),
        expected,
        str(port),
        str(pid),
        core_hash,
    ]
    print("即将请求 UAC 核对或修改选定的系统规则。请使用当前账号。", flush=True)
    try:
        output = win.ps(
            """$p=Start-Process -FilePath $env:LG_PY -ArgumentList $env:LG_ARGS -Verb RunAs -WorkingDirectory $env:SystemRoot -WindowStyle Hidden -PassThru -Wait
$p.ExitCode""",
            {"LG_PY": sys.executable, "LG_ARGS": subprocess.list2cmdline(args)},
            timeout=180,
        )
        code = int(output)
    except (ValueError, win.Fail, OSError, subprocess.SubprocessError):
        raise Stop("UAC 被取消或无法确认结果。请保留限制并核查系统状态。") from None
    require(code == 0, f"Windows 核验未完成，代码 {code}。请查看 docs/setup.md。")


def shortcut(role, remove=False):
    if role not in win.DESKTOP:
        return
    args = ["-E", "-P", "-B", "-X", "utf8", str(ROOT / "guard.py"), "launch", role, "--pause"]
    data = {
        "LG_TITLE": "Loopback Guard - " + LABELS[role],
        "LG_PY": sys.executable,
        "LG_ARGS": subprocess.list2cmdline(args),
        "LG_ROOT": str(ROOT),
        "LG_DELETE": "yes" if remove else "no",
    }
    try:
        win.ps(
            """$w=New-Object -ComObject WScript.Shell
$dir=$w.SpecialFolders.Item('Programs')
$file=Join-Path $dir ($env:LG_TITLE+'.lnk')
$exists=Test-Path -LiteralPath $file
if(!$exists -and $env:LG_DELETE -eq 'yes'){exit 0}
if($exists -and ((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Link'}
$sc=$w.CreateShortcut($file)
if($exists -and ($sc.TargetPath -ne $env:LG_PY -or $sc.Arguments -cne $env:LG_ARGS)){throw 'Conflict'}
if($env:LG_DELETE -eq 'yes'){Remove-Item -LiteralPath $file;exit 0}
$sc.TargetPath=$env:LG_PY
$sc.Arguments=$env:LG_ARGS
$sc.WorkingDirectory=$env:LG_ROOT
$sc.Description=$env:LG_TITLE
$sc.Save()""",
            data,
        )
        if not remove:
            print("开始菜单入口已就绪", data["LG_TITLE"])
    except (win.Fail, OSError, subprocess.SubprocessError):
        print("警告，快捷方式操作未完成。请检查同名入口，可以使用 guard.py launch 命令。")


def desktop(activation, port):
    allowed = {family + "!" + app for families, _, app in win.DESKTOP.values() for family in families}
    require(activation in allowed, "Unknown activation identity.")
    ptr = c.c_void_p()
    clsid = win.guid("45ba127d-10a8-46ea-8ab7-56ea9078943c")
    iid = win.guid("2e941141-7f97-4756-ba1d-9decde894a3d")
    ole = c.OleDLL("ole32")
    ole.CoInitializeEx(None, 2)
    try:
        create = ole.CoCreateInstance
        create.argtypes = [c.c_void_p, c.c_void_p, c.c_ulong, c.c_void_p, c.c_void_p]
        create(c.byref(clsid), None, 4, c.byref(iid), c.byref(ptr))
        tbl = c.cast(ptr, c.POINTER(c.POINTER(c.c_void_p))).contents
        try:
            activate = c.WINFUNCTYPE(
                c.c_long, c.c_void_p, c.c_wchar_p, c.c_wchar_p, c.c_uint32, c.POINTER(c.c_uint32)
            )(tbl[3])
            pid = c.c_uint32()
            proxy = f"--proxy-server=http://{LOCAL}:{port} --disable-quic"
            result = activate(ptr, activation, proxy, 0, c.byref(pid))
            require(result >= 0 and pid.value, "应用未能接受专用代理启动，已停止。")
        finally:
            c.WINFUNCTYPE(c.c_uint32, c.c_void_p)(tbl[2])(ptr)
    finally:
        c.WinDLL("ole32").CoUninitialize()


def start(target, port):
    if target.activation:
        desktop(target.activation, port)
        print("应用已收到启动请求，正在采样 TCP 连接。若采样失败请退出应用。")
        return 0
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in ("ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")
    }
    address = f"http://{LOCAL}:{port}"
    env.update(HTTP_PROXY=address, HTTPS_PROXY=address, NO_PROXY="localhost,127.0.0.1,::1")
    return subprocess.run([str(target.paths[0])], env=env).returncode

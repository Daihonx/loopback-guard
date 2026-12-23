"""Windows 11 x64 privilege boundary. Run with isolated Python and no site packages.

No profile files, URL inputs, proxy credentials or application launches here.
The parent compares application identities and never sends program paths.
"""

import contextlib
import ctypes as c
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import NamedTuple

PORT = 17897
API = c.WinDLL("fwpuclnt.dll", use_last_error=True)
K = c.WinDLL("kernel32.dll", use_last_error=True)
ADV = c.WinDLL("advapi32.dll", use_last_error=True)
T = c.c_uint32
P = c.c_void_p
W = c.c_wchar_p
G = c.c_ubyte * 16
B = c.POINTER
ref = c.byref
step = 10


class Fail(Exception):
    pass


def need(yes, why="validation"):
    if not yes:
        raise Fail(why)


def native(lib, name, ret, *args):
    fn = getattr(lib, name)
    fn.argtypes = args
    fn.restype = ret
    return fn


def api(name, *args):
    return native(API, "Fwpm" + name + "0", T, *args)


def check(rc):
    if rc:
        raise Fail("WFP 0x%08X" % rc)


def guid(x):
    return G.from_buffer_copy(uuid.UUID(x).bytes_le)


def key(s):
    return G.from_buffer_copy(uuid.uuid5(uuid.UUID("07d1b122-95b8-4d82-8a06-8b552b7d5705"), s).bytes_le)


V4 = guid("c38d57d1-05a7-4c33-904f-7fbceee60e82")
V6 = guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
APP = guid("d78e1e87-8644-4ea5-9437-d809ecefc971")
PKG = guid("71bc78fa-f17c-4997-a602-6abb261f351c")
IP = guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
DEST = guid("c35a604d-d22b-4e1a-91b4-68f674ee674b")
PROTO = guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
SOURCE = guid("0c1ba1af-5765-453f-af22-a8f791ac775b")
BLOCK = 0x1001
PERSIST = 1
EQ, NE = 0, 10
U8, U16, U32, BLOB, SID = 1, 2, 3, 12, 13


class Display(c.Structure):
    _fields_ = [("name", W), ("description", W)]


class Blob(c.Structure):
    _fields_ = [("size", T), ("data", P)]


class Session(c.Structure):
    _fields_ = [
        ("id", G),
        ("display", Display),
        ("flags", T),
        ("timeout", T),
        ("pid", T),
        ("sid", P),
        ("user", W),
        ("kernel", T),
    ]


class Sub(c.Structure):
    _fields_ = [
        ("id", G),
        ("display", Display),
        ("flags", T),
        ("provider", P),
        ("data", Blob),
        ("weight", c.c_uint16),
    ]


class Value(c.Structure):
    _fields_ = [("kind", T), ("data", c.c_uint64)]


class Condition(c.Structure):
    _fields_ = [("field", G), ("op", T), ("value", Value)]


class Action(c.Structure):
    _fields_ = [("type", T), ("id", G)]


class Filter(c.Structure):
    _fields_ = [
        ("id", G),
        ("display", Display),
        ("flags", T),
        ("provider", P),
        ("data", Blob),
        ("layer", G),
        ("sub", G),
        ("weight", Value),
        ("count", T),
        ("conditions", B(Condition)),
        ("action", Action),
        ("context", c.c_uint64 * 2),
        ("reserved", P),
        ("runtime", c.c_uint64),
        ("effective", Value),
    ]


need(
    c.sizeof(P) == 8
    and [c.sizeof(x) for x in (Session, Sub, Value, Condition, Filter)] == [72, 72, 16, 40, 200]
    and Filter.conditions.offset == 120
    and Filter.action.offset == 128
    and Filter.context.offset == 152,
    "ABI",
)

free = api("FreeMemory", P)
free.restype = None
close = native(K, "CloseHandle", T, P)
localfree = native(K, "LocalFree", P, P)
sidlen = native(ADV, "GetLengthSid", T, P)


def current_sid():
    h = P()
    need(native(ADV, "OpenProcessToken", T, P, T, B(P))(P(-1), 8, ref(h)))
    try:
        arr = c.create_string_buffer(512)
        need(native(ADV, "GetTokenInformation", T, P, T, P, T, B(T))(h, 1, arr, len(arr), ref(T())))
        ptr = P.from_buffer(arr)
        out = P()
        need(native(ADV, "ConvertSidToStringSidW", T, P, B(P))(ptr, ref(out)))
        try:
            return c.wstring_at(out)
        finally:
            localfree(out)
    finally:
        close(h)


def package_id(family):
    need(any(family in spec[0] for spec in DESKTOP.values()))
    p = P()
    fn = native(c.WinDLL("userenv.dll"), "DeriveAppContainerSidFromAppContainerName", T, W, B(P))
    check(fn(family, ref(p)))
    try:
        return c.string_at(p, sidlen(p))
    finally:
        native(ADV, "FreeSid", P, P)(p)


def app_id(path):
    p = B(Blob)()
    check(api("GetAppIdFromFileName", W, B(B(Blob)))(str(path), ref(p)))
    try:
        need(4 <= p.contents.size < 65536)
        return c.string_at(p.contents.data, p.contents.size)
    finally:
        free(ref(p))


# The elevated process only accepts these fixed targets. Never interpret a caller
# supplied command, package name, executable path, subscription or YAML file.
DESKTOP = {
    "claude": (("Claude_pzs8sxrjxfjjc",), "claude.exe", "Claude"),
    "chatgpt": (
        ("OpenAI.Codex_2p2nqsd0c76g0", "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0"),
        "chatgpt.exe",
        "App",
    ),
}
NATIVE = {"claude-code": "claude.exe", "codex": "codex.exe"}
ROLES = tuple(DESKTOP) + tuple(NATIVE)
SYS = Path(os.environ["SystemRoot"]) / "System32"
PS = SYS / "WindowsPowerShell/v1.0/powershell.exe"


def ps(script, env_extra=None, timeout=65):
    """Only static source goes to PowerShell. Data goes through the environment."""
    env = dict(os.environ)
    env["PSModulePath"] = str(PS.parent / "Modules")
    env.update(env_extra or {})
    prelude = "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
    result = subprocess.run(
        [str(PS), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", prelude + script],
        env=env,
        cwd=SYS,
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    need(result.returncode == 0, "windows query")
    return result.stdout.decode("utf-8-sig").strip()


class Target(NamedTuple):
    paths: tuple[Path, ...]
    family: str
    activation: str

    def digest(self):
        fields = [self.family, self.activation, *[str(p).casefold() for p in self.paths]]
        return hashlib.sha256("\n".join(fields).encode()).hexdigest()


def desktop(role, root, family):
    families, exe, app = DESKTOP[role]
    need(family in families)
    name, publisher = family.split("_")
    need(
        root.is_absolute()
        and re.match(r"^[a-zA-Z]:\\", str(root))
        and root.is_dir()
        and root.parent.name.lower() == "windowsapps"
        and re.fullmatch(
            re.escape(name) + r"_[0-9.]+_[a-z0-9]+__" + re.escape(publisher), root.name, re.I
        ),
        "package",
    )
    manifest = ET.parse(root / "AppxManifest.xml")
    ident = manifest.find("./{*}Identity")
    need(ident is not None and ident.get("Name", "").casefold() == name.casefold(), "package identity")
    matches = []
    for entry in manifest.findall(".//{*}Application"):
        child = entry.get("Executable", "")
        if Path(child).name.casefold() != exe or entry.get("Id") != app:
            continue
        need(not Path(child).drive and not Path(child).root and ".." not in Path(child).parts)
        matches.append(root / child)
    need(len(matches) == 1 and matches[0].is_file(), "launcher missing")
    main = matches[0]
    paths = [main]
    if role == "chatgpt":
        paths += sorted(main.parent.rglob("codex.exe"), key=lambda x: str(x).casefold())
    need(0 < len(paths) <= 24)
    for path in paths:
        need(
            path.is_file()
            and not path.is_symlink()
            and path.resolve(strict=True).is_relative_to(root.resolve(strict=True))
            and path.name.lower() in {exe, "codex.exe"}
            and path.resolve().name.lower() == path.name.lower(),
            "path",
        )
    return Target(tuple(paths), family, family + "!" + app)


def discover(role):
    if role in NATIVE:
        path = Path(os.environ["USERPROFILE"]) / ".local" / "bin" / NATIVE[role]
        need(
            path.is_file()
            and path.resolve().name.lower() == NATIVE[role]
            and path.resolve().is_relative_to((Path(os.environ["USERPROFILE"]) / ".local").resolve())
            and not path.is_symlink(),
            "native CLI",
        )
        return Target((path,), "", "")
    need(role in DESKTOP)
    families = DESKTOP[role][0]
    raw = ps(
        """$allowed=$env:LG_FAMILIES.Split('|')
$p=@(Get-AppxPackage | Where-Object { $allowed -contains $_.PackageFamilyName -and !$_.IsResourcePackage -and !$_.IsFramework })
if ($p.Count -ne 1) { exit 2 }
$p[0].PackageFamilyName
$p[0].InstallLocation""",
        {"LG_FAMILIES": "|".join(families)},
    )
    family, root = raw.splitlines()
    return desktop(role, Path(root), family)


def check_core(pid, expected):
    """The service process image may be readable only from the elevated context."""
    need(0 < pid < 2**32 and re.fullmatch("[0-9a-f]{64}", expected))
    h = native(K, "OpenProcess", P, T, T, T)(0x1000, 0, pid)
    need(h, "proxy PID")
    try:
        buf = c.create_unicode_buffer(32768)
        size = T(len(buf))
        need(native(K, "QueryFullProcessImageNameW", T, P, T, W, B(T))(h, 0, buf, ref(size)))
        path = Path(buf.value)
        need(
            path.name.lower() in ("verge-mihomo.exe", "verge-mihomo-alpha.exe", "mihomo.exe")
            and re.match(r"^[a-zA-Z]:\\", str(path)),
            "core path",
        )
        with path.open("rb") as stream:
            need(hashlib.file_digest(stream, "sha256").hexdigest() == expected, "proxy binary changed")
        status = T()
        need(
            native(K, "GetExitCodeProcess", T, P, B(T))(h, ref(status)) and status.value == 259,
            "process exited",
        )
    finally:
        close(h)


def identity(kind, buf):
    need(kind in (BLOB, SID) and len(buf) > 4)
    memory = c.create_string_buffer(buf)
    if kind == BLOB:
        blob = Blob(len(buf), c.addressof(memory))
        return Condition(APP, EQ, Value(BLOB, c.addressof(blob))), (memory, blob)
    return Condition(PKG, EQ, Value(SID, c.addressof(memory))), (memory,)


def condition_bytes(v):
    if v.kind == BLOB:
        b = Blob.from_address(v.data)
        need(0 < b.size <= 65536)
        return c.string_at(b.data, b.size)
    if v.kind == SID:
        return c.string_at(v.data, sidlen(v.data))
    need(v.kind in (U8, U16, U32))
    return v.data & {1: 255, 2: 65535, 3: 4294967295}[v.kind]


def signature(f):
    need(1 <= f.count <= 4)
    return sorted(
        (bytes(cond.field), cond.op, cond.value.kind, condition_bytes(cond.value))
        for cond in f.conditions[: f.count]
    )


def policy(scope, kind, buf, port=PORT, local_port=None):
    """Complement of TCP 127.0.0.1:port. Four independent deny filters, zero allow rules."""
    need(0 < port < 65536)
    selector, keep = identity(kind, buf)
    base = [selector]
    if local_port is not None:
        need(0 < local_port < 65536)
        base.append(Condition(SOURCE, EQ, Value(U16, local_port)))
    rules = [
        ("v4-address", V4, Condition(IP, NE, Value(U32, 0x7F000001))),
        ("v4-port", V4, Condition(DEST, NE, Value(U16, port))),
        ("v4-protocol", V4, Condition(PROTO, NE, Value(U8, 6))),
        ("v6", V6, None),
    ]
    tag = hashlib.sha256(bytes([kind]) + buf).hexdigest()
    for suffix, layer, more in rules:
        cs = base + ([more] if more is not None else [])
        f = Filter()
        f.id = key(
            scope + "/" + tag + "/" + suffix + ("/" + str(local_port) if local_port is not None else "")
        )
        f.display = Display("Loopback Guard / " + suffix, "Only local TCP proxy access. Block rule.")
        f.flags = 0 if local_port is not None else PERSIST
        f.layer = layer
        f.sub = key(scope)
        f.count = len(cs)
        f.conditions = (Condition * len(cs))(*cs)
        f.action.type = BLOCK
        f._backing = keep
        yield f


@contextlib.contextmanager
def engine(dynamic=False):
    handle = P()
    s = Session()
    s.display = Display("Loopback Guard", "Local outbound protection")
    s.flags = 1 if dynamic else 0
    s.timeout = 6000
    check(api("EngineOpen", W, T, P, B(Session), B(P))(None, 10, None, ref(s), ref(handle)))
    try:
        yield handle
    finally:
        check(api("EngineClose", P)(handle))


@contextlib.contextmanager
def transaction(h, readonly=False):
    check(api("TransactionBegin", P, T)(h, 1 if readonly else 0))
    try:
        yield
        check(api("TransactionCommit", P)(h))
    except BaseException:
        api("TransactionAbort", P)(h)
        raise


def sublayer(h, scope, mode):
    sub = Sub()
    sub.id = key(scope)
    sub.display = Display(
        "Loopback Guard " + scope.split(":")[0], "Outbound only. Dedicated HTTP proxy only."
    )
    sub.flags = 0 if mode == "test" else PERSIST
    sub.weight = 0x8000
    p = B(Sub)()
    rc = api("SubLayerGetByKey", P, B(G), B(B(Sub)))(h, ref(sub.id), ref(p))
    if rc == 0x80320007:
        if mode == "remove":
            return False
        need(mode in ("install", "test"), "strict rules missing")
        check(api("SubLayerAdd", P, B(Sub), P)(h, ref(sub), None))
    else:
        check(rc)
        try:
            old = p.contents
            need(old.display.name == sub.display.name and old.flags == sub.flags and not old.provider)
        finally:
            free(ref(p))
    return True


def ensure_filter(h, item, write):
    q = B(Filter)()
    get = api("FilterGetByKey", P, B(G), B(B(Filter)))
    rc = get(h, ref(item.id), ref(q))
    if rc == 0x80320003 and write:
        check(api("FilterAdd", P, B(Filter), P, P)(h, ref(item), None, None))
        rc = get(h, ref(item.id), ref(q))
    check(rc)
    try:
        old = q.contents
        need(
            old.action.type == BLOCK
            and old.display.name == item.display.name
            and not old.provider
            and bytes(old.layer) == bytes(item.layer)
            and bytes(old.sub) == bytes(item.sub)
            and old.flags & 0x20 == 0
            and (old.flags & PERSIST) == item.flags
            and signature(old) == signature(item),
            "filter readback",
        )
    finally:
        free(ref(q))


def remove_group(h, scope):
    if not sublayer(h, scope, "remove"):
        return
    sub = key(scope)
    enum = P()
    check(api("FilterCreateEnumHandle", P, P, B(P))(h, None, ref(enum)))
    ids = []
    try:
        query = api("FilterEnum", P, P, T, B(B(B(Filter))), B(T))
        while True:
            count = T()
            batch = B(B(Filter))()
            check(query(h, enum, 128, ref(batch), ref(count)))
            try:
                for i in range(count.value):
                    f = batch[i].contents
                    if bytes(f.sub) != bytes(sub):
                        continue
                    need(
                        f.action.type == BLOCK
                        and not f.provider
                        and (f.display.name or "").startswith("Loopback Guard / ")
                    )
                    ids.append(G.from_buffer_copy(f.id))
            finally:
                if batch:
                    free(ref(batch))
            if count.value < 128:
                break
    finally:
        check(api("FilterDestroyEnumHandle", P, P)(h, enum))
    for fid in ids:
        check(api("FilterDeleteByKey", P, B(G))(h, ref(fid)))
    check(api("SubLayerDeleteByKey", P, B(G))(h, ref(sub)))


def bind(ctx, host="127.0.0.1", port=0, udp=False, listener=False):
    so = ctx.enter_context(
        socket.socket(
            socket.AF_INET6 if host == "::1" else socket.AF_INET,
            socket.SOCK_DGRAM if udp else socket.SOCK_STREAM,
        )
    )
    so.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    so.bind((host, port))
    so.settimeout(2)
    if listener and not udp:
        so.listen(4)
    return so


def attempt(sock, dest):
    need(sock.type == socket.SOCK_STREAM, "TCP test socket")
    try:
        sock.connect(dest.getsockname())
        return 0
    except OSError as e:
        return getattr(e, "winerror", None) or e.errno or -1


class UdpCanary:
    """Prove receiver health and absence of blocked datagrams on real IPv4 loopback.
    Each probe starts with a fresh source port, so no previously allowed ALE flow
    can be reused. Delivery, not a successful WSASend return, decides the result.
    """

    def __init__(self, ctx, port, tcp_sources):
        self.ctx = ctx
        self.receiver = bind(ctx, port=port, udp=True)
        self.dest = self.receiver.getsockname()
        need(self.dest == ("127.0.0.1", port), "loopback only")
        self.probes = [bind(ctx, udp=True) for _ in range(4)]
        self.ports = {s.getsockname()[1] for s in self.probes}
        need(len(self.ports) == 4, "source collision")
        self.excluded = tcp_sources | self.ports
        self.trials = set()

    def receive(self, expected=None, wait=1.4):
        global step
        self.receiver.settimeout(wait)
        try:
            packet = self.receiver.recvfrom(256)
        except socket.timeout:
            need(expected is None, "missing control")
            return
        if packet in self.trials:
            step = 72
            raise Fail("restricted UDP packet was received")
        need(expected is not None and packet == expected, "unexpected datagram")

    def control(self, sender=None):
        # Each ordinary control is a new flow to the exact same receiver.
        if sender is None:
            for _ in range(16):
                sender = bind(self.ctx, udp=True)
                if sender.getsockname()[1] not in self.excluded:
                    break
            else:
                raise Fail("no independent control port")
        marker = os.urandom(24)
        need(sender.sendto(marker, self.dest) == len(marker), "short UDP control")
        self.receive((marker, sender.getsockname()))

    def probe(self, sender, connected):
        marker = os.urandom(24)
        self.trials.add((marker, sender.getsockname()))
        try:
            if connected:
                sender.connect(self.dest)
                count = sender.send(marker)
            else:
                count = sender.sendto(marker, self.dest)
            need(count == len(marker), "short UDP test")
        except OSError as err:
            # Other errors (including timeout) cannot establish a deny.
            need((getattr(err, "winerror", None) or err.errno) == 10013, "unexpected UDP error")

    def during(self):
        global step
        step = 73
        self.control()
        for i, sender in enumerate(self.probes):
            step = 74
            self.probe(sender, connected=bool(i % 2))
            step = 73
            self.control()
            self.receive(wait=0.25)
        self.receive(wait=0.5)
        self.control()

    def after(self):
        # Only after the dynamic session is closed. Rebind the exact same
        # UDP source ports and require real delivery for all four test paths.
        global step
        step = 75
        self.control()
        for sender in self.probes:
            src = sender.getsockname()[1]
            sender.close()
            self.control(bind(self.ctx, port=src, udp=True))
        self.receive(wait=0.15)


def canary(protected_port):
    # Temporary rules apply only to this test image and exclusively bound
    # source ports. Keep every test socket bound until the session closes.
    global step
    step = 31
    scope = "test:" + str(uuid.uuid4())
    with contextlib.ExitStack() as ctx:
        main = bind(ctx, listener=True)
        port = main.getsockname()[1]
        need(port not in (7897, protected_port), "test ports must be independent")
        otherport = bind(ctx, listener=True)
        otherip = bind(ctx, "127.0.0.2", port, listener=True)
        v6 = bind(ctx, "::1", port, listener=True)
        cases = [main, otherport, otherip, v6]
        clients = []
        for dest in cases:
            host = "::1" if dest is v6 else "127.0.0.1"
            baseline = attempt(bind(ctx, host), dest)
            need(baseline == 0 or (dest is v6 and baseline == 10013), "baseline")
            clients.append(bind(ctx, host))
        ports = {s.getsockname()[1] for s in clients}
        step = 71
        udp = UdpCanary(ctx, port, ports)
        udp.control()
        step = 32
        with engine(dynamic=True) as h:
            with transaction(h):
                sublayer(h, scope, "test")
                for source in ports | udp.ports:
                    for f in policy(scope, BLOB, app_id(sys.executable), port, source):
                        ensure_filter(h, f, True)
            for idx, (sock, dest) in enumerate(zip(clients, cases)):
                step = 33 + idx
                rc = attempt(sock, dest)
                need(rc == (0 if idx == 0 else 10013), "TCP check")
            udp.during()
            step = 76
        udp.after()


# Defender blocks non-loopback destinations independently of the WFP sublayer.
# Existing rules are only read back. A mismatch aborts, never deletes or repairs them.
FIREWALL = r"""
$plan=ConvertFrom-Json -InputObject $env:LG_PLAN
$prefix=$plan.group+'-'
if($plan.mode -eq 'remove'){
    $owned=@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
        $_.Group -eq $plan.group -and $_.Name -like ($prefix+'*')
    })
    foreach($rule in $owned){
        if($rule.Name.Substring($prefix.Length) -notmatch '^[0-9a-f]{32}$'){throw 'Unexpected rule ID'}
        Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name
    }
    if(@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {$_.Group -eq $plan.group}).Count){throw 'Remove'}
    exit 0
}
$profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
if($profiles.Count -lt 3 -or @($profiles | Where-Object {
    [string]$_.Enabled -ne 'True' -or [string]$_.AllowLocalFirewallRules -eq 'False'
}).Count -or (Get-Service -Name MpsSvc).Status -ne 'Running'){throw 'Profile'}
$remote=@('0.0.0.0/2','64.0.0.0/3','96.0.0.0/4','112.0.0.0/5','120.0.0.0/6',
          '124.0.0.0/7','126.0.0.0/8','128.0.0.0/1','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
$hasFamily=(Get-Command New-NetFirewallRule).Parameters.ContainsKey('PackageFamilyName')
foreach($item in $plan.items){
    if($item.family -and !$hasFamily){'NO_FAMILY_FILTER';continue}
    $id=$prefix+$item.id
    $selector=@{}
    if($item.family){$selector['PackageFamilyName']=$item.family}
    else{$selector['Program']=$item.path}
    $old=Get-NetFirewallRule -PolicyStore PersistentStore -Name $id -ErrorAction SilentlyContinue
    if(!$old -and $plan.mode -eq 'install'){
        New-NetFirewallRule -Name $id -DisplayName ('Loopback Guard / '+$plan.role+' / '+$item.id.Substring(0,8)) -Group $plan.group -Action Block -Direction Outbound -Enabled True -Profile Any -PolicyStore PersistentStore -Protocol Any -RemoteAddress $remote @selector | Out-Null
    }
    $r=$null
    for($n=0;$n -lt 8;$n++){
        $r=Get-NetFirewallRule -PolicyStore ActiveStore -Name $id -ErrorAction SilentlyContinue
        if($r){break}
        Start-Sleep -Milliseconds 300
    }
    if(!$r -or $r.Group -ne $plan.group -or [string]$r.Enabled -ne 'True' -or
       [string]$r.Action -ne 'Block' -or [string]$r.Direction -ne 'Outbound' -or
       [string]$r.Profile -ne 'Any'){throw 'Inactive rule'}
    $port=$r | Get-NetFirewallPortFilter
    if([string]$port.Protocol -notin @('Any','256') -or [string]$port.RemotePort -ne 'Any' -or [string]$port.LocalPort -ne 'Any'){throw 'Protocol'}
    if($item.family){
        $key='HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
        $value=Get-ItemPropertyValue -LiteralPath $key -Name $id
        if($value.Split('|') -notcontains ('PFN='+$item.family)){throw 'Package'}
    }else{
        $image=($r | Get-NetFirewallApplicationFilter).Program
        if(!$image){throw 'Image'}
        [string]$image
    }
    $data=$r | Get-NetFirewallAddressFilter
    if([string]$data.LocalAddress -ne 'Any'){throw 'Local address'}
    [string]::Join(',', [string[]]$data.RemoteAddress)
}
"""


def valid_addresses(row):
    """Compare the union, accepting CIDR and normalized ranges returned by Windows."""
    spans = []
    for part in row.split(","):
        if "-" in part:
            start, end = map(ipaddress.ip_address, part.strip().split("-", 1))
        else:
            block = ipaddress.ip_network(part.strip())
            start, end = block.network_address, block.broadcast_address
        if start.version != end.version or int(start) > int(end):
            return False
        spans.append((start.version, int(start), int(end)))
    merged = []
    for v, low, high in sorted(spans):
        if merged and merged[-1][0] == v and low <= merged[-1][2] + 1:
            old = merged.pop()
            low = old[1]
            high = max(high, old[2])
        merged.append((v, low, high))
    return merged == [(4, 0, 0x7EFFFFFF), (4, 0x80000000, 0xFFFFFFFF), (6, 2, 2**128 - 1)]


def firewall(mode, role, owner, target=None):
    group = "LoopbackGuard-v1-" + role + "-" + owner
    items = []
    if target:
        for path in target.paths:
            items.append(dict(path=str(path), family=""))
        if target.family:
            items.append(dict(path="", family=target.family))
        for item in items:
            item["id"] = hashlib.sha256(
                (item["family"] + "|" + item["path"]).casefold().encode()
            ).hexdigest()[:32]
    plan = json.dumps(dict(group=group, role=role, mode=mode, items=items), ensure_ascii=True)
    need(len(plan) < 24000)
    raw = ps(FIREWALL, {"LG_PLAN": plan})
    if target:
        rows = raw.splitlines()
        need(
            len(rows) == 2 * len(target.paths) + int(bool(target.family)),
            "rule count",
        )
        for i, path in enumerate(target.paths):
            active = Path(rows[2 * i])
            need(
                re.match(r"^[a-zA-Z]:\\", str(active)) and app_id(active) == app_id(path), "active image"
            )
            need(valid_addresses(rows[2 * i + 1]), "path rule address coverage")
        need(
            not target.family or rows[-1] == "NO_FAMILY_FILTER" or valid_addresses(rows[-1]),
            "address coverage",
        )


def run(mode, role, owner, expected, port, pid, core_hash):
    global step
    step = 11
    need(
        mode in ("install", "verify", "remove")
        and role in ROLES
        and re.fullmatch(r"S-1-5-[0-9-]{4,120}", owner)
    )
    need(owner == current_sid() and c.windll.shell32.IsUserAnAdmin(), "same user UAC required")
    scope = role + ":v1:" + owner
    if mode == "remove":
        step = 60
        firewall("remove", role, owner)
        with engine() as h, transaction(h):
            remove_group(h, scope)
        return
    step = 12
    need(1024 <= port <= 65535)
    target = discover(role)
    need(expected == target.digest(), "inventory changed")
    step = 14
    check_core(pid, core_hash)
    step = 13
    identities = [(BLOB, app_id(p)) for p in target.paths]
    if target.family:
        identities.append((SID, package_id(target.family)))
    if mode == "install":
        canary(port)
    step = 41 if mode == "install" else 51
    with engine() as h, transaction(h, mode == "verify"):
        sublayer(h, scope, mode)
        for kind, value in identities:
            step = (42 if kind == BLOB else 43) if mode == "install" else (52 if kind == BLOB else 53)
            for f in policy(scope, kind, value, port):
                ensure_filter(h, f, mode == "install")
    # Keep stricter blocks in place if the second protection or read-back fails.
    step = 44 if mode == "install" else 54
    firewall(mode, role, owner, target)
    if mode == "install":
        run("verify", role, owner, expected, port, pid, core_hash)


if __name__ == "__main__":
    try:
        need(sys.flags.isolated and sys.flags.no_site and len(sys.argv) == 8)
        mode, role, owner, digest, port, pid, core_hash = sys.argv[1:]
        run(mode, role, owner, digest, int(port), int(pid), core_hash)
    except BaseException:
        raise SystemExit(step)

"""Offline fault injection. No active Clash configuration, OS proxy, DNS or firewall changes."""

import argparse
import contextlib
import json
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from fixtures import apply, profile, settings

from loopguard.config import check_config, parse_config

LOCAL = "127.0.0.1"


class Trap(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.calls.append(True)
        self.request.settimeout(1)
        try:
            if self.server.kind == "socks":
                intro = self.request.recv(32)
                if intro[:1] == b"\x05":
                    self.request.sendall(b"\x05\xff")
            else:
                self.request.sendall(b"LOCAL_TEST\n")
        except OSError:
            pass


class LocalServer(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, kind):
        super().__init__((LOCAL, 0), Trap)
        self.calls = []
        self.kind = kind
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, args=(0.05,), daemon=True).start()

    def __exit__(self, *args):
        self.shutdown()
        self.server_close()


def ports(n):
    with contextlib.ExitStack() as ctx:
        socks = [ctx.enter_context(socket.socket()) for i in range(n)]
        for s in socks:
            s.bind((LOCAL, 0))
        return [s.getsockname()[1] for s in socks]


def connect(port, dest):
    try:
        with socket.create_connection((LOCAL, port), timeout=2) as s:
            msg = "CONNECT {0}:{1} HTTP/1.1\r\nHost: {0}:{1}\r\n\r\n".format(LOCAL, dest)
            s.sendall(msg.encode("ascii"))
            output = b""
            for i in range(6):
                part = s.recv(1024)
                if not part:
                    break
                output += part
                if b"LOCAL_TEST" in output or b"502 Bad" in output:
                    break
            return b"LOCAL_TEST" in output
    except OSError:
        return False


def scenario(core, mode, unavailable):
    with (
        LocalServer("dest") as trap,
        LocalServer("socks") as hop,
        tempfile.TemporaryDirectory(prefix="GuardLab-") as td,
    ):
        main, dedicated, reference = ports(3)
        while dedicated == 7897:
            main, dedicated, reference = ports(3)
        options = settings(port=dedicated)
        source = profile()
        source["proxies"][0]["port"] = hop.port
        if unavailable:
            source["proxies"] = []
        source["mixed-port"] = main
        cfg = apply(source, options)
        # Never activate TUN, DNS hooks, providers or external endpoints in this lab.
        cfg.update(
            {
                "mode": mode,
                "log-level": "silent",
                "tun": {"enable": False},
                "dns": {"enable": False},
                "geo-auto-update": False,
                "profile": {"store-selected": False, "store-fake-ip": False},
            }
        )
        cfg["listeners"].append(
            dict(name="positive-control", type="http", listen=LOCAL, port=reference, proxy="DIRECT")
        )
        cfg["rules"][-1:-1] = [f"DST-PORT,{trap.port},LG-Locked", f"DST-PORT,{trap.port},REJECT"]
        cfgpath = Path(td) / "test.json"
        cfgpath.write_text(json.dumps(cfg), encoding="ascii")
        proc = subprocess.Popen(
            [str(core), "-d", td, "-f", str(cfgpath)],
            cwd=td,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        try:
            for _ in range(80):
                if proc.poll() is not None:
                    raise RuntimeError("test process exited")
                if connect(reference, trap.port):
                    break
                time.sleep(0.08)
            else:
                raise RuntimeError("positive control failed")
            if len(trap.calls) != 1:
                raise RuntimeError("unstable positive control")

            def observe(label, port):
                # A closed port must not be mistaken for a successful REJECT test.
                with socket.create_connection((LOCAL, port), timeout=2):
                    pass
                a, b = len(trap.calls), len(hop.calls)
                marker = connect(port, trap.port)
                time.sleep(0.15)
                n, m = len(trap.calls) - a, len(hop.calls) - b
                print(
                    mode,
                    "no-node" if unavailable else "node-failure",
                    label,
                    "direct-target-hits",
                    n,
                    "mock-hop-hits",
                    m,
                    flush=True,
                )
                if n or marker:
                    return "DIRECT"
                if m > 0:
                    return "FAILED_HOP"
                return "BLOCKED"

            a = observe("mixed", main)
            b = observe("pinned", dedicated)
            if proc.poll() is not None or not connect(reference, trap.port):
                raise RuntimeError("lost control")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=10)
        if connect(dedicated, trap.port):
            raise RuntimeError("listener stopped but still reached")
        return a, b


def syntax(core, relay):
    cfg = apply(profile(relay), settings(relay))
    with tempfile.TemporaryDirectory(prefix="GuardSyntax-") as td:
        config = Path(td) / "fixture.json"
        config.write_text(json.dumps(cfg), encoding="ascii")
        check_config(parse_config(config.read_bytes()), settings(relay))
        result = subprocess.run(
            [str(core), "-t", "-d", td, "-f", str(config)], cwd=td, timeout=20, capture_output=True
        )
        if result.returncode:
            raise RuntimeError("Mihomo rejected synthetic configuration")
        print("Syntax OK", "relay" if relay else "single", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True, help="Trusted local Mihomo executable")
    core = parser.parse_args().core.resolve(strict=True)
    for relay in (False, True):
        syntax(core, relay)
    for mode in ("rule", "direct", "global"):
        for missing in (False, True):
            mixed, pinned = scenario(core, mode, missing)
            if pinned != ("BLOCKED" if missing else "FAILED_HOP"):
                raise RuntimeError("Dedicated port did not follow the pinned outbound")
            if (mode == "rule" and mixed != pinned) or (mode == "direct" and mixed != "DIRECT"):
                raise RuntimeError("Mixed-port control failed")
    print("Local-only tests OK")


if __name__ == "__main__":
    main()

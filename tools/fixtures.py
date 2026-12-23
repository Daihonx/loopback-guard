"""Only synthetic data. Exercise the shipping JS transformation via Node."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from loopguard.config import render  # noqa: E402


def node(name="Mock exit", port=23456):
    return dict(name=name, type="socks5", server="127.0.0.1", port=port, udp=True)


def settings(relay=False, port=17897):
    return dict(exit="Mock exit", relay="Mock relay" if relay else "", targets=["claude"], port=port)


def profile(relay=False):
    cfg = {"mixed-port": 7897, "proxies": [node()], "rules": ["MATCH,DIRECT"], "proxy-groups": []}
    if relay:
        cfg["proxies"].append(node("Mock upstream", 23457))
        cfg["proxy-groups"].append(
            {
                "name": "Mock relay",
                "type": "url-test",
                "proxies": ["Mock upstream"],
                "url": "http://127.0.0.1:23458/ping",
                "interval": 3600,
            }
        )
    return cfg


def apply(cfg, options):
    process = subprocess.run(
        ["node", str(ROOT / "tests" / "apply.js")],
        input=json.dumps({"script": render(options), "config": cfg}).encode(),
        capture_output=True,
        timeout=10,
    )
    if process.returncode:
        raise ValueError("Template rejected fixture.")
    return json.loads(process.stdout)

"""Build a deterministic source-only ZIP from an explicit public manifest."""

import argparse
import hashlib
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from loopguard import __version__  # noqa: E402

PROJECT = f"loopback-guard-{__version__}"
FILES = tuple(
    """
.gitattributes
.github/workflows/ci.yml
.gitignore
CONTRIBUTING.md
Guard.cmd
LICENSE
README.en.md
README.md
SECURITY.md
docs/setup.md
docs/testing.md
examples/settings.example.json
guard.py
loopguard/__init__.py
loopguard/config.py
loopguard/elevated.py
loopguard/runtime.py
loopguard/windows.py
mihomo/guard.js
pyproject.toml
requirements.txt
tests/apply.js
tests/test_config.py
tests/test_runtime.py
tests/test_windows.py
tools/fixtures.py
tools/mihomo_lab.py
tools/package.py
""".split()
)


def sources():
    content = {}
    for name in FILES:
        path = ROOT / name
        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(ROOT):
            raise ValueError(f"Unsafe path {name}")
        text = path.read_text(encoding="utf-8")
        if re.search(
            r"(?i)(?:[a-z]:[\\/]users[\\/]|-----BEGIN (?:\w+ )?PRIVATE KEY-----|(?:ss|vmess|vless|trojan)://\S+|https?://[^/\s]+:[^/\s]+@)",
            text,
        ):
            raise ValueError(f"Review possible private content in {name}")
        if name.endswith(".cmd"):
            text = text.replace("\n", "\r\n")
        content[name] = text.encode("utf-8")
    if (
        len(content) != len(FILES)
        or content["mihomo/guard.js"].count(b"/* LOOPBACK_GUARD_SETTINGS */ null") != 1
    ):
        raise ValueError("Duplicate path or personalized template")
    helper = hashlib.sha256(content["loopguard/elevated.py"]).hexdigest()
    if f'HELPER_HASH = "{helper}"'.encode() not in content["loopguard/windows.py"]:
        raise ValueError("Mismatched helper digest")
    return content


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    target = parser.parse_args().out
    content = sources()
    target.mkdir(parents=True, exist_ok=True)
    path = target / (PROJECT + ".zip")
    if path.exists() or path.is_symlink():
        raise SystemExit("Refusing to overwrite an existing archive. Use --out with a new directory.")
    with zipfile.ZipFile(path, "x") as archive:
        for name, payload in sorted(content.items()):
            entry = zipfile.ZipInfo(PROJECT + "/" + name, date_time=(2026, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(path) as archive:
        if archive.testzip() is not None or len(archive.namelist()) != len(FILES):
            raise RuntimeError("ZIP validation failed")
        for name, payload in content.items():
            if archive.read(PROJECT + "/" + name) != payload:
                raise RuntimeError("Unexpected payload")
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name)


if __name__ == "__main__":
    main()

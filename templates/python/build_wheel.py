#!/usr/bin/env python3
"""Build a tiny pure-Python wheel (airlock_demo) without external tooling."""
import base64
import hashlib
import os
import sys
import zipfile


def record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}"


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: build_wheel.py <src_dir> <out_dir>", file=sys.stderr)
        return 2
    src, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    pkg = "airlock_demo"
    with open(os.path.join(src, pkg, "__init__.py"), "rb") as f:
        init_py = f.read()
    files = {
        f"{pkg}/__init__.py": init_py,
        f"{pkg}-0.1.0.dist-info/METADATA": (
            b"Metadata-Version: 2.1\n"
            b"Name: airlock-demo\n"
            b"Version: 0.1.0\n"
            b"Summary: Tiny offline wheel for Airlock template compatibility tests\n"
            b"Requires-Python: >=3.8\n"
        ),
        f"{pkg}-0.1.0.dist-info/WHEEL": (
            b"Wheel-Version: 1.0\n"
            b"Generator: airlock-build-wheel\n"
            b"Root-Is-Purelib: true\n"
            b"Tag: py3-none-any\n"
        ),
    }
    lines = [record_line(name, data) for name, data in files.items()]
    lines.append(f"{pkg}-0.1.0.dist-info/RECORD,,")
    files[f"{pkg}-0.1.0.dist-info/RECORD"] = ("\n".join(lines) + "\n").encode()
    wheel_path = os.path.join(out, f"{pkg}-0.1.0-py3-none-any.whl")
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    print("built", wheel_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Prepare a GitHub release bundle for WallWeb VPN (no upload).

Verifies the APK identity with tools/release_verify.py, then writes
into dist/release-<version>/:
  WallWeb-<version>.apk          (exact verified bytes, renamed)
  SHA256SUMS.txt                 (sha256sum -c compatible)
  release-notes.md               (tag, hashes, cert, install note)

Publishing stays manual/parent-run:
  gh release create v<version> dist/release-<version>/* \
      --repo feri437/WallWeb --notes-file dist/release-<version>/release-notes.md
Obtainium users then add https://github.com/feri437/WallWeb and get
updates straight from these releases. IzzyOnDroid also pulls the APK
from tagged GitHub releases, so the asset name must stay stable.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    apk = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist/WallWeb.apk"
    if not apk.is_absolute():
        apk = (Path.cwd() / apk).resolve()
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools/release_verify.py"),
         str(apk), "--json"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if proc.returncode != 0:
        print(proc.stdout)
        return proc.returncode
    info = json.loads(proc.stdout[proc.stdout.index("{"):])
    if not info["identity_ok"] or info["sensitive_permissions"]:
        print("identity/permission check failed; not packaging")
        return 1
    version = info["version_name"]
    out = ROOT / f"dist/release-{version}"
    out.mkdir(parents=True, exist_ok=True)
    asset = out / f"WallWeb-{version}.apk"
    shutil.copyfile(apk, asset)
    digest = hashlib.sha256(asset.read_bytes()).hexdigest()
    assert digest == info["apk_sha256"], "copy changed bytes"
    (out / "SHA256SUMS.txt").write_text(
        f"{digest}  {asset.name}\n", encoding="utf-8")
    (out / "release-notes.md").write_text(f"""# WallWeb VPN {version}

Free open-source Android VPN (Persian/English): Aether/WARP MASQUE,
public configs by country with real ping + IP risk, VPN Gate, Tor,
ByeDPI, VPNBook, anti-sanction DNS.

## Verify before installing
- Package: `{info['package']}`
- Version code: {info['version_code']}
- APK SHA-256: `{digest}`
- Signing certificate SHA-256: `{info['certificate_sha256'][0]}`
- Check: `sha256sum -c SHA256SUMS.txt`

Only install a WallWeb VPN APK signed with that certificate. A new
sideloaded build may show Play Protect's "App scan recommended"
prompt until Google has scanned that exact build; choosing
**Scan app** is the legitimate way to build reputation. Never
disable Play Protect to install WallWeb VPN.

Obtainium: add `https://github.com/feri437/WallWeb`.
License: AGPL-3.0.
""", encoding="utf-8")
    print(f"prepared {out}  tag=v{version}  sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

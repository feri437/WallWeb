#!/usr/bin/env python3
"""Verify a public WallWeb release APK before distribution.

This is the legitimate reputation workflow, not a Play Protect
bypass: confirm the exact APK carries the stable package and
signing certificate, print its whole-file SHA-256 (the hash a
VirusTotal upload / Play Protect harmful-classification appeal
asks for), and list declared permissions so an unexpected
sensitive permission is caught before publishing.

Usage:
    python3 tools/release_verify.py dist/WallWeb.apk
    python3 tools/release_verify.py dist/WallWeb.apk --json

Exit status is non-zero on any identity mismatch. The script
never uploads anything and never touches signing keys.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

EXPECTED_PACKAGE = "app.wallweb.vpn"
EXPECTED_CERT_SHA256 = (
    "c8240e906df61fc0ec91087f8b2841fa5c12f88d6948f44e447ce659446b5328"
)
# Permissions that would change the Play Protect risk story.
# Their presence fails verification until a human reviews why.
SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
}


def find_tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    roots = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        str(Path.home() / "workspace/tools/android-sdk"),
    ]
    for root in roots:
        if not root:
            continue
        candidates = sorted(
            Path(root).glob(f"build-tools/*/{name}"), reverse=True
        )
        if candidates:
            return str(candidates[0])
    return None


def run(argv: list[str]) -> str:
    env = dict(os.environ)
    if not shutil.which("java", path=env.get("PATH")):
        for java_home in (
            env.get("JAVA_HOME"),
            str(Path.home() / "workspace/tools/jdk-17"),
        ):
            if java_home and (Path(java_home) / "bin/java").is_file():
                env["JAVA_HOME"] = java_home
                env["PATH"] = (
                    str(Path(java_home) / "bin")
                    + os.pathsep
                    + env.get("PATH", "")
                )
                break
    proc = subprocess.run(
        argv, check=False, text=True, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"{argv[0]} failed ({proc.returncode}):\n{proc.stdout}"
        )
    return proc.stdout


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    apk = args.apk
    if not apk.is_file():
        print(f"APK not found: {apk}", file=sys.stderr)
        return 2

    apksigner = find_tool("apksigner")
    aapt = find_tool("aapt") or find_tool("aapt2")
    if not apksigner or not aapt:
        print(
            "apksigner/aapt not found; set ANDROID_HOME or install "
            "Android SDK build-tools.",
            file=sys.stderr,
        )
        return 2

    cert_output = run(
        [apksigner, "verify", "--verbose", "--print-certs", str(apk)]
    )
    certs = [
        value.replace(":", "").lower()
        for value in re.findall(
            r"certificate SHA-256 digest:\s*([0-9a-fA-F:]+)",
            cert_output,
        )
    ]
    schemes = {
        scheme: (
            re.search(
                rf"Verified using v{scheme} scheme.*?:\s*(true|false)",
                cert_output,
            ).group(1)
            == "true"
            if re.search(
                rf"Verified using v{scheme} scheme.*?:\s*(true|false)",
                cert_output,
            )
            else False
        )
        for scheme in (1, 2, 3, 4)
    }

    badging = run([aapt, "dump", "badging", str(apk)])
    package_match = re.search(
        r"package: name='([^']+)' versionCode='([^']+)' "
        r"versionName='([^']+)'",
        badging,
    )
    if not package_match:
        print("Could not parse package from aapt badging.", file=sys.stderr)
        return 2
    package, version_code, version_name = package_match.groups()
    target_match = re.search(r"targetSdkVersion:'(\d+)'", badging)
    permissions = sorted(
        set(
            re.findall(
                r"uses-permission(?:-sdk-\d+)?: name='([^']+)'",
                run([aapt, "dump", "permissions", str(apk)]),
            )
        )
    )
    sensitive = sorted(set(permissions) & SENSITIVE_PERMISSIONS)

    result = {
        "apk": str(apk),
        "apk_sha256": sha256_file(apk),
        "package": package,
        "version_code": version_code,
        "version_name": version_name,
        "target_sdk": target_match.group(1) if target_match else None,
        "certificate_sha256": certs,
        "signing_schemes": schemes,
        "permissions": permissions,
        "sensitive_permissions": sensitive,
        "identity_ok": (
            package == EXPECTED_PACKAGE
            and EXPECTED_CERT_SHA256 in certs
            # minSdk 29: AGP ships v3 only (v2 is for Android
            # 7-8; v4 needs a separate .idsig sidecar that a
            # sideloaded APK install does not use).
            and schemes[3]
        ),
        "next_legitimate_steps": [
            "Publish this exact APK + apk_sha256 from the one "
            "GitHub repo.",
            "On a test phone, choose Scan app once for this exact "
            "build before announcing it.",
            "Register package + certificate_sha256 in Android "
            "Developer Console (full distribution needs identity; "
            "limited distribution is capped at 50 devices).",
            "Appeal only a harmful/blocked classification, with "
            "package + apk_sha256 after a VirusTotal upload of "
            "the public build; appeals do not remove the "
            "unknown-app scan prompt.",
        ],
    }
    ok = result["identity_ok"] and not sensitive

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"APK: {result['apk']}")
        print(f"APK SHA-256: {result['apk_sha256']}")
        print(
            f"Package: {package}  version: {version_name} "
            f"({version_code})  targetSdk: {result['target_sdk']}"
        )
        print(
            "Certificate SHA-256: "
            + (", ".join(certs) if certs else "NONE")
        )
        print(
            "Signing schemes: "
            + ", ".join(
                f"v{scheme}={'yes' if enabled else 'no'}"
                for scheme, enabled in schemes.items()
            )
        )
        print("Permissions:")
        for permission in permissions:
            print(f"  {permission}")
        if sensitive:
            print(
                "FAIL: sensitive permissions present: "
                + ", ".join(sensitive)
            )
        print(
            "Identity: "
            + ("OK" if result["identity_ok"] else "MISMATCH")
        )
        print("Next legitimate steps:")
        for step in result["next_legitimate_steps"]:
            print(f"  - {step}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

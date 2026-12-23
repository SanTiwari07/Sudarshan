"""
Build harmless-bank-clones/ from the VIDE baseline apps in tests/apks.

Each copy gets a fixed "test clone" banner on every screen and a content policy
that lets the page reach nothing but its own files, then is re-signed with a
throwaway key. Needs a JDK and the Android SDK build-tools.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests" / "apks"
TARGET = ROOT / "harmless-bank-clones"
PAGE = "assets/public/index.html"

POLICY = (
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self' data: blob:; "
    "script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; form-action 'none'\">"
)
BANNER = (
    '<div role="note" style="position:fixed;top:0;left:0;right:0;z-index:2147483647;'
    "pointer-events:none;background:#b91c1c;color:#fff;text-align:center;"
    'font:700 12px/1.4 sans-serif;padding:32px 8px 6px">TEST CLONE &#8211; NOT A REAL BANK APP</div>'
)


def marked(page: str) -> str:
    if page.count("<head>") != 1 or page.count("</body>") != 1:
        raise ValueError(f"unexpected {PAGE}")
    return page.replace("<head>", "<head>" + POLICY).replace("</body>", BANNER + "</body>")


def rewrite(source: Path, target: Path) -> None:
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(target, "w") as new:
        for item in old.infolist():
            if item.filename.startswith("META-INF/") and item.filename.endswith((".SF", ".RSA", ".MF")):
                continue
            data = old.read(item)
            if item.filename == PAGE:
                data = marked(data.decode("utf-8")).encode("utf-8")
            new.writestr(item.filename, data, compress_type=item.compress_type)


def main() -> None:
    sdk = Path(os.getenv("ANDROID_HOME") or Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk")
    tools = max((sdk / "build-tools").iterdir(), key=lambda p: [int(n) for n in p.name.split("-")[0].split(".")])
    zipalign = next(tools.glob("zipalign*"))
    signer = ["java", "-jar", str(tools / "lib" / "apksigner.jar")]
    TARGET.mkdir(exist_ok=True)
    sums = []
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "key.jks"
        subprocess.run(
            ["keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
             "-alias", "k", "-keyalg", "RSA", "-validity", "10000",
             "-dname", "CN=SUDARSHAN TEST CLONE - NOT A BANK"], check=True, capture_output=True)
        for source in sorted(SOURCE.glob("BASE-*.apk")):
            target = TARGET / f"{source.stem.split('-', 2)[2]}-test-clone.apk"
            raw, aligned = Path(tmp) / "raw.apk", Path(tmp) / "aligned.apk"
            rewrite(source, raw)
            subprocess.run([zipalign, "-f", "-p", "4", raw, aligned], check=True)
            subprocess.run([*signer, "sign", "--ks", key, "--ks-pass", "pass:android",
                            "--v4-signing-enabled", "false", "--out", target, aligned], check=True)
            subprocess.run([*signer, "verify", target], check=True)
            sums.append(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {target.name}")
            print(target.name)
    (TARGET / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

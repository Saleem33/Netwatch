#!/usr/bin/env python3
"""Builds public/netwatch-<version>-source.zip from ../netwatch/netwatch.py (or public/netwatch.py).
Run from the site folder:  python3 scripts/make-source-zip.py [path/to/netwatch.py]
Deterministic: same input -> same zip -> same SHA-256."""
import re, sys, zipfile, hashlib, pathlib
site = pathlib.Path(__file__).resolve().parent.parent
src = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else site / "public" / "netwatch.py"
code = src.read_text(encoding="utf-8")
ver = re.search(r'^VERSION = "([^"]+)"', code, re.M).group(1)
root = f"netwatch-{ver}"
crlf = lambda t: t.replace("\r\n", "\n").replace("\n", "\r\n")
readme = f"""NetWatch {ver} - source code
=============================

NetWatch ties every network connection on your Windows PC to the program that opened it,
scores the suspicious ones (0-100) and draws them as a live graph in your browser.
It only READS connection tables. It does not capture packet contents, block anything, or send data anywhere.
The dashboard listens on 127.0.0.1 only.

FILES
  netwatch.py       the whole program (one readable Python file)
  build.bat         builds your own NetWatch.exe (Windows)
  requirements.txt  the one dependency (psutil)

RUN FROM SOURCE (Windows)
  1. Install Python 3 from python.org. Tick "Add python.exe to PATH".
  2. Open PowerShell AS ADMINISTRATOR in this folder.
  3. pip install -r requirements.txt
  4. python netwatch.py
  The dashboard opens at http://127.0.0.1:8765 . Press Ctrl+C in the window to stop.
  Administrator rights let Windows show the file path of every program; without them the scoring is weaker.

BUILD YOUR OWN .EXE
  Run build.bat on Windows (needs Python only on the PC that builds). It creates dist\\NetWatch.exe.
  Compare your build with the official one by reading the code: nothing is hidden in a source download.

CHECK YOUR DOWNLOAD
  PowerShell:  Get-FileHash .\\netwatch-{ver}-source.zip -Algorithm SHA256
  The value must match the one on the download page.

WHERE THINGS ARE SAVED
  Alerts (score 50+) go to %LOCALAPPDATA%\\NetWatch\\alerts.jsonl on this PC and never leave it.

HELP
  In the dashboard press "Help & Support" for quick fixes, a privacy-safe diagnostics report and the contact link.
"""
files = {
    f"{root}/netwatch.py": code.encode("utf-8"),
    f"{root}/build.bat": (site / "public" / "build.bat").read_bytes(),
    f"{root}/requirements.txt": b"psutil>=5.9\r\n",
    f"{root}/README.txt": crlf(readme).encode("utf-8"),
}
out = site / "public" / f"netwatch-{ver}-source.zip"
for old in (site / "public").glob("netwatch-*-source.zip"):
    old.unlink()
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name, data in files.items():
        zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)); zi.compress_type = zipfile.ZIP_DEFLATED; zi.external_attr = 0o644 << 16
        z.writestr(zi, data)
print(out.name, out.stat().st_size, "bytes  sha256", hashlib.sha256(out.read_bytes()).hexdigest())

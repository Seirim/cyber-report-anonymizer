#!/usr/bin/env python3
"""Build the offline anonymizer as ONE runnable file (a Python zipapp):

    frontend/public/tools/cyber-report-anonymizer.pyz
    frontend/public/tools/cyber-report-anonymizer.pyz.sha256

It bundles the very same package the alert service runs
(backend/inventory_ingest), so the site's anonymization and the tool's
cannot drift apart. Reproducible: fixed timestamps, so the same source
always yields the same file and the same hash.

Run: python tools/anonymizer/build.py
"""
import hashlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "backend" / "inventory_ingest"
MAIN = Path(__file__).resolve().parent / "__main__.py"
OUT_DIR = ROOT / "frontend" / "public" / "tools"
NAME = "cyber-report-anonymizer.pyz"
FIXED = (2026, 11, 30, 0, 0, 0)          # the mtime of every entry


def build():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / NAME
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("__main__.py", FIXED)
        z.writestr(info, MAIN.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        for f in sorted(SRC.glob("*.py")):
            info = zipfile.ZipInfo("inventory_ingest/%s" % f.name, FIXED)
            z.writestr(info, f.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    data = out.read_bytes()
    (OUT_DIR / (NAME + ".sha256")).write_text("%s  %s\n" % (hashlib.sha256(data).hexdigest(), NAME))
    # does it run? (the bundled code must not import anything outside the bundle)
    r = subprocess.run([sys.executable, str(out), "--version"], capture_output=True, text=True, cwd=tempfile.gettempdir())
    if r.returncode != 0:
        out.unlink()
        raise SystemExit("the built anonymizer does not run: %s" % r.stderr.strip()[-300:])
    print("%s  %d bytes  sha256 %s" % (out.relative_to(ROOT), len(data), hashlib.sha256(data).hexdigest()[:16]))


if __name__ == "__main__":
    build()

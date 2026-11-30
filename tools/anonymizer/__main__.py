"""Cyber Report Inventory Anonymizer - the command-line front of the same
code the site uses (backend/inventory_ingest).

Runs on YOUR machine, makes no network calls, writes nothing but the clean
product list you ask for. The uploaded file is never copied: it is read,
reduced to (product, vendor, version, how many) and forgotten.

    python cyber-report-anonymizer.pyz scan.nessus
    python cyber-report-anonymizer.pyz inventory.xlsx -o products.csv --json products.json
    python cyber-report-anonymizer.pyz sbom.json --redact "Acme Corp, Project Falcon"

Supported: Tenable Nessus (.nessus), Qualys (XML), OpenVAS/Greenbone (XML),
Nmap (XML), CycloneDX, SPDX, Syft, Grype, Trivy (JSON), CSV/TSV, Excel
(.xlsx) and JSON records. Needs Python 3.8 or newer - standard library only.
"""
import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

try:
    from inventory_ingest import (FORMAT_LABELS, MAX_BYTES, IngestError, detect_format,
                                  ingest_bytes, to_dict)
except ImportError:                       # run from a source checkout
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from backend.inventory_ingest import (FORMAT_LABELS, MAX_BYTES, IngestError, detect_format,
                                          ingest_bytes, to_dict)

VERSION = "1.0 (2026-11-30)"


def _redact_terms(text):
    return [t.strip() for t in (text or "").replace("\n", ",").split(",") if t.strip()]


def process(path, redact_terms=()):
    p = Path(path)
    if not p.is_file():
        raise IngestError("No such file: %s" % path)
    size = p.stat().st_size
    if size > MAX_BYTES:
        raise IngestError("File is too large: %d MB (limit %d MB)." % (size // 1048576, MAX_BYTES // 1048576))
    # read once, in memory; the file on disk is never modified or moved
    return ingest_bytes(p.read_bytes(), p.name, redact_terms=redact_terms)


def write_csv(inv, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Product", "Vendor", "Version", "Count"])
        for p in inv.products:
            w.writerow([p.name, p.vendor, p.version, p.count])


def write_json(inv, path):
    Path(path).write_text(json.dumps(to_dict(inv), indent=1), encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cyber-report-anonymizer",
                                 description="Strip an inventory export down to product, vendor, version and count. Runs locally; no network.")
    ap.add_argument("input", help="the export to anonymize (Nessus, Qualys, OpenVAS, Nmap, CycloneDX, SPDX, Syft, Grype, Trivy, CSV, XLSX, JSON)")
    ap.add_argument("-o", "--out", help="write the clean product list as CSV (default: <input>-products.csv)")
    ap.add_argument("--json", metavar="PATH", help="also write the full result as JSON (products with CPE/PURL + the receipt)")
    ap.add_argument("--redact", default="", help="extra words that must not survive, separated by commas (your company name, project names)")
    ap.add_argument("--quiet", action="store_true", help="print only the output path")
    ap.add_argument("--version", action="version", version="Cyber Report Inventory Anonymizer " + VERSION)
    a = ap.parse_args(argv)
    try:
        inv = process(a.input, _redact_terms(a.redact))
    except IngestError as exc:
        print("Could not read this file: %s" % exc, file=sys.stderr)
        return 2
    out = a.out or str(Path(a.input).with_name(Path(a.input).stem + "-products.csv"))
    write_csv(inv, out)
    if a.json:
        write_json(inv, a.json)
    r = inv.receipt
    if not a.quiet:
        dropped = ", ".join("%d %s" % (v, k.replace("_", " ")) for k, v in sorted(r.dropped.items(), key=lambda kv: -kv[1]))
        print("Read:        %s (%s)" % (FORMAT_LABELS.get(inv.format, inv.format), Path(a.input).name))
        print("Items read:  %d" % r.entries_read)
        print("Kept:        %d products (product, vendor, version, count) -> %s" % (r.products_kept, out))
        print("Removed:     %s" % (dropped or "nothing to remove"))
        if r.redacted:
            print("Redacted:    %d by your redact list" % r.redacted)
        print("Fingerprint: sha256 %s (kept by the site to recognise a re-upload)" % r.file_sha256)
        if inv.note:
            print("Note:        %s" % inv.note)
        print("The input file was read in memory and is unchanged. Nothing was sent anywhere.")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

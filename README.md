# Cyber Report Inventory Anonymizer

Strip an inventory export — a vulnerability scan, an SBOM, a device list, a
plain spreadsheet — down to the only thing a coverage tracker needs:
**product, vendor, version, and how many instances.** Everything else is
removed **on your machine**, before anything is uploaded anywhere.

- Runs on your computer. Python 3.8 or newer, standard library only — no
  dependencies, no installation, no administrator rights.
- **No network.** It makes no connections of any kind. Audit it: the whole
  program is five short files; search them for `socket`, `http`, `urllib`,
  `requests` — there are no network calls. Or unplug the network and run it;
  it works the same.
- Writes exactly one file — the clean product list you ask it for. The input
  file is read in memory and never modified, never copied, never sent.

## Run it

From this source:

    python3 tools/anonymizer/__main__.py scan.nessus
    python3 tools/anonymizer/__main__.py inventory.xlsx -o products.csv
    python3 tools/anonymizer/__main__.py sbom.json --redact "Acme Corp, Project Falcon"

`--redact` takes words that must not survive even inside product names (your
company name, internal project names), separated by commas.

Or download the ready-built single-file version from the Cyber Report tools
page (`cyber-report-anonymizer.pyz`) and run it the same way:

    python3 cyber-report-anonymizer.pyz scan.nessus

The output is a CSV — product, vendor, version, count — you upload that.

## What it keeps

Per product, four things: **product name, vendor, version, instance count**
(plus the product's public CPE/PURL identifier when the export has one).

## What it removes

Everything else, counted on screen so you can see it worked:

| removed | examples |
|---|---|
| host names | `WS-4401.acme.internal`, NetBIOS names |
| addresses | IP and MAC addresses |
| people | user names, owners, e-mail addresses |
| hardware identity | device names, serial numbers, models' host labels |
| environment | locations, sites, file paths, ports |
| findings | CVE IDs, severity, vulnerability output, plugin output |
| free text | notes, comments, descriptions |

## Supported formats

Tenable Nessus (`.nessus`), Qualys (XML), OpenVAS / Greenbone (XML), Nmap
(XML, run with `-sV`), CycloneDX SBOM (JSON), SPDX (JSON), Syft, Grype,
Trivy (JSON), CSV / TSV, Excel (`.xlsx`), and JSON records.

For spreadsheets: name the columns `Product`, `Vendor`, `Version` and
(optionally) `Count` — or, for a device export, `Model`, `Manufacturer` and
`Operating System` — and every other column is dropped. No column is ever
guessed as a product from its values.

## The same code the site runs

This repository is published verbatim from the Cyber Report codebase — the
anonymizer is not a port or a fork. One implementation serves both: when you
upload directly, the site anonymizes in memory with this code and never
writes your file to disk; when you use the offline program, the same code
runs on your machine. They cannot behave differently.

Verify it yourself: build the one-file program from this source —

    python3 tools/anonymizer/build.py

— and compare the SHA-256 it prints with the checksum published next to the
download on the Cyber Report tools page. They match.

## Run the tests

    python3 tools/inventory_ingest_tests.py

59 checks: every format, with host names, IPs, MACs, users, serials and CVE
IDs planted inside every fixture, asserting exactly what is kept and what is
counted as removed.

## License

MIT — see [LICENSE](LICENSE).

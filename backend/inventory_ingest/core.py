"""Core: data model, the aggregator/anonymizer, privacy guards, format
detection and the ingest_bytes entry point."""
import hashlib
import json
import re
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from datetime import datetime
import xml.etree.ElementTree as _ET
from pathlib import Path

MAX_BYTES = 50 * 1024 * 1024          # decoded upload limit
MAX_NAME, MAX_VENDOR, MAX_VERSION = 80, 60, 40
MAX_PRODUCTS = 20000

# Every category of sensitive material a parser may discard. The receipt
# counts each one; these labels are what the user reads.
DROPPED = ('hostnames', 'ip_addresses', 'mac_addresses', 'usernames', 'device_names',
           'serials', 'locations', 'paths', 'ports', 'findings', 'other')

FORMAT_LABELS = {
    'nessus': 'Tenable Nessus (.nessus)',
    'qualys': 'Qualys (XML)',
    'openvas': 'OpenVAS / Greenbone (XML)',
    'nmap': 'Nmap (XML)',
    'cyclonedx': 'CycloneDX SBOM (JSON)',
    'spdx': 'SPDX SBOM (JSON)',
    'syft': 'Syft (JSON)',
    'grype': 'Grype (JSON)',
    'trivy': 'Trivy (JSON)',
    'csv': 'CSV / TSV',
    'xlsx': 'Excel (.xlsx)',
    'json': 'JSON export',
}


@dataclass
class Product:
    """What Cyber Report keeps about one product at one version."""
    name: str
    vendor: str = ''
    version: str = ''
    count: int = 1
    cpe: str = ''
    purl: str = ''

    def key(self):
        return (self.name.casefold(), self.vendor.casefold(), self.version.casefold())


@dataclass
class Receipt:
    format: str
    file_bytes: int
    file_sha256: str
    entries_read: int = 0          # raw rows/components the file carried
    products_kept: int = 0
    dropped: dict = field(default_factory=dict)
    redacted: int = 0              # values removed by the user's own redact list


@dataclass
class Inventory:
    format: str
    products: list
    receipt: Receipt
    note: str = ''            # shown to the user: why the list is what it is


class IngestError(ValueError):
    """The file cannot be read as any supported format (or is too large)."""


# ---------------------------------------------------------------- privacy --
_IPv4 = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
_IPv6 = re.compile(r'^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}$', re.I)
_MAC = re.compile(r'^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$', re.I)
_HEXID = re.compile(r'^[0-9a-f]{12,}$', re.I)
_UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
# internal DNS suffixes: a device name, never a product
_INTERNAL_HOST = re.compile(r'\.(?:local|lan|internal|corp|home|localdomain|arpa|priv|intranet|ad|domain)\.?$', re.I)
# "DESKTOP-ABC123", "LT-4821", "WIN10-PC-07": letters, digits and dashes, at least one digit run
# "DESKTOP-ABC123", "LT-4821", "WIN10-PC-07": upper-case, a separator and a digit
# (so "LOG4J2" or "OPENSSL3" stay products)
_DEVICE_NAME = re.compile(r'^(?=.{6,40}$)(?=[A-Z0-9._-]*[A-Z])(?=[A-Z0-9._-]*[-_.])(?=[A-Z0-9._-]*\d)[A-Z0-9][A-Z0-9._-]*$')


def _is_path(v):
    """A filesystem path or URL-like value. A Go module name also contains
    slashes (github.com/spf13/cobra) - but its first segment is a domain; a
    real path's first segment never carries a dot (integration/testdata/...,
    usr/lib/..., opt/app)."""
    if v.startswith(('/', './', '../', '~')) or re.match(r'^[A-Za-z]:', v):
        return True
    return '/' in v and ' ' not in v and '.' not in v.split('/', 1)[0]


def looks_sensitive(value):
    """True for values that are clearly an address, an id or a device name —
    never kept as a product name even when a column was mapped wrongly."""
    v = (value or '').strip()
    if not v:
        return False
    if _IPv4.match(v) or _IPv6.match(v) or _MAC.match(v) or _UUID.match(v) or _HEXID.match(v):
        return True
    if _is_path(v) or '@' in v or '://' in v or v.startswith('\\\\'):
        return True            # a path, a URL or an address - never a product
    if ' ' not in v and _INTERNAL_HOST.search(v):
        return True
    if ' ' not in v and _DEVICE_NAME.match(v) and any(ch.isdigit() for ch in v):
        return True
    return False


def _clean(value, limit):
    v = re.sub(r'\s+', ' ', str(value or '')).strip()
    return v[:limit]


def _clean_version(value):
    v = _clean(value, MAX_VERSION)
    v = v[1:] if re.match(r'^v\d', v) else v
    return v.rstrip('.-_')          # a CPE version part may be "9.4."


# ------------------------------------------------------------ aggregator --
class Aggregator:
    """Collects (name, vendor, version, count) and folds duplicates. This is
    the anonymization step: nothing but these fields ever enters, and values
    that look like identifiers — or that match the user's redact list — are
    refused here, whichever parser produced them."""

    def __init__(self, redact_terms=()):
        self.products = OrderedDict()
        self.redacted = 0
        self.note = ''              # why the product list is what it is (shown to the user)
        self._redact = [re.sub(r'\s+', ' ', str(t)).strip().casefold() for t in (redact_terms or ()) if str(t).strip()]

    def add(self, name, vendor='', version='', cpe='', purl='', count=1):
        name = _clean(name, MAX_NAME)
        vendor = _clean(vendor, MAX_VENDOR)
        version = _clean_version(version)
        if not name or count <= 0:
            return False
        if looks_sensitive(name) or looks_sensitive(version):
            return False
        if vendor and looks_sensitive(vendor):
            vendor = ''              # a supplier field holding an e-mail or a path
        if self._redact and any(t in name.casefold() or (vendor and t in vendor.casefold()) for t in self._redact):
            self.redacted += count
            return False
        key = (name.casefold(), vendor.casefold(), version.casefold())
        p = self.products.get(key)
        if p is None:
            if len(self.products) >= MAX_PRODUCTS:
                return False
            self.products[key] = Product(name, vendor, version, count, cpe or '', purl or '')
        else:
            p.count += count
            p.cpe = p.cpe or cpe or ''
            p.purl = p.purl or purl or ''
        return True

    def finish(self):
        return sorted(self.products.values(), key=lambda p: (p.name.casefold(), p.vendor.casefold(), p.version))


# --------------------------------------------------------------- detect ---
def detect_format(file_name, data):
    """The format key for a file, from its name and its first bytes. Raises
    IngestError when nothing recognisable."""
    name = (file_name or '').lower()
    head = data[:8192]
    text = head.decode('utf-8', 'replace').lstrip()
    if data[:2] == b'PK' and (name.endswith('.xlsx') or b'xl/workbook.xml' in data[:65536 * 4]):
        return 'xlsx'
    if name.endswith('.nessus'):
        return 'nessus'
    if text.startswith('<'):
        low = text.lower()
        if '<scan' in low or '<nmaprun' in low:
            return 'nmap'
        if ('<get_host_response' in low or '<service_response' in low or '<host_list_output' in low
                or '<host_list_vm_detection_output' in low
                or '<host>' in low and '<software_list' in low[:200000]):
            return 'qualys'
        if '<get_results_response' in low or '<result>' in low and '<nvt' in low[:200000]:
            return 'openvas'
        if '<report' in low and '<reporthost' in low[:200000]:
            return 'nessus'
        raise IngestError('Unrecognised XML file. Supported: Nessus, Qualys, OpenVAS/Greenbone, Nmap.')
    if text.startswith('{') or text.startswith('['):
        broken = None
        try:
            doc = json.loads(data.decode('utf-8')) if len(data) <= MAX_BYTES else None
        except (ValueError, UnicodeDecodeError) as exc:
            doc, broken = None, exc
        if broken is not None:
            raise IngestError('This file looks like JSON but is not complete valid JSON - it is probably cut off. '
                              'Export it again and upload the whole file.')
        if isinstance(doc, dict):
            if str(doc.get('bomFormat')) == 'CycloneDX' or ('components' in doc and ('bomFormat' in doc or 'metadata' in doc and 'serialNumber' in doc)):
                return 'cyclonedx'
            if 'spdxVersion' in doc or ('packages' in doc and 'SPDXID' in json.dumps(doc)[:20000]):
                return 'spdx'
            if 'artifacts' in doc and ('descriptor' in doc or 'source' in doc and 'schema' in doc):
                return 'syft'
            if 'matches' in doc and ('source' in doc or 'descriptor' in doc):
                return 'grype'
            if 'Results' in doc and ('ArtifactName' in doc or 'SchemaVersion' in doc or 'ClusterName' in doc):
                return 'trivy'
            if 'bomFormat' in json.dumps(doc)[:4000]:
                return 'cyclonedx'
            raise IngestError('Unrecognised JSON file. Supported: CycloneDX, SPDX, Syft, Grype, Trivy, a JSON export of products.')
        if isinstance(doc, list):
            return 'json'
        if len(data) > MAX_BYTES:
            raise IngestError('File is too large (limit %d MB).' % (MAX_BYTES // 1024 // 1024))
    if name.endswith('.csv') or name.endswith('.tsv') or name.endswith('.txt'):
        return 'csv'
    # headerless text that is tabular
    first = text.splitlines()[0] if text.splitlines() else ''
    if '\t' in first or (',' in first and first.count(',') >= 2) or (';' in first and first.count(';') >= 2):
        return 'csv'
    raise IngestError('Could not recognise this file type. Supported: Nessus, Qualys, OpenVAS, Nmap, CycloneDX, SPDX, Syft, Grype, Trivy, CSV, Excel, JSON.')


# --------------------------------------------------------------- ingest ---
_PARSERS = {}


def register(fmt):
    def deco(fn):
        _PARSERS[fmt] = fn
        return fn
    return deco


def _empty_dropped():
    return {k: 0 for k in DROPPED}


def ingest_bytes(data, file_name='', redact_terms=()):
    """data: the file's bytes. Returns an Inventory; raises IngestError.
    Nothing here writes to disk or the network."""
    if not isinstance(data, (bytes, bytearray)):
        raise IngestError('No file data received.')
    data = bytes(data)
    if not data:
        raise IngestError('The file is empty.')
    if len(data) > MAX_BYTES:
        raise IngestError('File is too large (limit %d MB).' % (MAX_BYTES // 1024 // 1024))
    fmt = detect_format(file_name, data)
    agg = Aggregator(redact_terms)
    dropped = _empty_dropped()
    try:
        entries = _PARSERS[fmt](data, agg, dropped)
    except _ET.ParseError as exc:
        raise IngestError('This XML file is incomplete or malformed (it ends part-way through or a tag '
                          'does not close) - an incomplete export. Export it again and upload the whole file. (%s)'
                          % str(exc)[:60])
    except (ValueError, UnicodeDecodeError) as exc:
        if fmt in ('cyclonedx', 'spdx', 'syft', 'grype', 'trivy', 'json'):
            raise IngestError('This file is not complete valid JSON - it is probably cut off. '
                              'Export it again and upload the whole file.')
        raise
    products = agg.finish()
    receipt = Receipt(format=fmt, file_bytes=len(data), file_sha256=hashlib.sha256(data).hexdigest(),
                      entries_read=entries, products_kept=len(products),
                      dropped={k: v for k, v in dropped.items() if v}, redacted=agg.redacted)
    return Inventory(fmt, products, receipt, getattr(agg, 'note', ''))


def ingest_path(path, redact_terms=()):
    p = Path(path)
    if p.stat().st_size > MAX_BYTES:
        raise IngestError('File is too large (limit %d MB).' % (MAX_BYTES // 1024 // 1024))
    return ingest_bytes(p.read_bytes(), p.name, redact_terms=redact_terms)


def to_dict(inv):
    return dict(products=[asdict(p) for p in inv.products], receipt=asdict(inv.receipt),
                format=inv.format, note=inv.note)


# parsers register themselves on import
from . import sbom, scanners, tabular  # noqa: E402,F401

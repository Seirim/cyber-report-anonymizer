"""Tabular exports: CSV, TSV, Excel (.xlsx) and JSON records — Lansweeper,
Snipe-IT, Intune / Azure AD, SCCM, Jamf, a spreadsheet someone made.

The engine reads the header row and classifies each column by its name:
product / vendor / version / count columns are kept, model / OS columns are
kept for device exports, and everything else — device names, serials, users,
IPs, MACs, locations, notes — is dropped and counted. No column is ever
guessed as a product by its VALUES: a device-name column named "Name" in a
device export stays sensitive."""
import csv
import io
import json
import re
import zipfile
import zlib
import xml.etree.ElementTree as ET
from collections import Counter

from .core import IngestError, register, _clean_version

MAX_ROWS = 2_000_000

# A spreadsheet is a zip, and fifty megabytes of it can unpack to far more on
# a service that serves everyone (security scan 2026-12-10, register F-05).
# A part is refused by the size it says it has, before one byte is unpacked
# (measured: a 71 MB sheet took 56 seconds to read), and the whole workbook
# is held to what can be read while a request is still waiting.
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_UNPACKED_BYTES = 64 * 1024 * 1024
_XML_PIECE = 128 * 1024            # how much of a sheet is read at one time

EXACT = {
    'os_version': ('os version', 'operating system version', 'os ver', 'osver', 'os build',
                   'os version and service pack', 'windows version'),
    'os': ('operating system', 'os', 'os name', 'operating system name', 'platform', 'system', 'os architecture and version'),
    'model': ('model', 'model name', 'device model', 'hardware model', 'computer model', 'model number'),
    'vendor': ('vendor', 'publisher', 'manufacturer', 'manufacturer name', 'company', 'supplier',
               'developer', 'brand', 'vendor name', 'software publisher'),
    'version': ('version', 'version number', 'software version', 'app version', 'application version',
                'release', 'build', 'build version', 'ver', 'display version'),
    'count': ('count', 'quantity', 'qty', 'instances', 'copies', 'installations', 'number of installs',
              'install count', 'installs', 'total installs', 'total'),
    'name': ('software', 'software name', 'software title', 'product', 'product name', 'application',
             'application name', 'program', 'program name', 'package', 'package name', 'component',
             'component name', 'software package', 'app', 'app name', 'item', 'item name', 'title', 'name'),
}
# a column whose header matches one of these is sensitive material (never a product)
DEVICE_HINTS = ('host', 'computer', 'device', 'asset', 'ip', 'mac', 'address', 'user', 'owner', 'serial',
                 'location', 'site', 'room', 'building', 'department', 'path', 'directory', 'port',
                 'cve', 'vulnerab', 'severity', 'finding', 'note', 'comment', 'email', 'upn', 'domain',
                 'netbios', 'dns', 'tag', 'cid', 'subnet', 'gateway', 'last', 'date', 'time', 'cost',
                 'purchase', 'warranty', 'assigned', 'manager', 'company', 'description', 'name')
CATEGORY = (
    (('mac',), 'mac_addresses'), (('ip', 'address'), 'ip_addresses'),
    (('user', 'owner', 'email', 'upn', 'assigned', 'manager', 'installed', 'login', 'account'), 'usernames'),
    (('serial',), 'serials'), (('location', 'site', 'room', 'building'), 'locations'),
    (('path', 'directory'), 'paths'), (('port',), 'ports'),
    (('cve', 'vulnerab', 'severity', 'finding'), 'findings'),
    (('host', 'computer', 'device', 'asset', 'netbios', 'dns', 'name'), 'device_names'),
)


def _norm(h):
    return re.sub(r'[^a-z0-9]+', ' ', str(h or '').lower()).strip()


def classify_columns(headers):
    """-> (roles: {role: [col index]}, sensitive: {col index: category})."""
    norm = [_norm(h) for h in headers]
    roles = {}
    for role in ('os_version', 'os', 'model', 'vendor', 'version', 'count', 'name'):
        for i, h in enumerate(norm):
            if not h or any(i in cols for cols in roles.values()):
                continue
            if h in EXACT[role]:
                roles.setdefault(role, []).append(i)
    # a device export (model / OS / device-ish columns present) must never turn
    # its "Name" column (the device's name) into a product
    deviceish = any(h and any(w.startswith(k) for w in h.split() for k in DEVICE_HINTS if k != 'name')
                    for h in norm) or 'model' in roles or 'os' in roles
    if 'name' in roles and deviceish:
        for i in roles['name']:
            if norm[i] == 'name' or norm[i] in ('title', 'item', 'app', 'computer', 'device'):
                roles['name'].remove(i)
        if not roles['name']:
            del roles['name']
    sensitive = {}
    for i, h in enumerate(norm):
        if any(i in cols for cols in roles.values()):
            continue
        cat = 'other'
        words = h.split()
        for keys, category in CATEGORY:
            # whole words only: "principal" is not an "ip" column
            if words and any(w.startswith(k) for w in words for k in keys):
                cat = category
                break
        sensitive[i] = cat
    return roles, sensitive


def _rows_to_products(rows, headers, agg, dropped, delim_name):
    roles, sensitive = classify_columns(headers)
    if not any(r in roles for r in ('name', 'model', 'os')):
        raise IngestError(
            'No product, model or operating-system column found in this %s. Columns seen: %s. '
            'Rename one column to "Product" (or "Model" / "Operating System") and upload again.'
            % (delim_name, ', '.join(str(h) for h in headers[:14])))
    n = 0
    for row in rows:
        row = list(row) + [''] * (len(headers) - len(row))
        n += 1
        for i in sensitive:
            if row[i].strip():
                dropped[sensitive[i]] += 1

        def col(role):
            return (row[roles[role][0]] or '').strip() if roles.get(role) else ''

        count = 1
        if roles.get('count'):
            try:
                count = max(1, int(float(col('count').replace(',', '') or 1)))
            except ValueError:
                count = 1
        if 'name' in roles and col('name'):
            agg.add(col('name'), col('vendor'), col('version'), count=count)
        else:
            # a device export: the model and the OS are the products
            if 'model' in roles and col('model'):
                agg.add(col('model'), col('vendor'))
            if 'os' in roles and col('os'):
                agg.add(col('os'), col('vendor') if 'model' not in roles else '', _clean_version(col('os_version')))
    return n


# ------------------------------------------------------------------ csv ---
def _sniff_dialect(sample):
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=',;\t|')
        return dialect.delimiter
    except csv.Error:
        first = sample.splitlines()[0] if sample.splitlines() else ''
        return '\t' if first.count('\t') > first.count(',') else ','


def _decode(data):
    for enc in ('utf-8-sig', 'utf-8', 'utf-16', 'latin-1'):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode('utf-8', 'replace')


@register('csv')
def parse_csv(data, agg, dropped):
    text = _decode(data)
    sample = text[:65536]
    delim = _sniff_dialect(sample)
    reader = csv.reader(io.StringIO(text, newline=''), delimiter=delim)
    try:
        headers = next(reader)
    except StopIteration:
        raise IngestError('The file has no rows.')
    rows = (r for i, r in enumerate(reader) if i < MAX_ROWS and any(c.strip() for c in r))
    return _rows_to_products(rows, headers, agg, dropped, 'spreadsheet')


# ------------------------------------------------------------------ xlsx --
_NS = {'m': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}


def _col_index(ref):
    n = 0
    for ch in re.match(r'[A-Z]+', ref or 'A').group(0):
        n = n * 26 + (ord(ch) - 64)
    return n - 1


def read_xlsx(data, max_sheets=12):
    """(sheet name, rows of strings) for an .xlsx, with the standard library only.

    Read as a stream, in pieces. One uninterrupted read of a sheet held the
    processor lock for seconds at a time — in a worker thread too (measured
    2026-12-10: 4.3 s at a time for a 31 MB sheet, while everyone else's
    requests waited) — and kept the whole sheet in memory at once (620 MB)."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise IngestError('This file is not a readable .xlsx workbook. Export it again, or as a CSV.')
    unpacked = [0]

    def part(name):
        """One part of the workbook, opened as a stream once the size it
        declares says it is small enough: refused before one byte is unpacked."""
        try:
            size = z.getinfo(name).file_size
        except KeyError:
            raise IngestError('This workbook is missing a part a workbook needs (%s). '
                              'Export it again, or as a CSV.' % name.split('/')[-1])
        limit = min(MAX_MEMBER_BYTES, MAX_UNPACKED_BYTES - unpacked[0])
        if size > limit:
            raise IngestError('This spreadsheet is too large to read (%d MB in %s; the limit is %d MB). '
                              'Export fewer rows, or a CSV.'
                              % (size // 1024 // 1024, name.split('/')[-1], limit // 1024 // 1024))
        unpacked[0] += size
        return z.open(name)

    def elements(name, wanted):
        """Each finished element called `wanted` (a name in the sheet's own
        vocabulary), as the part is read in pieces; each is handed over empty
        once it has been used."""
        tags = {'{%s}%s' % (_NS['m'], w) for w in wanted}
        parser = ET.XMLPullParser(events=('end',))
        try:
            with part(name) as stream:
                while True:
                    piece = stream.read(_XML_PIECE)
                    if not piece:
                        break
                    parser.feed(piece)
                    for _, el in parser.read_events():
                        if el.tag in tags:
                            yield el
                            el.clear()
            parser.close()
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, zlib.error) as exc:
            raise IngestError('This workbook could not be read (it is damaged or protected by a password). '
                              'Export it again without a password, or as a CSV. (%s)' % type(exc).__name__)

    shared = []
    if 'xl/sharedStrings.xml' in z.namelist():
        for si in elements('xl/sharedStrings.xml', ('si',)):
            shared.append(''.join(t.text or '' for t in si.iter('{%s}t' % _NS['m'])))
    with part('xl/workbook.xml') as stream:
        wb = ET.parse(stream).getroot()
    with part('xl/_rels/workbook.xml.rels') as stream:
        rels = ET.parse(stream).getroot()
    rid_target = {r.get('Id'): r.get('Target') or '' for r in rels}
    sheets = []
    for sh in wb.find('m:sheets', _NS):
        rid = sh.get('{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id')
        target = rid_target.get(rid, '')
        path = target.lstrip('/') if target.startswith('/xl/') else 'xl/' + target
        if path not in z.namelist():
            continue
        rows = []
        for row in elements(path, ('row',)):
            cells = {}
            for c in row.findall('m:c', _NS):
                t = c.get('t')
                if t == 'inlineStr':
                    val = ''.join(x.text or '' for x in c.iter('{%s}t' % _NS['m']))
                else:
                    v = c.find('m:v', _NS)
                    val = v.text if v is not None and v.text is not None else ''
                    if t == 's' and val != '':
                        try:
                            val = shared[int(val)]
                        except (ValueError, IndexError):
                            val = ''
                if val:
                    cells[_col_index(c.get('r'))] = val
            if cells:
                width = max(cells) + 1
                rows.append([cells.get(i, '') for i in range(width)])
        if rows:
            sheets.append((sh.get('name') or 'Sheet', rows))
        if len(sheets) >= max_sheets:
            break
    if not sheets:
        raise IngestError('This workbook has no rows.')
    return sheets

def _pick_sheet(sheets):
    """The first sheet whose header row exposes a product / model / OS column."""
    for name, rows in sheets:
        for i, row in enumerate(rows[:5]):
            roles, _ = classify_columns(row)
            if any(r in roles for r in ('name', 'model', 'os')):
                return name, rows[i:]
    return sheets[0]


@register('xlsx')
def parse_xlsx(data, agg, dropped):
    name, rows = _pick_sheet(read_xlsx(data))
    headers = rows[0]
    body = (r for i, r in enumerate(rows[1:]) if i < MAX_ROWS and any(c.strip() for c in r))
    return _rows_to_products(body, headers, agg, dropped, 'workbook ("%s")' % name)


# ------------------------------------------------------------------ json --
def _records(doc):
    if isinstance(doc, list) and all(not isinstance(x, (list, dict)) or isinstance(x, dict) for x in doc[:50]):
        return doc
    if isinstance(doc, dict):
        for v in doc.values():
            if isinstance(v, list) and v and isinstance(v[0], dict):
                return v
    raise IngestError('This JSON file is not a list of products (or a report format I recognise).')


@register('json')
def parse_json(data, agg, dropped):
    doc = json.loads(data.decode('utf-8'))
    recs = _records(doc)
    headers, seen = [], set()
    for r in recs[:5000]:
        if isinstance(r, dict):
            for k in r:
                if k not in seen:
                    seen.add(k)
                    headers.append(k)
    rows = ([('' if not isinstance(r, dict) else (r.get(h) if not isinstance(r.get(h), (dict, list)) else '')) for h in headers]
            for i, r in enumerate(recs) if i < MAX_ROWS)
    return _rows_to_products(rows, headers, agg, dropped, 'JSON export')

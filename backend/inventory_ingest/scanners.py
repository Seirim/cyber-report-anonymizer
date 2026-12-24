"""Vulnerability-scanner and network-scanner exports: Tenable Nessus,
Qualys, OpenVAS/Greenbone, Nmap. These files are the richest in sensitive
material — hosts, IPs, MACs, users, findings — and the parsers never keep
any of it: only the CPE strings (product, vendor, version) and OS names."""
import re
import xml.etree.ElementTree as ET
from io import BytesIO

from .core import register
from .sbom import cpe22_to_23, vendor_from_cpe

_CPE_RE = re.compile(r'cpe:/[aho]:[A-Za-z0-9._~%!$&\'()*+,;=:\-]+', re.I)


def _cpe_parts(cpe):
    """(vendor, product, version) from any CPE string, or None."""
    c23 = cpe22_to_23(cpe)
    if not c23:
        return None
    parts = c23.split(':')
    if len(parts) < 6 or parts[4] in ('*', ''):
        return None
    vendor = parts[3] if parts[3] not in ('*', '') else ''
    version = parts[5] if parts[5] not in ('*', '') else ''
    return vendor, parts[4], version


def cpe_name(vendor, product):
    """A readable product name from a CPE: the product part, preceded by the
    vendor when the product name does not already carry it (cpe:/a:apache:
    http_server -> "Apache Http Server"; cpe:/a:nginx:nginx -> "Nginx")."""
    name = product.replace('_', ' ').title() if product else ''
    v = vendor.casefold()
    if v and v not in name.casefold() and not product.casefold().startswith(v[:4]):
        name = vendor.replace('_', ' ').title() + ' ' + name
    return name.strip()


def _add_cpe_text(agg, text):
    """Every CPE inside a blob of scanner text -> products."""
    n = 0
    for cpe in _CPE_RE.findall(text or ''):
        parts = _cpe_parts(cpe)
        if not parts:
            continue
        vendor, product, version = parts
        agg.add(cpe_name(vendor, product), vendor_from_cpe(cpe), version, cpe=cpe22_to_23(cpe))
        n += 1
    return n


def _local(tag):
    """An element's name without its namespace. Tenable's own exports put a default namespace on
    <Report> (xmlns="http://www.nessus.org/nessus"), so to ElementTree every tag under it reads
    "{http://www.nessus.org/nessus}ReportHost" — and an exact-name match finds no host in a real file."""
    return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else tag


def _iter(data, tag):
    """Stream the OUTERMOST <tag> elements out of a possibly huge XML. Only
    those are yielded, fully built, and each is released once the caller
    moves on — an inner element of the same name (OpenVAS keeps its text in a
    <result> inside the <result> record) stays intact for its parent.

    A tag is known by its name without the namespace, and each element is
    handed over with every tag in it made bare, so the parsers read a file
    that declares a namespace exactly as one that declares none."""
    ctx = ET.iterparse(BytesIO(data), events=('start', 'end'))
    root, depth = None, 0
    for ev, el in ctx:
        mine = _local(el.tag) == tag
        if ev == 'start':
            if root is None:
                root = el
            if mine:
                depth += 1
            continue
        if mine:
            depth -= 1
            if depth == 0:
                for part in el.iter():
                    if isinstance(part.tag, str) and part.tag.startswith('{'):
                        part.tag = _local(part.tag)
                yield el
                el.clear()
                if root is not None:
                    root.clear()


def _text(el, tag):
    c = el.find(tag)
    return (c.text or '').strip() if c is not None and c.text else ''


# ----------------------------------------------------------------- nessus --
@register('nessus')
def parse_nessus(data, agg, dropped):
    """.nessus: ReportHost > HostProperties (tags) + ReportItem (findings) whose
    <cpe> children name the installed products."""
    hosts = items = 0
    for host in _iter(data, 'ReportHost'):
        hosts += 1
        props = host.find('HostProperties')
        if props is not None:
            for tag in props.findall('tag'):
                name = (tag.get('name') or '').lower()
                val = tag.text or ''
                if name in ('host-ip', 'host-ip-rus'):
                    dropped['ip_addresses'] += 1
                elif name == 'mac-address':
                    dropped['mac_addresses'] += 1
                elif name in ('netbios-name', 'host-name', 'hostname', 'fqdn', 'dns-name'):
                    dropped['hostnames'] += 1
                elif name in ('operating-system', 'os') and val.strip():
                    agg.add(' '.join(val.split())[:80])
                elif name not in ('operating-system', 'os'):
                    dropped['other'] += 1
        for item in host.findall('ReportItem'):
            items += 1
            dropped['findings'] += 1
            if item.get('port'):
                dropped['ports'] += 1
            blob = ' '.join((c.text or '') for c in item.iter('cpe'))
            out = item.find('plugin_output')
            if out is not None and out.text:
                blob += ' ' + out.text
            for attr in ('cm:', 'cpe'):
                for k, v in item.attrib.items():
                    if k.startswith(attr):
                        blob += ' ' + v
            if not blob.strip():
                continue
            _add_cpe_text(agg, blob)
    if not hosts:
        from .core import IngestError
        raise IngestError('No hosts in this Nessus report.')
    return items


# ----------------------------------------------------------------- qualys --
_VERSION_IN_SIG = re.compile(r'\b(\d+\.\d[\w.]*)')


@register('qualys')
def parse_qualys(data, agg, dropped):
    """Both Qualys layouts. Host List API: HOST > DNS/NETBIOS/OS/USERS +
    SOFTWARE_LIST. Host List Detection API (HOST_LIST_VM_DETECTION_OUTPUT,
    the common one): HOST > OS + DETECTION_LIST/DETECTION/RESULTS - it lists
    vulnerabilities per host, not installed software, so only the OS is a
    product there and the inventory carries a note saying which export gives
    the full list."""
    detect_layout = b'<HOST_LIST_VM_DETECTION_OUTPUT' in data[:4000].upper()
    if detect_layout:
        agg.note = QUALYS_NOTE
    hosts = softwares = 0
    for host in _iter(data, 'HOST'):
        hosts += 1
        if detect_layout:
            for tag, cat in (('ID', 'other'), ('IP', 'ip_addresses'), ('DNS', 'hostnames'), ('NETBIOS', 'hostnames'),
                             ('TRACKING_METHOD', 'other'), ('LAST_SCAN_DATETIME', 'other'), ('LAST_VM_SCANNED_DATE', 'other'),
                             ('LAST_VM_SCANNED_DURATION', 'other')):
                if host.find(tag) is not None:
                    dropped[cat] += 1
            for child in host:
                if child.tag.split('}')[-1] not in ('ID', 'IP', 'DNS', 'NETBIOS', 'TRACKING_METHOD', 'OS',
                                                     'LAST_SCAN_DATETIME', 'LAST_VM_SCANNED_DATE', 'LAST_VM_SCANNED_DURATION',
                                                     'DETECTION_LIST'):
                    dropped['other'] += 1          # comments, asset tags, cloud ids, network ...
            os_name = _text(host, 'OS')
            if os_name:
                agg.add(' '.join(os_name.split())[:80])
            for det in host.findall('./DETECTION_LIST/DETECTION'):
                dropped['findings'] += 1
            continue
        for tag, cat in (('IP', 'ip_addresses'), ('DNS', 'hostnames'), ('NETBIOS', 'hostnames'),
                         ('ID', 'other'), ('TRACKING_METHOD', 'other'), ('EC2_INSTANCE_ID', 'other'),
                         ('CLOUD_PROVIDER', 'other'), ('CLOUD_SERVICE', 'other'), ('ASSET_ID', 'other'),
                         ('QG_HOSTID', 'other'), ('LAST_VM_SCANNED_DATE', 'other'), ('LAST_SCAN_DATETIME', 'other')):
            if host.find(tag) is not None:
                dropped[cat] += 1
        for child in host:
            if child.tag.split('}')[-1] not in ('ID', 'IP', 'DNS', 'NETBIOS', 'OS', 'USERS', 'SOFTWARE_LIST',
                                                 'TRACKING_METHOD', 'EC2_INSTANCE_ID', 'CLOUD_PROVIDER', 'CLOUD_SERVICE',
                                                 'ASSET_ID', 'QG_HOSTID', 'LAST_VM_SCANNED_DATE', 'LAST_SCAN_DATETIME', 'NETWORK'):
                dropped['other'] += 1          # comments, asset tags, cloud ids ...
        for users in host.findall('USERS'):
            dropped['usernames'] += len(list(users))
        for tags in host.findall('ASSET_TAGS'):
            dropped['other'] += len(list(tags))
        for tag in host.findall('NETWORK'):
            dropped['other'] += 1
        os_name = _text(host, 'OS')
        if os_name:
            agg.add(' '.join(os_name.split())[:80])
        for sw in host.findall('./SOFTWARE_LIST/SOFTWARE'):
            softwares += 1
            name = _text(sw, 'PRODUCT')
            vendor = _text(sw, 'VENDOR')
            version = _text(sw, 'VERSION')
            sig = _text(sw, 'SIGNATURE')
            if not version:
                m = _VERSION_IN_SIG.search(sig)
                version = m.group(1) if m else ''
            dropped['findings'] += 1 if sw.find('QID') is not None else 0
            agg.add(name or sig, vendor, version)
    if not hosts:
        from .core import IngestError
        raise IngestError('Not a Qualys host list. Export "Host List Detail" (with software) as XML.')
    return softwares


QUALYS_NOTE = ('This Qualys export lists vulnerabilities per host, so only the operating systems could be '
               'kept. For a product list, export the Host List API with software '
               '(/api/2.0/fo/asset/host/?action=details&with_software=1) as XML.')


# ---------------------------------------------------------------- openvas --
@register('openvas')
def parse_openvas(data, agg, dropped):
    """Greenbone/OpenVAS XML report: each <result> carries the host, the port
    and detection text with the installed product's CPE strings."""
    results = 0
    for res in _iter(data, 'result'):
        results += 1
        dropped['findings'] += 1
        host = _text(res, 'host')
        if host:
            dropped['ip_addresses' if re.match(r'^[\d.:a-f]+$', host) else 'hostnames'] += 1
        if res.find('port') is not None:
            dropped['ports'] += 1
        # only what was DETECTED on the host: the NVT description and its
        # tags list every product a test can apply to, not what is installed
        blob = _text(res, 'result')
        od = res.find('original_detection')
        if od is not None:
            blob += ' ' + ''.join(od.itertext())
        _add_cpe_text(agg, blob)
    if not results:
        from .core import IngestError
        raise IngestError('No results in this OpenVAS/Greenbone report.')
    return results


# ------------------------------------------------------------------- nmap --
@register('nmap')
def parse_nmap(data, agg, dropped):
    """Nmap XML: hosts are dropped; every <service product> is a product."""
    hosts = services = 0
    for host in _iter(data, 'host'):
        hosts += 1
        for addr in host.findall('address'):
            t = addr.get('addrtype')
            dropped['mac_addresses' if t == 'mac' else 'ip_addresses'] += 1
        for hname in host.findall('./hostnames/hostname'):
            dropped['hostnames'] += 1
        for port in host.findall('./ports/port'):
            svc = port.find('service')
            if svc is None:
                continue
            dropped['ports'] += 1
            services += 1
            product = (svc.get('product') or '').strip()
            version = (svc.get('version') or '').strip()
            # without version detection Nmap only guesses a service from the
            # port number ("http" for 80): that is not software inventory
            if not product and not version:
                dropped['other'] += 1
                continue
            name = product or (svc.get('name') or '').strip()
            if not name:
                continue
            agg.add(name, '', version, count=1)
            ostype = (svc.get('ostype') or '').strip()
            if ostype and ostype.lower() not in ('linux', 'windows', 'unix'):
                agg.add(' '.join(ostype.split())[:60])
    if not hosts:
        from .core import IngestError
        raise IngestError('No hosts in this Nmap XML. Run Nmap with -sV (service/version detection) and -oX.')
    return services

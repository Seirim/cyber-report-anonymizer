"""SBOM and package-tool formats: CycloneDX, SPDX, Syft, Grype, Trivy."""
import json
import re

from .core import register

_CPE_RE = re.compile(r'cpe:/[aho]:[^"\'\s<>]+', re.I)
_PURL_NS = re.compile(r'^pkg:[a-z0-9.+-]+/([^/@]+(?:/[^/@]+)*)/[^/@]+', re.I)


def cpe22_to_23(cpe):
    """cpe:/a:vendor:product:version -> cpe:2.3:a:vendor:product:version:*:..."""
    cpe = (cpe or '').strip()
    if not cpe or cpe.lower().startswith('cpe:2.3:'):
        return cpe
    m = re.match(r'^cpe:/([aho]):(.*)$', cpe, re.I)
    if not m:
        return ''
    parts = m.group(2).split(':')[:4]              # vendor, product, version, update
    parts = (parts + ['*'] * 10)[:10]              # ten components follow the part
    return 'cpe:2.3:%s:%s' % (m.group(1).lower(), ':'.join(parts))


def vendor_from_cpe(cpe):
    try:
        parts = cpe22_to_23(cpe).split(':')
        if len(parts) > 4 and parts[3] not in ('*', ''):
            return parts[3].replace('_', ' ').title()
    except (IndexError, AttributeError):
        pass
    return ''


def vendor_from_purl(purl):
    m = _PURL_NS.match(purl or '')
    return m.group(1) if m else ''


def _vendor_of(obj, *keys):
    for k in keys:
        v = obj.get(k)
        if isinstance(v, dict):
            v = v.get('name')
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ''


def _first_cpe(obj):
    for key in ('cpe', 'cpe23'):
        if isinstance(obj.get(key), str):
            yield obj[key]
    for c in obj.get('cpes') or []:
        if isinstance(c, dict):
            yield c.get('cpe23') or c.get('cpe') or ''
        elif isinstance(c, str):
            yield c


def _count_keys(d):
    return sum(1 for _ in d) if isinstance(d, dict) else 0


def _redact(obj):
    """(vendor, cpe, purl) plus how many non-essential fields this component carried."""
    vendor = _vendor_of(obj, 'publisher', 'manufacturer', 'supplier', 'vendor', 'group')
    cpe = next((cpe22_to_23(c) for c in _first_cpe(obj) if c), '')
    purl = obj.get('purl') if isinstance(obj.get('purl'), str) else ''
    if not vendor:
        vendor = vendor_from_cpe(cpe) or vendor_from_purl(purl)
    sensitive = 0
    for k in obj:
        if k in ('name', 'version', 'publisher', 'manufacturer', 'supplier', 'vendor', 'group',
                 'cpe', 'cpe23', 'cpes', 'purl', 'type', 'bom-ref'):
            continue
        sensitive += 1
    return vendor, cpe, purl, sensitive


# ------------------------------------------------------------- cyclonedx --
@register('cyclonedx')
def parse_cyclonedx(data, agg, dropped):
    doc = json.loads(data.decode('utf-8'))
    if doc.get('serialNumber'):
        dropped['serials'] += 1
    meta = doc.get('metadata') or {}
    if meta:
        dropped['other'] += _count_keys(meta)
        for who in ('authors',):
            dropped['usernames'] += len(meta.get(who) or [])
    components = doc.get('components') or []
    for comp in components:
        if not isinstance(comp, dict):
            continue
        if comp.get('serialNumber'):
            dropped['serials'] += 1
        vendor, cpe, purl, sensitive = _redact(comp)
        dropped['other'] += sensitive
        agg.add(comp.get('name'), vendor, comp.get('version'), cpe=cpe, purl=purl)
    return len(components)


# ------------------------------------------------------------------ spdx --
_SUPPLIER = re.compile(r'^(?:Organization|Person|NOASSERTION)\s*:\s*(.*)$', re.I)


@register('spdx')
def parse_spdx(data, agg, dropped):
    doc = json.loads(data.decode('utf-8'))
    creation = doc.get('creationInfo') or {}
    dropped['usernames'] += sum(1 for c in creation.get('creators') or [] if 'Person' in str(c))
    dropped['other'] += _count_keys(creation)
    if doc.get('documentNamespace'):
        dropped['other'] += 1
    packages = doc.get('packages') or []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        name, version = pkg.get('name') or '', pkg.get('versionInfo') or ''
        purl = next((r.get('referenceLocator') for r in pkg.get('externalRefs') or []
                     if isinstance(r, dict) and r.get('referenceType') == 'purl' and r.get('referenceLocator')), '')
        cpe = next((cpe22_to_23(r.get('referenceLocator')) for r in pkg.get('externalRefs') or []
                     if isinstance(r, dict) and r.get('referenceType') in ('cpe23Type', 'cpe22Type') and r.get('referenceLocator')), '')
        if str(name).startswith('pkg:'):
            purl = purl or name
            from urllib.parse import unquote
            tail = unquote(name).rstrip('/').rsplit('/', 1)[-1]
            name, _, ver = tail.partition('@')
            version = version or ver
        m = re.match(r'^(?:Organization|Person|NOASSERTION)\s*:\s*(.*)$', str(pkg.get('supplier') or pkg.get('originator') or ''), re.I)
        vendor = (m.group(1).strip() if m and not str(pkg.get('supplier') or pkg.get('originator') or '').lower().startswith('person') else '')
        # the SPDX example carries "Person: Jane Doe (jane.doe@example.com)": a
        # supplier can be a person - never kept
        vendor = re.sub(r'\s*\(.*?\)\s*', ' ', vendor).strip()
        vendor = vendor or vendor_from_cpe(cpe) or vendor_from_purl(purl)
        for k in pkg:
            if k not in ('name', 'versionInfo', 'supplier', 'originator', 'externalRefs', 'SPDXID'):
                dropped['other'] += 1
        for lf in pkg.get('checksums') or []:
            dropped['other'] += 1
        agg.add(name, vendor, version, cpe=cpe, purl=purl)
    return len(packages)


# ------------------------------------------------------------------ syft --
@register('syft')
def parse_syft(data, agg, dropped):
    doc = json.loads(data.decode('utf-8'))
    dropped['other'] += _count_keys(doc.get('descriptor') or {})
    source = doc.get('source') or {}
    dropped['other'] += _count_keys(source)
    target = source.get('target')
    # a real Syft document has "target": "./" - a string, not an object
    if isinstance(target, str) and target.strip():
        dropped['paths'] += 1
    elif isinstance(target, dict) and (target.get('path') or target.get('imageID') or target.get('name')):
        dropped['paths'] += 1
    artifacts = doc.get('artifacts') or []
    for a in artifacts:
        if not isinstance(a, dict):
            continue
        for loc in a.get('locations') or []:
            dropped['paths'] += 1
        publisher = a.get('publisher')
        vendor = publisher if isinstance(publisher, str) and publisher.strip() else ''
        cpe = next((cpe22_to_23(c) for c in _first_cpe(a) if c), '')
        purl = a.get('purl') or ''
        vendor = vendor or vendor_from_cpe(cpe) or vendor_from_purl(purl)
        for k in a:
            if k not in ('name', 'version', 'type', 'purl', 'cpes', 'publisher', 'id', 'kind', 'language', 'licenses'):
                dropped['other'] += 1
        agg.add(a.get('name'), vendor, a.get('version'), cpe=cpe, purl=purl)
    return len(artifacts)


# ----------------------------------------------------------------- grype --
@register('grype')
def parse_grype(data, agg, dropped):
    doc = json.loads(data.decode('utf-8'))
    source = doc.get('source') or {}
    dropped['other'] += _count_keys(source) + _count_keys(doc.get('descriptor') or {})
    if (source.get('target') or {}).get('path') or (source.get('target') or {}).get('imageID'):
        dropped['paths'] += 1
    matches = doc.get('matches') or []
    seen = set()
    for m in matches:
        art = m.get('artifact') or {}
        if isinstance(art, dict) and art:
            dropped['findings'] += 1 + len(m.get('relatedVulnerabilities') or [])
            cpe = next((cpe22_to_23(c) for c in _first_cpe(art) if c), '')
            purl = art.get('purl') or ''
            vendor = (art.get('publisher') if isinstance(art.get('publisher'), str) else '') or vendor_from_cpe(cpe) or vendor_from_purl(purl)
            key = (str(art.get('name')), str(art.get('version')))
            if key not in seen:
                seen.add(key)
                agg.add(art.get('name'), vendor, art.get('version'), cpe=cpe, purl=purl)
    return len(matches)


# ----------------------------------------------------------------- trivy --
@register('trivy')
def parse_trivy(data, agg, dropped):
    doc = json.loads(data.decode('utf-8'))
    seen = set()
    dropped['other'] += _count_keys(doc.get('Metadata') or {})

    def take(name, version, purl, vendor=''):
        key = (str(name), str(version))
        if key in seen:
            return
        seen.add(key)
        agg.add(name, vendor or vendor_from_purl(purl), version, purl=purl or '')

    for result in doc.get('Results') or []:
        if not isinstance(result, dict):
            continue
        if result.get('Target'):
            dropped['paths'] += 1
        for v in result.get('Vulnerabilities') or []:
            dropped['findings'] += 1
            ident = v.get('PkgIdentifier') or {}
            take(v.get('PkgName'), v.get('InstalledVersion'), ident.get('PURL') if isinstance(ident, dict) else '')
        for p in result.get('Packages') or []:
            if p.get('FilePath'):
                dropped['paths'] += 1
            ident = p.get('Identifier') or {}
            take(p.get('Name'), p.get('Version'), ident.get('PURL') if isinstance(ident, dict) else '')
    return len(seen)

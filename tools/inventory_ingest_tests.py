#!/usr/bin/env python3
"""backend/inventory_ingest — every format, with sensitive data planted in
each fixture, asserting exactly what is KEPT (product, vendor, version,
count) and what is DROPPED. Offline; standard library only."""
import json, sys, zipfile, io
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.inventory_ingest import ingest_bytes, detect_format, IngestError  # noqa: E402

fails = []
def check(name, got, want):
    if got != want:
        fails.append('%s: got %r want %r' % (name, got, want))
    else:
        print('ok  %s' % name)
P = lambda inv: [(p.name, p.version, p.count) for p in inv.products]

# ------------------------------------------------------------------ nessus
NESSUS = b'''<?xml version="1.0"?><NessusClientData_v2><Report name="Acme scan" xmlns:cm="http://www.nessus.org/cm">
<ReportHost name="WS-4401.acme.internal"><HostName>ws-4401.acme.internal</HostName>
<HostProperties><tag name="host-ip">10.1.22.7</tag><tag name="mac-address">00:1a:2b:3c:4d:5e</tag>
<tag name="netbios-name">WS-4401</tag><tag name="operating-system">Microsoft Windows Server 2019 Datacenter</tag></HostProperties>
<ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="104410" pluginName="Apache detection">
<cpe>cpe:/a:apache:http_server:2.4.49</cpe><cve>CVE-2021-41773</cve><plugin_output>Remote hosts: ws-4401.acme.internal (10.1.22.7)\nInstalled: cpe:/a:openbsd:openssh:8.2</plugin_output></ReportItem>
<ReportItem port="80" svc_name="http" protocol="tcp" severity="2" pluginID="1" pluginName="Something"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></ReportItem>
</ReportHost>
<ReportHost name="10.1.22.9"><HostProperties><tag name="host-ip">10.1.22.9</tag><tag name="operating-system">Microsoft Windows Server 2019 Datacenter</tag></HostProperties>
<ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="104410"><cpe>cpe:/a:apache:http_server:2.4.50</cpe></ReportItem></ReportHost>
</Report></NessusClientData_v2>'''
inv = ingest_bytes(NESSUS, 'acme-scan.nessus')
check('nessus: detected', inv.format, 'nessus')
check('nessus: products fold by version (2 hosts, same product)', P(inv),
      [('Apache Http Server', '2.4.49', 2), ('Apache Http Server', '2.4.50', 1), ('Microsoft Windows Server 2019 Datacenter', '', 2), ('Openssh', '8.2', 1)])
check('nessus: hosts, ips, macs, findings and ports all counted as dropped',
      {k: inv.receipt.dropped[k] for k in ('ip_addresses', 'mac_addresses', 'hostnames', 'findings', 'ports')},
      {'ip_addresses': 2, 'mac_addresses': 1, 'hostnames': 1, 'findings': 3, 'ports': 3})
blob = json.dumps([p.__dict__ for p in inv.products])
check('nessus: nothing identifying survives (no host, ip, mac, user, CVE)', any(x in blob for x in ('4401', '10.1.22', '00:1a', 'acme', 'CVE-')), False)
check('nessus: receipt has the hash and size', (len(inv.receipt.file_sha256), inv.receipt.file_bytes), (64, len(NESSUS)))

# (24 December 2026) Tenable's OWN exports put a default namespace on <Report>; the reader matched a tag by its exact
# name, so a real file was refused with "No hosts in this Nessus report." (the shipped sample has no namespace). The
# same report, with and without the namespace, must read the same — and so must a file with a namespace on any root.
NESSUS_NS = NESSUS.replace(b'<Report name="Acme scan" xmlns:cm="http://www.nessus.org/cm">',
                          b'<Report name="Acme scan" xmlns="http://www.nessus.org/nessus" xmlns:cm="http://www.nessus.org/cm">')
assert NESSUS_NS != NESSUS, 'the fixture changed: the namespace was not added'
DROPPED = ('ip_addresses', 'mac_addresses', 'hostnames', 'findings', 'ports')
def read_or_refused(data, name):
    """A report, or its refusal — so one that will not read turns ITS OWN check red instead of ending the file."""
    try:
        return ingest_bytes(data, name)
    except IngestError as exc:
        return exc

def read(data, name):
    r = read_or_refused(data, name)
    return r if hasattr(r, 'format') else ('refused', str(r))

ns = read(NESSUS_NS, 'acme-scan.nessus')
check('nessus with the namespace Tenable writes: read, not refused as having no host', ns.format if hasattr(ns, 'format') else ns, 'nessus')
if not hasattr(ns, 'format'):
    ns = inv
check('nessus with the namespace Tenable writes: the same products as without it', P(ns), P(inv))
check('nessus with the namespace Tenable writes: the same dropped counts — hosts, addresses, MACs, findings and ports are still dropped',
      {k: ns.receipt.dropped[k] for k in DROPPED}, {k: inv.receipt.dropped[k] for k in DROPPED})
check('nessus with the namespace Tenable writes: nothing identifying survives',
      any(x in json.dumps([p.__dict__ for p in ns.products]) for x in ('4401', '10.1.22', '00:1a', 'acme', 'CVE-')), False)
by_name = read(NESSUS_NS, 'export.xml')            # no .nessus in the name: known by what the file holds
check('nessus with the namespace, under another name: still known as a Nessus report, the same products',
      (by_name.format, P(by_name)) if hasattr(by_name, 'format') else by_name, ('nessus', P(inv)))
PREFIXED = (b'<?xml version="1.0"?><n:NessusClientData_v2 xmlns:n="http://www.nessus.org/nessus"><n:Report><n:ReportHost name="h1">'
            b'<n:HostProperties><n:tag name="operating-system">Debian GNU/Linux 11</n:tag></n:HostProperties>'
            b'<n:ReportItem port="443"><n:cpe>cpe:/a:nginx:nginx:1.24.0</n:cpe></n:ReportItem></n:ReportHost></n:Report></n:NessusClientData_v2>')
pre = read(PREFIXED, 'scan.nessus')
check('nessus with every tag prefixed: read the same way, nothing of the host kept',
      (P(pre), json.dumps(P(pre)).count('h1')) if hasattr(pre, 'format') else pre,
      ([('Debian GNU/Linux 11', '', 1), ('Nginx', '1.24.0', 1)], 0))      # an OS name keeps its spelling; a CPE name is made readable
try:
    ingest_bytes(b'<?xml version="1.0"?><NessusClientData_v2><Report xmlns="http://www.nessus.org/nessus"></Report></NessusClientData_v2>', 'scan.nessus'); got_ns = 'no error'
except IngestError as exc:
    got_ns = str(exc)
check('nessus with a namespace and no host: still refused in words', got_ns, 'No hosts in this Nessus report.')

# ------------------------------------------------------------------ qualys
QUALYS = b'''<?xml version="1.0" encoding="UTF-8"?><HOST_LIST_OUTPUT><RESPONSE><DATETIME>2026-11-29T00:00:00Z</DATETIME>
<HOST_LIST><HOST><ID>123456</ID><IP>10.0.0.4</IP><TRACKING_METHOD>IP</TRACKING_METHOD><DNS>app01.corp.example</DNS><NETBIOS>APP01</NETBIOS>
<OS>Windows Server 2022 Datacenter 64 bit Edition</OS>
<USERS><USER><USER_NAME>ACME\\jdoe</USER_NAME></USER></USERS>
<SOFTWARE_LIST count="2"><SOFTWARE><QID>75414</QID><CATEGORY>Misc</CATEGORY><PRODUCT>OpenSSL</PRODUCT><VENDOR>OpenSSL Project</VENDOR><SIGNATURE>OpenSSL 1.1.1k</SIGNATURE></SOFTWARE>
<SOFTWARE><QID>90232</QID><PRODUCT>Apache Tomcat</PRODUCT><VENDOR>Apache Software Foundation</VENDOR><VERSION>9.0.31</VERSION><SIGNATURE>Apache Tomcat 9.0.31</SIGNATURE></SOFTWARE></SOFTWARE_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_OUTPUT>'''
inv = ingest_bytes(QUALYS, 'hosts.xml')
check('qualys: detected', inv.format, 'qualys')
check('qualys: software with vendor, version from the VERSION tag or the signature', P(inv),
      [('Apache Tomcat', '9.0.31', 1), ('OpenSSL', '1.1.1k', 1), ('Windows Server 2022 Datacenter 64 bit Edition', '', 1)])
check('qualys: users, dns, netbios, ip dropped', {k: inv.receipt.dropped[k] for k in ('usernames', 'hostnames', 'ip_addresses')},
      {'usernames': 1, 'hostnames': 2, 'ip_addresses': 1})
check('qualys: user and host never survive', any(x in json.dumps(P(inv)) for x in ('jdoe', 'app01', '10.0.0.4')), False)

# ----------------------------------------------------------------- openvas
OPENVAS = b'''<?xml version="1.0"?><get_results_response status="200" text="OK"><result><name>Apache HTTP Server Version Detection</name>
<host>10.0.3.9</host><port>443/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.100063"><name>x</name><cve>NOCVE</cve></nvt>
<threat>Medium</threat><original_detection><item>cpe:/a:apache:http_server:2.4.57&#13;</item></original_detection>
<result>Remote version :2.4.57&#13;Installed version: 2.4.57&#13;cpe:/o:debian:debian_linux:11&#13;Concluded from the remote web server</result></result>
<result><name>Other</name><host>db01.prod.example</host><port>general/tcp</port><result>PostgreSQL is installed\ncpe:/a:postgresql:postgresql:13.4\n</result></result></get_results_response>'''
inv = ingest_bytes(OPENVAS, 'report.xml')
check('openvas: detected', inv.format, 'openvas')
check('openvas: CPEs in the detection text become products', P(inv),
      [('Apache Http Server', '2.4.57', 1), ('Debian Linux', '11', 1), ('Postgresql', '13.4', 1)])
check('openvas: hosts and findings dropped', (inv.receipt.dropped['ip_addresses'], inv.receipt.dropped['hostnames'], inv.receipt.dropped['findings']), (1, 1, 2))

# -------------------------------------------------------------------- nmap
NMAP = b'''<?xml version="1.0"?><nmaprun scanner="nmap">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><address addr="00:11:22:33:44:55" addrtype="mac"/>
<hostnames><hostname name="web01.acme.internal" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.4.49" ostype="Linux" method="probed" conf="10"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1" method="probed" conf="10"/></port></ports></host>
<host><status state="up"/><address addr="10.0.0.6" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="nginx" product="nginx" version="1.18.0" ostype="Ubuntu Linux" method="probed" conf="10"/></port></ports></host>
</nmaprun>'''
inv = ingest_bytes(NMAP, 'scan.xml')
check('nmap: detected', inv.format, 'nmap')
check('nmap: service products, generic "Linux" not kept, an OS with a flavour kept once', P(inv),
      [('Apache httpd', '2.4.49', 1), ('nginx', '1.18.0', 1), ('OpenSSH', '8.2p1', 1), ('Ubuntu Linux', '', 1)])
check('nmap: ips, macs and hostnames dropped', {k: inv.receipt.dropped[k] for k in ('ip_addresses', 'mac_addresses', 'hostnames', 'ports')},
      {'ip_addresses': 2, 'mac_addresses': 1, 'hostnames': 1, 'ports': 3})

NMAP_NS = NMAP.replace(b'<nmaprun scanner="nmap">', b'<nmaprun scanner="nmap" xmlns="http://www.nessus.org/nmap">')
assert NMAP_NS != NMAP, 'the fixture changed: the namespace was not added'
inv_ns = read(NMAP_NS, 'scan.xml')
check('nmap with a namespace on its root (24 December): the same products and dropped counts as without it',
      (P(inv_ns), {k: inv_ns.receipt.dropped[k] for k in ('ip_addresses', 'mac_addresses', 'hostnames', 'ports')}) if hasattr(inv_ns, 'format') else inv_ns,
      (P(inv), {k: inv.receipt.dropped[k] for k in ('ip_addresses', 'mac_addresses', 'hostnames', 'ports')}))

# --------------------------------------------------------------- cyclonedx
CDX = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
       "metadata": {"timestamp": "2026-11-29T00:00:00Z", "authors": [{"name": "Jane Doe", "email": "jane@acme.example"}],
                    "component": {"name": "acme-internal-billing", "version": "1.0"}},
       "components": [
           {"type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21", "hashes": {"SHA-256": "ab"}, "serialNumber": "urn:uuid:1"},
           {"type": "library", "name": "commons-lang3", "version": "3.12.0", "purl": "pkg:maven/org.apache.commons/commons-lang3@3.12.0"},
           {"type": "application", "name": "nginx", "version": "1.24.0", "publisher": "NGINX Inc", "cpe": "cpe:/a:nginx:nginx:1.24.0"}]}
inv = ingest_bytes(json.dumps(CDX).encode(), 'bom.json')
check('cyclonedx: detected', inv.format, 'cyclonedx')
check('cyclonedx: name/version/vendor', [(p.name, p.vendor, p.version) for p in inv.products],
      [('commons-lang3', 'org.apache.commons', '3.12.0'), ('lodash', '', '4.17.21'), ('nginx', 'NGINX Inc', '1.24.0')])
check('cyclonedx: cpe normalised to 2.3', next(p.cpe for p in inv.products if p.name == 'nginx'), 'cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*')
check('cyclonedx: authors, serials, the root component and other fields dropped',
      (inv.receipt.dropped['usernames'], inv.receipt.dropped['serials'], inv.receipt.dropped['other'] > 0), (1, 2, True))
check('cyclonedx: the internal app name and author never survive', any(x in json.dumps(P(inv)) for x in ('acme', 'Jane', 'billing')), False)

# -------------------------------------------------------------------- spdx
SPDX = {"spdxVersion": "SPDX-2.3", "documentNamespace": "https://acme.example/spdxdocs/billing",
        "creationInfo": {"creators": ["Person: Jane Doe (jane@acme.example)", "Tool: syft-0.98"]},
        "packages": [{"name": "log4j-core", "versionInfo": "2.17.1", "supplier": "Organization: Apache Software Foundation", "SPDXID": "SPDXRef-Package-1", "checksums": [{"algorithm": "SHA256", "checksumValue": "x"}]},
                     {"name": "pkg:npm/lodash@4.17.21", "SPDXID": "SPDXRef-Package-2", "downloadLocation": "NOASSERTION"}]}
inv = ingest_bytes(json.dumps(SPDX).encode(), 'bom.spdx.json')
check('spdx: detected', inv.format, 'spdx')
check('spdx: supplier and purl-in-name handled', [(p.name, p.vendor, p.version) for p in inv.products],
      [('lodash', '', '4.17.21'), ('log4j-core', 'Apache Software Foundation', '2.17.1')])
check('spdx: creator person dropped', inv.receipt.dropped['usernames'], 1)

# -------------------------------------------------------------------- syft
SYFT = {"artifacts": [{"id": "1", "name": "curl", "version": "7.81.0", "type": "package", "purl": "pkg:deb/debian/curl@7.81.0", "locations": [{"path": "/home/jdoe/app/package-lock.json"}]},
                    {"id": "2", "name": "Acme Billing Frontend", "version": "2.3.1", "type": "file", "purl": "pkg:npm/acme-billing-frontend@2.3.1", "publisher": "Acme Corp", "locations": [{"path": "/srv/acme/frontend/package.json"}]}],
        "source": {"type": "directory", "target": {"path": "/srv/acme/frontend"}}, "descriptor": {"name": "syft", "version": "0.98.0"}}
inv = ingest_bytes(json.dumps(SYFT).encode(), 'sbom.json')
check('syft: detected', inv.format, 'syft')
check('syft: paths dropped', inv.receipt.dropped['paths'], 3)
inv2 = ingest_bytes(json.dumps(SYFT).encode(), 'sbom.json', redact_terms=['Acme'])
check('syft: the redact list removes the in-house package (counted)', (P(inv2), inv2.receipt.redacted), ([('curl', '7.81.0', 1)], 1))

# ------------------------------------------------------------------- grype
GRYPE = {"matches": [{"artifact": {"name": "openssl", "version": "1.1.1k", "type": "package", "purl": "pkg:deb/debian/openssl@1.1.1k"},
                      "vulnerability": {"id": "CVE-2022-1292"}, "relatedVulnerabilities": [{"id": "GHSA-1"}]},
                     {"artifact": {"name": "openssl", "version": "1.1.1k", "purl": "pkg:deb/debian/openssl@1.1.1k"}, "vulnerability": {"id": "CVE-2022-2068"}}],
        "source": {"type": "image", "target": {"imageID": "sha256:acme"}, "name": "registry.acme.example/billing:2"}, "descriptor": {"name": "grype"}}
inv = ingest_bytes(json.dumps(GRYPE).encode(), 'grype.json')
check('grype: detected', inv.format, 'grype')
check('grype: one product per package, findings dropped', (P(inv), inv.receipt.dropped['findings']), ([('openssl', '1.1.1k', 1)], 3))
check('grype: image name never survives', 'acme' in json.dumps(P(inv)), False)

# ------------------------------------------------------------------- trivy
TRIVY = {"SchemaVersion": 2, "ArtifactName": "registry.acme.example/billing:2", "Results": [
    {"Target": "usr/lib/x86_64-linux-gnu (debian 11.3)", "Class": "os-pkgs", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2022-1292", "PkgName": "openssl", "InstalledVersion": "1.1.1k", "PkgIdentifier": {"PURL": "pkg:deb/debian/openssl@1.1.1k"}},
        {"VulnerabilityID": "CVE-2022-2068", "PkgName": "openssl", "InstalledVersion": "1.1.1k"}]},
    {"Target": "app/package-lock.json", "Class": "lang-pkgs", "Packages": [{"Name": "lodash", "Version": "4.17.21", "Identifier": {"PURL": "pkg:npm/lodash@4.17.21"}, "FilePath": "app/package-lock.json"}]}]}
inv = ingest_bytes(json.dumps(TRIVY).encode(), 'trivy.json')
check('trivy: detected', inv.format, 'trivy')
check('trivy: vulnerable and listed packages, deduplicated', P(inv), [('lodash', '4.17.21', 1), ('openssl', '1.1.1k', 1)])
check('trivy: findings and paths dropped', (inv.receipt.dropped['findings'], inv.receipt.dropped['paths']), (2, 3))   # 2 targets + 1 file path

# --------------------------------------------------- csv: software inventory
CSV_SW = ("Asset Name,Software,Publisher,Version,Install Count,Username,Serial Number,Location\n"
          "LT-4401,7-Zip,Igor Pavlov,22.01,1,jdoe,SN00931,HQ Room 4\n"
          "WS-5510,7-Zip,Igor Pavlov,22.01,1,asmith,SN11770,HQ Room 4\n"
          "WS-5510,7-Zip,Igor Pavlov,23.00,2,asmith,SN11770,HQ Room 4\n"
          "DB-01,PostgreSQL,PostgreSQL Global Development Group,13.4,1,postgres,SN7,Datacentre\n")
inv = ingest_bytes(CSV_SW.encode(), 'lansweeper.csv')
check('csv software: detected', inv.format, 'csv')
check('csv software: folded with counts', P(inv), [('7-Zip', '22.01', 2), ('7-Zip', '23.00', 2), ('PostgreSQL', '13.4', 1)])
check('csv software: vendor kept', [(p.vendor) for p in inv.products][:1], ['Igor Pavlov'])
check('csv software: assets, users, serials, locations dropped', {k: inv.receipt.dropped[k] for k in ('device_names', 'usernames', 'serials', 'locations')},
      {'device_names': 4, 'usernames': 4, 'serials': 4, 'locations': 4})
check('csv software: nothing identifying survives', any(x in json.dumps(P(inv)) for x in ('LT-', 'jdoe', 'SN0', 'Room')), False)

# ------------------------------------------- csv: device export (Intune-like)
CSV_DEV = ("Device Name,Operating System,OS Version,User Principal Name,Serial Number,MAC Address,Manufacturer,Model\n"
           "LT-4401,Windows 11 Enterprise,23H2,jdoe@acme.example,SN00931,00:1a:2b:3c:4d:5e,Lenovo,ThinkPad T14\n"
           "WS-5510,Windows 11 Enterprise,23H2,asmith@acme.example,SN11770,,Dell,OptiPlex 7090\n"
           "SRV-02,Windows Server 2022 Standard,21H2,,SN9001,,Dell,PowerEdge R650\n")
inv = ingest_bytes(CSV_DEV.encode(), 'intune-devices.csv')
check('device export: the OS (with version) and the model are the products', P(inv),
      [('OptiPlex 7090', '', 1), ('PowerEdge R650', '', 1), ('ThinkPad T14', '', 1), ('Windows 11 Enterprise', '23H2', 2), ('Windows Server 2022 Standard', '21H2', 1)])
check('device export: "Device Name" is a device name, never a product', any(x in json.dumps(P(inv)) for x in ('LT-', 'WS-', 'SRV-')), False)
check('device export: users, serials, macs dropped', (inv.receipt.dropped['usernames'], inv.receipt.dropped['serials'], inv.receipt.dropped['mac_addresses']), (2, 3, 1))

# ---------------------------------------------------- csv: no useful column
try:
    ingest_bytes(b"Hostname,IP Address,Owner\nws-1,10.0.0.1,jdoe\n", 'devices.csv'); got = 'no error'
except IngestError as e: got = 'column found' in str(e) and 'Columns seen' in str(e)
check('csv with no product/model/OS column is refused with the columns seen', got, True)

# ---------------------------------------------------------------- tsv/json
inv = ingest_bytes(b"Software\tVendor\tVersion\nnginx\tNGINX\t1.24.0\nnginx\tNGINX\t1.24.0\n", 'export.tsv')
check('tsv: detected and folded', (inv.format, P(inv)), ('csv', [('nginx', '1.24.0', 2)]))
inv = ingest_bytes(json.dumps([{"name": "curl", "vendor": "Daniel Stenberg", "version": "8.4.0"}, {"name": "curl", "vendor": "Daniel Stenberg", "version": "8.4.0"}]).encode(), 'inv.json')
check('json records: detected and folded', (inv.format, P(inv)), ('json', [('curl', '8.4.0', 2)]))

# -------------------------------------------------------------------- xlsx
def make_xlsx(rows):
    buf = io.BytesIO(); z = zipfile.ZipFile(buf, 'w')
    cols = lambda n: chr(65 + n)
    sheet = ''.join('<row r="%d">%s</row>' % (i + 1, ''.join('<c r="%s%d" t="inlineStr"><is><t>%s</t></is></c>' % (cols(c), i + 1, v) for c, v in enumerate(r))) for i, r in enumerate(rows))
    z.writestr('[Content_Types].xml', '<Types/>')
    z.writestr('xl/workbook.xml', '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Software" sheetId="1" r:id="rId1"/></sheets></workbook>')
    z.writestr('xl/_rels/workbook.xml.rels', '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>')
    z.writestr('xl/worksheets/sheet1.xml', '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>%s</sheetData></worksheet>' % sheet)
    z.close(); return buf.getvalue()
XLSX = make_xlsx([["Computer", "Software", "Version", "Installed By"], ["WS-5510", "Git", "2.43.0", "ACME\\asmith"], ["LT-4401", "Git", "2.43.0", "ACME\\jdoe"]])
inv = ingest_bytes(XLSX, 'inventory.xlsx')
check('xlsx: detected', inv.format, 'xlsx')
check('xlsx: rows read, folded, device names and users dropped', (P(inv), inv.receipt.dropped['device_names'], inv.receipt.dropped['usernames']), ([('Git', '2.43.0', 2)], 2, 2))

# ------------------------------------------------------------ privacy guards
inv = ingest_bytes(b"Software,Version\nDESKTOP-ABC123,1.0\nLOG4J2,2.17.1\n10.0.0.7,1\njane.doe@acme.example,2\n00:1a:2b:3c:4d:5e,3\nC:\\Users\\jdoe\\app.exe,4\nnode.js,20.0.0\n", 'odd.csv')
check('guards: device names, ips, emails, macs and paths are refused as product names; real products stay', P(inv),
      [('LOG4J2', '2.17.1', 1), ('node.js', '20.0.0', 1)])
inv = ingest_bytes(b"Software,Version\nAcme Billing Tool,1.0\nnginx,1.24\n", 'x.csv', redact_terms=['acme corp', 'Acme'])
check('redact list: matching products are removed and counted', (P(inv), inv.receipt.redacted), ([('nginx', '1.24', 1)], 1))

# --------------------------------------------------------------- refusals
for label, data, name in (('empty', b'', 'x.csv'), ('too small', b'hello', 'x.bin'), ('not a list', b'{"a": 1}', 'x.json')):
    try: ingest_bytes(data, name); got = 'no error'
    except IngestError: got = 'refused'
    check('refuses %s input' % label, got, 'refused')


# ------------------------------------------- what REAL vendor files taught (2026-11-30)
print('--- real-file lessons')
try:
    ingest_bytes(b'<?xml version="1.0"?><NessusClientData_v2><Report><ReportHost name="h1"><ReportItem port="443"><cpe>cpe:/a:nginx:nginx:1.24.0</cpe><plugin_output>cut off here', 'scan.nessus'); got = 'no error'
except IngestError as e: got = str(e)
check('a cut-off export is refused in words (a real .nessus on GitHub ends mid-tag)', ('incomplete or malformed' in got, 'Export it again' in got), (True, True))
try:
    ingest_bytes(b'{"bomFormat": "CycloneDX", "components": [{"name": "lodash", "ver', 'bom.json'); got = 'no error'
except IngestError as e: got = str(e)
check('a cut-off JSON report is refused as incomplete', 'not complete valid JSON' in got, True)
from backend.inventory_ingest import to_dict
inv = ingest_bytes(json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
    {"name": "integration/testdata/fixtures/images/centos-7.", "SPDXID": "SPDXRef-DocumentRoot-uuid"},
    {"name": "glibc", "versionInfo": "2.11.1", "supplier": "Person: Jane Doe (jane.doe@example.com)", "SPDXID": "SPDXRef-Package"},
    {"name": "openssl-libs", "versionInfo": "1.0.2k", "supplier": "Organization: CentOS", "SPDXID": "SPDXRef-Package-2"}]}).encode(), 'bom.spdx.json')
check('a package that is really a FILE PATH is dropped (a real Trivy SPDX document)', [p.name for p in inv.products], ['glibc', 'openssl-libs'])
check('a supplier who is a PERSON never survives as a vendor (the SPDX working group example)', [(p.name, p.vendor) for p in inv.products], [('glibc', ''), ('openssl-libs', 'CentOS')])
inv = ingest_bytes(b'<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" method="table" conf="3"/></port></ports></host></nmaprun>', 'scan.xml')
check('Nmap without version detection yields no products (a service guessed from the port is not software)', inv.products, [])
QUALYS_VM = (b'<?xml version="1.0"?><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>6506432</ID><IP>10.10.10.11</IP><TRACKING_METHOD>IP</TRACKING_METHOD>'
             b'<OS><![CDATA[Windows 2008 R2 Enterprise Service Pack 1]]></OS><DNS><![CDATA[2k8r2-u-10-11]]></DNS><NETBIOS><![CDATA[2K8R2-U-10-11]]></NETBIOS>'
             b'<DETECTION_LIST><DETECTION><QID>38170</QID><RESULTS><![CDATA[Certificate #0 CN=2k8r2-u-10-11 does not resolve]]></RESULTS></DETECTION>'
             b'<DETECTION><QID>38601</QID><RESULTS><![CDATA[CIPHER KEY-EXCHANGE]]></RESULTS></DETECTION></DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>')
inv = ingest_bytes(QUALYS_VM, 'qualys.xml')
check('Qualys host-list-detection layout (the common export): detected, OS kept, findings dropped, a note for the user',
      (inv.format, [p.name for p in inv.products], inv.receipt.dropped['findings'], inv.receipt.dropped['hostnames'], 'with_software' in inv.note),
      ('qualys', ['Windows 2008 R2 Enterprise Service Pack 1'], 2, 2, True))
d = to_dict(inv)
check('the note travels in to_dict and nothing identifying is in the output', ('note' in d, '2k8r2' in json.dumps(d), '10.10.10.11' in json.dumps(d)), (True, False, False))

inv = ingest_bytes(json.dumps({"artifacts": [
    {"name": "github.com/spf13/cobra", "version": "1.0.1", "type": "go-module", "purl": "pkg:golang/github.com/spf13/cobra@v1.0.1"},
    {"name": "golang.org/x/crypto", "version": "0.0.0-20200622", "type": "go-module"},
    {"name": "usr/lib/x86_64-linux-gnu/libssl.so", "version": "1.1", "type": "binary"},
    {"name": "integration/testdata/fixtures/images/centos-7.", "version": "", "type": "package"}],
    "descriptor": {"name": "syft"}, "source": {"type": "directory", "target": "./"}}).encode(), "sbom.json")
check('a real Syft document: Go module names (slashes, but a domain first) are products; file paths are not (43 real artifacts were cut to 7 by a too-wide rule)',
      [(p.name, p.version) for p in inv.products], [('github.com/spf13/cobra', '1.0.1'), ('golang.org/x/crypto', '0.0.0-20200622')])
check('a real Syft document: "target": "./" is a string (it crashed the parser)', inv.receipt.dropped['paths'], 1)

# ── a spreadsheet that unpacks beyond the cap is refused before it is read
#    (security scan 2026-12-10, register F-05) ────────────────────────────────
from backend.inventory_ingest import tabular as _tabular

_NS_M = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
def _xlsx_with_shared(shared):
    """A workbook of one cell that points into a shared-strings sheet of any size."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', '<Types/>')
        z.writestr('xl/workbook.xml', '<workbook xmlns="%s" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" sheetId="1" r:id="rId1"/></sheets></workbook>' % _NS_M)
        z.writestr('xl/_rels/workbook.xml.rels', '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr('xl/sharedStrings.xml', shared)
        z.writestr('xl/worksheets/sheet1.xml', '<worksheet xmlns="%s"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>' % _NS_M)
    return buf.getvalue()

cap = getattr(_tabular, 'MAX_MEMBER_BYTES', 64 * 1024 * 1024)
# a sheet that declares more than the cap once unpacked (spaces: tiny zipped)
packed = _xlsx_with_shared(b'<sst>' + b' ' * (cap + 1) + b'</sst>')
try:
    ingest_bytes(packed, 'devices.xlsx'); got = 'parsed'
except IngestError as exc:
    got = str(exc)
check('a spreadsheet member that unpacks beyond the cap is refused before it is read, and says so',
      ('too large' in got, 'zipped' not in got), (True, True))
plain = _xlsx_with_shared(b'<sst><si><t>Product</t></si></sst>')
try:
    ingest_bytes(plain, 'devices.xlsx'); got2 = 'parsed'
except IngestError as exc:
    got2 = str(exc)
check('an ordinary spreadsheet is not refused for its size', 'too large' in got2, False)

# a workbook that cannot be read says so in words, on the path the service
# takes; it is not a crash (a 500) in the service's log
def _read_error(data):
    try:
        ingest_bytes(data, 'devices.xlsx'); return 'read'
    except IngestError as exc:
        return str(exc)
no_rels = io.BytesIO()
with zipfile.ZipFile(no_rels, 'w') as z:
    z.writestr('xl/workbook.xml', '<workbook xmlns="%s" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
               '<sheets><sheet name="S" sheetId="1" r:id="rId1"/></sheets></workbook>' % _NS_M)
    z.writestr('xl/worksheets/sheet1.xml', '<worksheet xmlns="%s"><sheetData/></worksheet>' % _NS_M)
for label, data in (('a workbook without its sheet list', no_rels.getvalue()),
                    ('a file that is not a workbook at all', b'this is not a spreadsheet'),
                    ('a file that ends before the workbook does', b'PK\x03\x04' + b'\0' * 40)):
    try:
        got = _read_error(data)
    except Exception as exc:                       # what the customer's request would have died with
        got = 'CRASH %s' % type(exc).__name__
    check('F-05: %s is refused in words' % label, got.startswith('CRASH'), False)
check('F-05: the workbook without its sheet list is told what is missing', 'missing a part' in _read_error(no_rels.getvalue()), True)

# the sheet is read as a stream, in pieces (one uninterrupted read held the
# processor lock for seconds at a time, in a worker thread too): what comes out
# must not depend on where the pieces fall
_real_piece = _tabular._XML_PIECE
_many = io.BytesIO()
_rows = ''.join('<row r="%d"><c r="A%d" t="s"><v>%d</v></c><c r="B%d" t="inlineStr"><is><t>inline %d</t></is></c>'
                '<c r="C%d"><v>%d.5</v></c><c r="E%d" t="s"><v>%d</v></c></row>'
                % (r + 2, r + 2, r % 3, r + 2, r, r + 2, r, r + 2, (r + 1) % 3) for r in range(60))
with zipfile.ZipFile(_many, 'w') as z:
    z.writestr('xl/workbook.xml', '<workbook xmlns="%s" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" sheetId="1" r:id="rId1"/></sheets></workbook>' % _NS_M)
    z.writestr('xl/_rels/workbook.xml.rels', '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>')
    z.writestr('xl/sharedStrings.xml', '<sst xmlns="%s"><si><t>Product &amp; more</t></si><si><r><t>Second </t></r><r><t>part</t></r></si><si><t>Third</t></si></sst>' % _NS_M)
    z.writestr('xl/worksheets/sheet1.xml', '<worksheet xmlns="%s"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>%s</sheetData></worksheet>' % (_NS_M, _rows))
_whole = _tabular.read_xlsx(_many.getvalue())
check('F-05: a sheet is read in pieces (a stream), not in one uninterrupted read',
      ('XMLPullParser' in __import__('inspect').getsource(_tabular.read_xlsx), len(_whole[0][1])), (True, 61))
for piece in (7, 33, 128, 4096):
    _tabular._XML_PIECE = piece
    try:
        same = _tabular.read_xlsx(_many.getvalue()) == _whole
    finally:
        _tabular._XML_PIECE = _real_piece
    check('F-05: the sheet reads the same in pieces of %d bytes (elements cut anywhere)' % piece, same, True)
check('F-05: what the streamed read returns: shared, rich and inline text, numbers, a gap in the columns',
      (_whole[0][1][0], _whole[0][1][1]), (['Product & more', 'Second part', 'Third'], ['Product & more', 'inline 0', '0.5', '', 'Second part']))

print()
if fails:
    for f in fails: print('FAIL', f)
    sys.exit(1)
print('all checks passed')

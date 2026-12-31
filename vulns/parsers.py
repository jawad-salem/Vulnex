"""Parsers for scanner exports.

Each one takes the file as bytes and returns a list of dicts for
``services.imports``, which checks and trims every value before it is saved.
A file in the wrong format raises ``ImportFormatError``. An empty list means
the scanner really found nothing.
"""
import base64
import binascii
import json
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

# defusedxml refuses external entities and entity-expansion bombs.
import defusedxml.ElementTree as ET
from defusedxml.common import DefusedXmlException

from .models import Finding

HTTP_EXCERPT = 3000


class ImportFormatError(ValueError):
    """The file is not what the chosen tool exports."""


# ─── Shared helpers ──────────────────────────────────────────────────────────

def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    if value is None or value == '':
        return []
    return value if isinstance(value, list) else [value]


def _dicts(value):
    return [item for item in _list(value) if isinstance(item, dict)]


def _load_json(content, tool):
    try:
        return json.loads(content.decode('utf-8-sig', errors='replace'))
    except (json.JSONDecodeError, RecursionError):
        raise ImportFormatError(f'This file is not valid JSON, so it is not a {tool} JSON export.')


def _load_xml(content, tool, *roots):
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, DefusedXmlException):
        raise ImportFormatError(f'This file is not XML that can be read safely, so it is not a {tool} export.')
    if root.tag not in roots:
        raise ImportFormatError(f'This XML file is not a {tool} export.')
    return root


class _TextOnly(HTMLParser):
    BREAKS = {'p', 'br', 'li', 'div', 'tr', 'ul', 'ol', 'h1', 'h2', 'h3', 'pre'}

    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in self.BREAKS:
            self.parts.append('\n- ' if tag == 'li' else '\n')

    def handle_endtag(self, tag):
        if tag == 'p':
            self.parts.append('\n')

    def handle_data(self, data):
        self.parts.append(data)


def _plain(value):
    """Text of the HTML that Burp and ZAP write into their descriptions."""
    value = str(value or '')
    if not re.search(r'</?[a-zA-Z][^>]*>|&\w+;', value):
        return value.strip()
    parser = _TextOnly()
    parser.feed(value)
    parser.close()
    return re.sub(r'\n{3,}', '\n\n', re.sub(r'[ \t]*\n[ \t]*', '\n', ''.join(parser.parts))).strip()


def _location(url):
    """host, port, url and endpoint of a web address, or {} if it is not one."""
    url = str(url or '').strip()
    if not url.lower().startswith(('http://', 'https://')):
        return {}
    try:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme.lower() == 'https' else 80)
    except ValueError:
        return {}
    return {'host': parts.hostname or '', 'port': port, 'url': url, 'endpoint': parts.path}


def bare_host(value):
    """'https://example.com:8443/x' and 'example.com:8443' both as 'example.com'."""
    value = str(value or '').strip()
    if '://' in value:
        return _location(value).get('host') or value
    match = re.fullmatch(r'([^:/\s]+):\d{1,5}', value)
    return match[1] if match else value


def _block(title, text):
    text = str(text or '').strip()
    if not text:
        return ''
    if len(text) > HTTP_EXCERPT:
        text = text[:HTTP_EXCERPT] + '\n[shortened]'
    # Indenting, unlike a fence, cannot be closed by what the server sent.
    return f'{title}:\n\n' + '\n'.join('    ' + line for line in text.splitlines())


def _join(*blocks):
    return '\n\n'.join(block for block in blocks if block)


def _score(value):
    try:
        score = float(value)
    except (TypeError, ValueError):
        return {}
    return {'cvss_score': score} if 0 < score <= 10 else {}


def _cvss_metrics(*vectors):
    """Metrics from the first usable CVSS v3 vector the tool supplied.

    Returns {} when there is none. Metrics are never inferred from a severity
    label: that would put a vector in the report that nobody assessed.
    """
    for vector in vectors:
        try:
            return Finding.parse_cvss_vector(str(vector or ''))
        except ValueError:
            continue
    return {}


_CWE_RE = re.compile(r'CWE[-\s]?(\d+)', re.IGNORECASE)


def _first_cwe(*sources):
    """Scan input strings/lists and return the first ``CWE-NNN`` found, or ''."""
    for source in sources:
        for value in _list(source):
            match = _CWE_RE.search(str(value))
            if match:
                return f'CWE-{int(match.group(1))}'
    return ''


# ─── Nuclei JSON ─────────────────────────────────────────────────────────────

def parse_nuclei_json(content: bytes) -> list[dict]:
    """Nuclei results as a JSON array, or JSONL with one object per line."""
    text = content.decode('utf-8-sig', errors='replace')
    try:
        items = _list(json.loads(text))
    except (json.JSONDecodeError, RecursionError):
        items = []
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                items.append(json.loads(line))
            except (json.JSONDecodeError, RecursionError):
                raise ImportFormatError(f'Line {number} is not valid JSON. The file may be cut off, or not a Nuclei export.')
    if any(not isinstance(item, dict) or not isinstance(item.get('info'), dict) for item in items):
        raise ImportFormatError('This JSON file is not a Nuclei export.')

    findings = []
    for item in items:
        info = item['info']
        classification = _dict(info.get('classification'))
        matched = str(item.get('matched-at') or item.get('matched') or item.get('host') or '')
        name = str(info.get('name') or item.get('template-id') or 'Nuclei result')
        if item.get('matcher-name'):
            # One template can report several different things.
            name = f'{name} ({item["matcher-name"]})'
        severity = str(info.get('severity') or 'info').lower()
        location = _location(matched) or {'host': bare_host(item.get('host') or matched), 'port': item.get('port')}
        extracted = '\n'.join(str(value) for value in _list(item.get('extracted-results')))
        findings.append({
            'title': name,
            'description': str(info.get('description') or '').strip() or f'Matched: {matched}',
            'remediation': info.get('remediation'),
            'references': '\n'.join(str(ref) for ref in [*_list(info.get('reference')), *_list(classification.get('cve-id'))] if ref),
            'cwe_id': _first_cwe(classification.get('cwe-id')),
            'severity': severity if severity in Finding.Severity.values else 'info',
            'proof_of_concept': _join(_block('Request', item.get('request') or item.get('curl-command')),
                                      _block('Response', item.get('response')), _block('Extracted', extracted)),
            **location,
            **_score(classification.get('cvss-score')),
            **_cvss_metrics(classification.get('cvss-metrics')),
        })
    return findings


# ─── Nikto JSON ──────────────────────────────────────────────────────────────

def parse_nikto_json(content: bytes) -> list[dict]:
    hosts = _list(_load_json(content, 'Nikto'))
    if any(not isinstance(host, dict) or 'vulnerabilities' not in host for host in hosts):
        raise ImportFormatError('This JSON file is not a Nikto export.')
    findings = []
    for host in hosts:
        for item in _dicts(host.get('vulnerabilities')):
            message = str(item.get('msg') or item.get('message') or 'No description')
            method = str(item.get('method') or 'GET')
            path = str(item.get('url') or '/')
            osvdb = str(item.get('OSVDB') or '0')
            findings.append({
                'title': f'Nikto: {message[:120]}',
                'description': f'{method} {path}\n\n{message}',
                'host': host.get('host') or host.get('ip'),
                'alt_host': host.get('ip'),
                'port': host.get('port'),
                'endpoint': path,
                'http_method': method,
                'references': '\n'.join(filter(None, [
                    f'OSVDB-{osvdb}' if osvdb != '0' else '', str(item.get('references') or '')])),
                'severity': 'low',
            })
    return findings


# ─── Burp Suite XML ──────────────────────────────────────────────────────────

_BURP_SEVERITY_MAP = {'high': 'high', 'medium': 'medium', 'low': 'low'}


def _text(node, tag, default=''):
    el = node.find(tag)
    return default if el is None or el.text is None else el.text.strip()


def _burp_message(issue, tag):
    el = issue.find(f'requestresponse/{tag}')
    if el is None or not el.text:
        return ''
    if el.get('base64') != 'true':
        return el.text
    try:
        # Only the start is shown, and a response can be megabytes.
        encoded = re.sub(r'\s', '', el.text)[:(HTTP_EXCERPT * 2) // 4 * 4]
        return base64.b64decode(encoded).decode('utf-8', errors='replace')
    except (binascii.Error, ValueError):
        return ''


def parse_burp_xml(content: bytes) -> list[dict]:
    """A Burp Suite issues export (``<issues><issue>…``)."""
    findings = []
    for issue in _load_xml(content, 'Burp Suite issues', 'issues').findall('issue'):
        name = _text(issue, 'name') or 'Burp issue'
        severity = _text(issue, 'severity').lower()
        if severity == 'false positive':
            # Someone already ruled this out in Burp.
            continue
        host_node = issue.find('host')
        host_ip = host_node.get('ip', '') if host_node is not None else ''
        path = _text(issue, 'path') or _text(issue, 'location')
        location = _location(_text(issue, 'host').rstrip('/') + (path if path.startswith('/') else ''))
        parameter = re.search(r'\[([^\]]+) parameter\]', _text(issue, 'location'))
        findings.append({
            'title': name,
            'description': _plain(_text(issue, 'issueDetail') or _text(issue, 'issueBackground')) or name,
            'remediation': _plain(_text(issue, 'remediationDetail') or _text(issue, 'remediationBackground')),
            'references': _plain(_text(issue, 'references')),
            'parameter': parameter.group(1) if parameter else '',
            'severity': _BURP_SEVERITY_MAP.get(severity, 'info'),
            'cwe_id': _first_cwe(_text(issue, 'vulnerabilityClassifications')),
            'proof_of_concept': _join(_block('Request', _burp_message(issue, 'request')),
                                      _block('Response', _burp_message(issue, 'response'))),
            **location,
            'host': location.get('host') or host_ip,
            'alt_host': host_ip,
            'endpoint': path,
        })
    return findings


# ─── Nessus .nessus XML ──────────────────────────────────────────────────────

_NESSUS_LEVELS = {'0': 'info', '1': 'low', '2': 'medium', '3': 'high', '4': 'critical'}


def parse_nessus_xml(content: bytes) -> list[dict]:
    """A Nessus ``.nessus`` v2 scan export, one finding per ReportItem."""
    findings = []
    root = _load_xml(content, 'Nessus', 'NessusClientData_v2')
    for host in root.findall('.//ReportHost'):
        tags = {tag.get('name'): (tag.text or '').strip() for tag in host.findall('.//HostProperties/tag')}
        host_name = tags.get('host-fqdn') or tags.get('host-ip') or host.get('name', '')
        for item in host.findall('ReportItem'):
            name = item.get('pluginName') or 'Nessus finding'
            level = _text(item, 'risk_factor').lower() or _NESSUS_LEVELS.get(item.get('severity', '0'), 'info')
            references = [el.text.strip() for tag in ('see_also', 'cve', 'bid', 'xref')
                          for el in item.findall(tag) if el.text]
            findings.append({
                'title': name,
                'description': _text(item, 'description') or _text(item, 'synopsis') or name,
                'proof_of_concept': _block('Plugin output', _text(item, 'plugin_output')),
                'remediation': _text(item, 'solution'),
                'host': host_name,
                'port': int(item.get('port')) if item.get('port', '').isdecimal() and item.get('port') != '0' else None,
                'references': '\n'.join(references),
                'severity': level if level in Finding.Severity.values else 'info',
                # Nessus writes the bare number, <cwe>327</cwe>.
                'cwe_id': _first_cwe([f'CWE-{(el.text or "").strip()}' for el in item.findall('cwe')]),
                # cvss_base_score is CVSS v2, which must not be shown as v3.
                **_score(_text(item, 'cvss3_base_score')),
                **_cvss_metrics(_text(item, 'cvss3_vector')),
            })
    return findings


# ─── OWASP ZAP JSON ──────────────────────────────────────────────────────────

_ZAP_RISK_MAP = {
    '0': 'info', '1': 'low', '2': 'medium', '3': 'high',
    'informational': 'info', 'low': 'low', 'medium': 'medium', 'high': 'high',
}


def parse_zap_json(content: bytes) -> list[dict]:
    """A ZAP JSON report, one finding per alert and parameter.

    ZAP lists every page an alert was seen on. A missing header on 200 pages is
    one problem to fix, so the pages go into the finding as affected addresses.
    """
    data = _load_json(content, 'OWASP ZAP')
    if not isinstance(data, dict) or 'site' not in data:
        raise ImportFormatError('This JSON file is not an OWASP ZAP report.')
    findings = []
    for site in _dicts(data['site']):
        for alert in _dicts(site.get('alerts')):
            name = str(alert.get('alert') or alert.get('name') or 'ZAP alert')
            risk = alert.get('riskcode')
            if risk is None:
                risk = str(alert.get('riskdesc') or '').split(' ', 1)[0]
            by_parameter = {}
            for instance in _dicts(alert.get('instances')) or [{}]:
                by_parameter.setdefault(str(instance.get('param') or ''), []).append(instance)
            for parameter, instances in by_parameter.items():
                pages = sorted({str(i.get('uri')) for i in instances if i.get('uri')})
                first = min(instances, key=lambda i: str(i.get('uri') or ''))
                location = {'host': site.get('@host') or site.get('host'), 'port': site.get('@port') or site.get('port'),
                            **_location(first.get('uri'))}
                if len({_location(page).get('endpoint') for page in pages}) > 1:
                    # No single endpoint. Leaving it empty also lets the next
                    # scan match this finding when it sees other pages first.
                    location['endpoint'] = ''
                findings.append({
                    'title': name,
                    'description': _plain(alert.get('desc') or alert.get('description')) or name,
                    'remediation': _plain(alert.get('solution')),
                    'references': _plain(alert.get('reference')),
                    'parameter': parameter,
                    'http_method': first.get('method'),
                    'affected_hosts': '\n'.join(pages) if len(pages) > 1 else '',
                    'proof_of_concept': _join(_block('Attack', first.get('attack')), _block('Evidence', first.get('evidence'))),
                    'severity': _ZAP_RISK_MAP.get(str(risk).strip().lower(), 'info'),
                    'cwe_id': _first_cwe(f'CWE-{alert.get("cweid")}'),
                    **location,
                })
    return findings


# ─── Semgrep JSON (SAST) ─────────────────────────────────────────────────────

_SEMGREP_SEVERITY_MAP = {
    'critical': 'critical', 'high': 'high', 'medium': 'medium', 'low': 'low',
    'error': 'high', 'warning': 'medium',
}


def _source_location(path, start, end):
    if not path:
        return ''
    if not start:
        return str(path)
    return f'{path}:{start}-{end}' if end and end != start else f'{path}:{start}'


def parse_semgrep_json(content: bytes) -> list[dict]:
    """A Semgrep ``--json`` report."""
    data = _load_json(content, 'Semgrep')
    if not isinstance(data, dict) or not isinstance(data.get('results'), list):
        raise ImportFormatError('This JSON file is not a Semgrep export.')
    findings = []
    for result in _dicts(data['results']):
        check_id = str(result.get('check_id') or 'semgrep')
        extra = _dict(result.get('extra'))
        metadata = _dict(extra.get('metadata'))
        location = _source_location(result.get('path'), _dict(result.get('start')).get('line'),
                                    _dict(result.get('end')).get('line'))
        findings.append({
            'title': check_id.rsplit('.', 1)[-1],
            'description': _join(str(extra.get('message') or check_id), f'Location: {location}' if location else '',
                                 _block('Code', extra.get('lines'))),
            'remediation': extra.get('fix'),
            'endpoint': location,
            'references': '\n'.join(str(ref) for key in ('references', 'owasp') for ref in _list(metadata.get(key))),
            'severity': _SEMGREP_SEVERITY_MAP.get(str(extra.get('severity')).strip().lower(), 'info'),
            'cwe_id': _first_cwe(metadata.get('cwe'), metadata.get('cwe_id')),
        })
    return findings


# ─── SARIF ───────────────────────────────────────────────────────────────────

_SARIF_LEVELS = {'error': 'high', 'warning': 'medium', 'note': 'low', 'none': 'info'}


def _sarif_severity(result, rule):
    """GitHub's security-severity number if the tool gives one, else the level."""
    for source in (result, rule):
        try:
            score = float(_dict(source.get('properties')).get('security-severity'))
        except (TypeError, ValueError):
            continue
        for floor, severity in ((9, 'critical'), (7, 'high'), (4, 'medium'), (0.1, 'low')):
            if score >= floor:
                return severity
        return 'info'
    level = result.get('level') or _dict(rule.get('defaultConfiguration')).get('level') or 'warning'
    return _SARIF_LEVELS.get(level, 'info')


def _sarif_text(value):
    value = _dict(value)
    return str(value.get('text') or value.get('markdown') or '')


def parse_sarif(content: bytes) -> list[dict]:
    """SARIF 2.1, the format CodeQL, Trivy, Checkov, Gitleaks and others share."""
    data = _load_json(content, 'SARIF')
    if not isinstance(data, dict) or not isinstance(data.get('runs'), list):
        raise ImportFormatError('This JSON file is not a SARIF report.')
    findings = []
    for run in _dicts(data['runs']):
        driver = _dict(_dict(run.get('tool')).get('driver'))
        tool = str(driver.get('name') or 'SARIF')
        rules = _dicts(driver.get('rules'))
        by_id = {str(rule.get('id')): rule for rule in rules}
        for result in _dicts(run.get('results')):
            if result.get('suppressions') or result.get('kind', 'fail') != 'fail' or result.get('baselineState') == 'absent':
                continue
            index = result.get('ruleIndex')
            rule = by_id.get(str(result.get('ruleId')))
            if rule is None:
                rule = rules[index] if isinstance(index, int) and 0 <= index < len(rules) else {}
            properties = _dict(rule.get('properties'))
            physical = _dict((_dicts(result.get('locations')) or [{}])[0].get('physicalLocation'))
            uri = str(_dict(physical.get('artifactLocation')).get('uri') or '')
            region = _dict(physical.get('region'))
            place = _location(uri) or {'endpoint': _source_location(uri, region.get('startLine'), region.get('endLine'))}
            message = _sarif_text(result.get('message'))
            rule_id = str(result.get('ruleId') or rule.get('id') or '')
            findings.append({
                'title': _sarif_text(rule.get('shortDescription')) or rule.get('name') or rule_id or message or f'{tool} result',
                'description': _join(message or _sarif_text(rule.get('fullDescription')), f'Rule: {rule_id}' if rule_id else '',
                                     f'Location: {place["endpoint"]}' if place.get('endpoint') else '',
                                     _block('Code', _sarif_text(region.get('snippet')))),
                'remediation': _sarif_text(rule.get('help')),
                'references': rule.get('helpUri'),
                'severity': _sarif_severity(result, rule),
                'cwe_id': _first_cwe(properties.get('tags'), properties.get('cwe'), rule_id),
                'tool_source': tool,
                **place,
            })
    return findings

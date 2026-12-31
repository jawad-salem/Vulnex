"""Import findings from scanner exports and CSV files.

``import_findings`` is the whole path: parse, clean, compare with what the
engagement already has, save. The browser adds a preview in between.
"""
import csv
import io
import re

from django.db import transaction

from engagements.models import ActivityLog, Engagement

from ..models import Finding
from ..parsers import (
    ImportFormatError,
    bare_host,
    parse_burp_xml,
    parse_nessus_xml,
    parse_nikto_json,
    parse_nuclei_json,
    parse_sarif,
    parse_semgrep_json,
    parse_zap_json,
)

# Key, name shown in the upload form, parser.
TOOLS = (
    ('nuclei', 'Nuclei JSON', parse_nuclei_json),
    ('nikto', 'Nikto JSON', parse_nikto_json),
    ('burp', 'Burp Suite XML (issues export)', parse_burp_xml),
    ('nessus', 'Nessus XML (.nessus v2)', parse_nessus_xml),
    ('zap', 'OWASP ZAP JSON', parse_zap_json),
    ('semgrep', 'Semgrep JSON (SAST)', parse_semgrep_json),
    ('sarif', 'SARIF (CodeQL, Trivy, Checkov and others)', parse_sarif),
)
PARSERS = {key: parser for key, _, parser in TOOLS}
TOOL_CHOICES = [(key, label) for key, label, _ in TOOLS]
TOOL_NAMES = {'nuclei': 'Nuclei', 'nikto': 'Nikto', 'burp': 'Burp Suite', 'nessus': 'Nessus',
              'zap': 'OWASP ZAP', 'semgrep': 'Semgrep', 'sarif': 'SARIF', 'csv': 'CSV'}

# Upper bound on entries the interactive preview will hold in the session.
IMPORT_PREVIEW_LIMIT = 1000

# Columns the CSV importer accepts. Subset of the export columns — derived/audit
# columns (created_at, due_date, sla_status) are dropped
# even if present so we don't tempt operators into setting them by hand.
CSV_IMPORT_COLUMNS = {
    'title', 'severity', 'cvss_score', 'status', 'host', 'port', 'url',
    'endpoint', 'http_method', 'parameter', 'description',
    'proof_of_concept', 'remediation', 'cwe_id', 'tool_source',
    'affected_hosts', 'references', 'cvss_vector_string',
}
CSV_IMPORT_REQUIRED = {'title', 'severity'}
CSV_IMPORT_DROPPED = {'created_at', 'due_date', 'sla_status'}


IMPORT_FIELDS = CSV_IMPORT_COLUMNS - {'cvss_vector_string'} | {
    'attack_vector', 'attack_complexity', 'privileges_required', 'user_interaction', 'scope',
    'confidentiality_impact', 'integrity_impact', 'availability_impact',
}
MAX_TEXT = 50_000


def clean_item(item):
    """Make one parsed row safe to save.

    ``objects.create`` skips form validation, so an over-long title or port
    99999 would otherwise stop the import on PostgreSQL halfway through.
    """
    clean = {}
    for name in IMPORT_FIELDS & item.keys():
        value = item[name]
        field = Finding._meta.get_field(name)
        if name == 'port':
            try:
                port = int(value)
            except (TypeError, ValueError):
                continue
            if 1 <= port <= 65535:
                clean[name] = port
        elif name == 'cvss_score':
            if value is not None:
                clean[name] = float(value)
        else:
            text = str(value if value is not None else '').replace('\x00', '').strip()
            if field.max_length:
                text = re.sub(r'\s+', ' ', text)
                if name == 'http_method':
                    text = text.upper()
                if field.choices and text not in dict(field.choices):
                    continue
                if name == 'url' and (len(text) > field.max_length or not re.match(r'https?://', text, re.I)):
                    # Half a link is worse than none. The endpoint keeps the path.
                    continue
                text = text[:field.max_length]
            clean[name] = text[:MAX_TEXT]
    clean['title'] = clean.get('title') or 'Untitled finding'
    # Session storage round-trips this between the preview and the import.
    if item.get('alt_host'):
        clean['alt_host'] = str(item['alt_host'])[:300]
    return clean


def _dedup_key(item, host):
    return item['title'], bare_host(host), item.get('port'), item.get('endpoint', ''), item.get('parameter', '')


def classify_import(engagement, findings_data):
    """Split rows into (new, duplicate) by title, host, port, endpoint and
    parameter. Returns plain dicts, which survive session storage.
    """
    names = ('title', 'host', 'port', 'endpoint', 'parameter')
    known = {_dedup_key(row, row['host']) for row in engagement.findings.values(*names)}
    new_items, dup_items = [], []
    for raw in findings_data:
        item = clean_item(raw)
        keys = {_dedup_key(item, host) for host in (item.get('host', ''), item.get('alt_host')) if host is not None}
        if keys & known:
            dup_items.append(item)
        else:
            known |= keys
            new_items.append(item)
    return new_items, dup_items


@transaction.atomic
def commit_import(engagement, user, tool, items):
    """Save rows and return ``(created, skipped)``.

    All or nothing. Rows are compared again here because someone else may have
    imported the same file while this preview was open.
    """
    Engagement.objects.select_for_update().get(pk=engagement.pk)
    new_items, duplicates = classify_import(engagement, items)
    created = []
    for item in new_items:
        item.pop('alt_host', None)
        # Without CVSS metrics, keep the rating the source gave.
        created.append(Finding.objects.create(
            engagement=engagement, found_by=user, severity_basis=Finding.SeverityBasis.DECLARED,
            **{'tool_source': TOOL_NAMES.get(tool, tool), **item},
        ))
    ActivityLog.objects.create(
        engagement=engagement, user=user,
        action=f'Imported {len(created)} findings from {TOOL_NAMES.get(tool, tool)}',
    )
    return created, len(duplicates)


def parse_upload(tool, content):
    """Return ``(rows, row_errors)`` or raise ImportFormatError."""
    if tool == 'csv':
        rows, row_errors, header_errors = parse_csv_findings(content)
        if header_errors:
            raise ImportFormatError(' '.join(header_errors))
        return rows, row_errors
    return PARSERS[tool](content), []


def parse_csv_findings(content):
    """Parse a CSV upload into ``(rows, row_errors, header_errors)``.

    ``rows`` are dicts ready for ``classify_import`` / ``commit_import``.
    ``row_errors`` is a list of ``{'row': N, 'error': str}`` for rows that
    failed validation (skipped from the import). ``header_errors`` is a list
    of fatal header-level errors that abort the import entirely.
    """
    try:
        text = content.decode('utf-8-sig')  # tolerate BOM from Excel exports
    except UnicodeDecodeError:
        return [], [], ['CSV must be UTF-8 encoded.']

    # StringIO, not splitlines(): a quoted description may span lines.
    reader = csv.DictReader(io.StringIO(text.replace('\x00', ''), newline=''), restval='')
    try:
        return _read_csv(reader)
    except csv.Error as exc:
        return [], [], [f'Line {reader.line_num} cannot be read: {exc}.']


def _read_csv(reader):
    valid_severities = {s for s, _ in Finding.Severity.choices}
    valid_statuses = {s for s, _ in Finding.Status.choices}
    header_errors = []
    if reader.fieldnames is None:
        return [], [], ['CSV is empty or has no header row.']

    headers = {h.strip() for h in reader.fieldnames if h}
    missing_required = CSV_IMPORT_REQUIRED - headers
    if missing_required:
        header_errors.append(
            f'Missing required column(s): {", ".join(sorted(missing_required))}.'
        )
    unknown = headers - CSV_IMPORT_COLUMNS - CSV_IMPORT_DROPPED
    if unknown:
        header_errors.append(
            f'Unknown column(s): {", ".join(sorted(unknown))}. '
            f'Allowed: {", ".join(sorted(CSV_IMPORT_COLUMNS))}.'
        )
    if header_errors:
        return [], [], header_errors

    rows = []
    row_errors = []
    for raw in reader:
        idx = reader.line_num  # where the row ends in the file
        row = {
            (k.strip() if k else ''): (v.strip() if isinstance(v, str) else v)
            for k, v in raw.items()
            if k and k.strip() in CSV_IMPORT_COLUMNS
        }
        title = row.get('title', '')
        severity = row.get('severity', '').lower()
        if not title:
            row_errors.append({'row': idx, 'error': 'title is required'})
            continue
        if severity not in valid_severities:
            row_errors.append({
                'row': idx,
                'error': f'severity "{row.get("severity", "")}" is invalid '
                         f'(allowed: {", ".join(sorted(valid_severities))})',
            })
            continue
        row['severity'] = severity

        status = (row.get('status') or '').lower()
        if status:
            if status not in valid_statuses:
                row_errors.append({
                    'row': idx,
                    'error': f'status "{row.get("status", "")}" is invalid '
                             f'(allowed: {", ".join(sorted(valid_statuses))})',
                })
                continue
            row['status'] = status
        else:
            row.pop('status', None)

        port_str = row.get('port', '')
        if port_str:
            try:
                row['port'] = int(port_str)
                if not 1 <= row['port'] <= 65535:
                    raise ValueError
            except ValueError:
                row_errors.append({'row': idx, 'error': f'port "{port_str}" is not a number from 1 to 65535'})
                continue
        else:
            row.pop('port', None)

        cvss_str = row.get('cvss_score', '')
        if cvss_str:
            try:
                row['cvss_score'] = float(cvss_str)
                if not 0 <= row['cvss_score'] <= 10:
                    raise ValueError
            except ValueError:
                row_errors.append({'row': idx, 'error': f'cvss_score "{cvss_str}" is not a number from 0 to 10'})
                continue
        else:
            row.pop('cvss_score', None)

        vector = row.pop('cvss_vector_string', '')
        if vector:
            try:
                row.update(Finding.parse_cvss_vector(vector))
            except ValueError as exc:
                row_errors.append({'row': idx, 'error': f'cvss_vector_string: {exc}'})
                continue

        problem = _lost_in_cleaning(row)
        if problem:
            row_errors.append({'row': idx, 'error': problem})
            continue
        rows.append(row)

    return rows, row_errors, []


def _lost_in_cleaning(row):
    """A CSV is written by hand, so say what is wrong instead of trimming it."""
    clean = clean_item(row)
    for name, value in row.items():
        if not isinstance(value, str) or not value:
            continue
        if name not in clean:
            hint = 'must start with http:// or https:// and be at most 2000 characters' if name == 'url' else 'is not a known value'
            return f'{name} "{value[:60]}" {hint}'
        limit = Finding._meta.get_field(name).max_length or MAX_TEXT
        if len(value) > limit:
            return f'{name} is longer than {limit} characters'
    return ''

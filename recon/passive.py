"""Passive recon: ask public services what they already know about a domain.

Nothing here contacts the target, not even a DNS lookup. The services asked do
learn the domain name, so the page that starts this scan lists them.

What comes back is a report from someone else, often an old one. Names stay
unchecked until an active scan resolves them, and reported ports are kept apart
from ports Vulnex saw itself.
"""
import json
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http.client import HTTPException
from ipaddress import ip_address
from typing import Callable
from urllib.parse import quote, urlencode, urlsplit

from django.conf import settings

from .scope import ScopeViolation, hostname

TIMEOUT = 25
MAX_BYTES = 20 * 1024 * 1024
MAX_NAMES = 2000
MAX_ADDRESSES = 100
MAX_URLS = 200
ARCHIVE_ROWS = 20000
# Archived addresses worth opening by hand: backups, dumps, keys, config, repositories.
INTERESTING_URL = re.compile(
    r'(/\.(git|svn|env|aws|ssh|htpasswd|DS_Store)(/|$|\.))'
    r'|(\.(sql|bak|old|orig|swp|zip|rar|7z|tgz|gz|tar|log|conf|config|cfg|ini|ya?ml|pem|key|p12|pfx|jks|kdbx|sqlite3?|db|env)$)'
    r'|(/(phpinfo|phpmyadmin|adminer|swagger|openapi|api-docs|graphql|actuator|jenkins|server-status)([/.]|$))', re.I)


class SourceError(Exception):
    """A source could not answer. The message is shown to the user."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would hand the API key to whatever host it points at."""

    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _fetch(url, headers=None):
    """Read one address. Errors never contain it, because some hold an API key."""
    deadline = time.monotonic() + TIMEOUT
    request = urllib.request.Request(url, headers={'User-Agent': 'Vulnex', 'Accept': '*/*', **(headers or {})})
    try:
        with _opener.open(request, timeout=TIMEOUT) as response:
            body = b''
            while chunk := response.read1(65536):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise SourceError('The answer was too large to read.')
                if time.monotonic() > deadline:
                    raise SourceError('The service was too slow.')
            return body
    except urllib.error.HTTPError as exc:
        exc.close()
        message = {
            401: 'The service refused the request. Check the API key.',
            403: 'The service refused the request. Check the API key and what its plan allows.',
            429: 'The request limit was reached. Try again later or use an API key.',
        }.get(exc.code, f'The service answered with error {exc.code}.')
        raise SourceError(message, exc.code) from None
    except (OSError, HTTPException):
        raise SourceError('The service did not answer.') from None


def _json(url, headers=None):
    try:
        return json.loads(_fetch(url, headers))
    except (ValueError, RecursionError):
        raise SourceError('The service sent an answer that could not be read.') from None


# Each source yields {'name', 'ip', 'seen', 'url'}, with only 'name' required.
# What it yielded before an error is kept.

def _crtsh(domain, key):
    url = 'https://crt.sh/?' + urlencode({'q': f'%.{domain}', 'output': 'json', 'deduplicate': 'Y'})
    try:
        rows = _json(url)
    except SourceError as exc:
        if exc.status not in (502, 503, 504):
            raise
        # It is often busy for a moment.
        time.sleep(2)
        rows = _json(url)
    for row in rows:
        for name in [*str(row.get('name_value') or '').split('\n'), row.get('common_name')]:
            yield {'name': name}


def _certspotter(domain, key):
    after = ''
    for _ in range(5):
        query = {'domain': domain, 'include_subdomains': 'true', 'expand': 'dns_names'}
        if after:
            query['after'] = after
        rows = _json('https://api.certspotter.com/v1/issuances?' + urlencode(query),
                     {'Authorization': f'Bearer {key}'} if key else None)
        if not rows:
            return
        for row in rows:
            for name in row.get('dns_names') or []:
                yield {'name': name}
        after = rows[-1]['id']


def _dnsdumpster(domain, key):
    data = _json(f'https://api.dnsdumpster.com/domain/{domain}', {'X-API-Key': key})
    if data.get('error'):
        raise SourceError('The service refused the request. Check the API key.')
    for kind in ('a', 'cname', 'mx', 'ns'):
        for row in data.get(kind) or []:
            addresses = [item.get('ip') for item in row.get('ips') or []] or [None]
            for address in addresses:
                yield {'name': row.get('host'), 'ip': address}


def _hackertarget(domain, key):
    query = {'q': domain, **({'apikey': key} if key else {})}
    text = _fetch('https://api.hackertarget.com/hostsearch/?' + urlencode(query)).decode('utf-8', 'replace').strip()
    if 'api count exceeded' in text.lower():
        raise SourceError('The request limit was reached. Try again later or use an API key.')
    if text and ',' not in text.splitlines()[0] and not text.lower().startswith('no '):
        raise SourceError('The service sent an answer that could not be read.')
    for line in text.splitlines():
        name, comma, address = line.partition(',')
        if comma:
            yield {'name': name, 'ip': address.strip()}


def _otx(domain, key):
    data = _json(f'https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns', {'X-OTX-API-KEY': key})
    if data.get('error'):
        raise SourceError('The service refused the request. Check the API key.')
    for row in data.get('passive_dns') or []:
        is_address = row.get('record_type') in ('A', None)
        yield {'name': row.get('hostname'), 'ip': row.get('address') if is_address else None,
               'seen': str(row.get('last') or '')[:10]}


def _securitytrails(domain, key):
    data = _json(f'https://api.securitytrails.com/v1/domain/{domain}/subdomains?children_only=false', {'APIKEY': key})
    for label in data.get('subdomains') or []:
        yield {'name': f'{label}.{domain}'}


def _shodan(domain, key):
    for page in range(1, 4):
        data = _json(f'https://api.shodan.io/dns/domain/{domain}?' + urlencode({'key': key, 'page': page}))
        for row in data.get('data') or []:
            label = row.get('subdomain')
            yield {'name': f'{label}.{domain}' if label else domain,
                   'ip': row.get('value') if row.get('type') == 'A' else None, 'seen': str(row.get('last_seen') or '')[:10]}
        for label in data.get('subdomains') or []:
            yield {'name': f'{label}.{domain}'}
        if not data.get('more'):
            return


def _urlscan(domain, key):
    data = _json('https://urlscan.io/api/v1/search/?' + urlencode({'q': f'domain:{domain}', 'size': 100}),
                 {'api-key': key} if key else None)
    for row in data.get('results') or []:
        page, task = row.get('page') or {}, row.get('task') or {}
        yield {'name': page.get('domain'), 'ip': page.get('ip'), 'seen': str(task.get('time') or '')[:10]}
        yield {'name': task.get('domain')}


def _virustotal(domain, key):
    cursor = ''
    # The free plan allows four requests a minute.
    for _ in range(4):
        query = {'limit': 40, **({'cursor': cursor} if cursor else {})}
        data = _json(f'https://www.virustotal.com/api/v3/domains/{domain}/subdomains?' + urlencode(query), {'x-apikey': key})
        for row in data.get('data') or []:
            yield {'name': row.get('id')}
        cursor = (data.get('meta') or {}).get('cursor')
        if not cursor:
            return


def _wayback(domain, key):
    query = {'url': domain, 'matchType': 'domain', 'fl': 'original', 'collapse': 'urlkey', 'limit': ARCHIVE_ROWS}
    lines = _fetch('https://web.archive.org/cdx/search/cdx?' + urlencode(query)).decode('utf-8', 'replace').splitlines()
    for line in lines:
        try:
            parts = urlsplit(line.strip())
            name = parts.hostname
        except ValueError:
            continue
        if not name:
            continue
        record = {'name': name}
        if INTERESTING_URL.search(parts.path):
            # Query strings can hold session tokens and personal data, so they are dropped.
            record['url'] = f'{parts.scheme}://{name}{parts.path}'[:1000]
        yield record
    if len(lines) >= ARCHIVE_ROWS:
        raise SourceError(f'Only the first {ARCHIVE_ROWS} archived pages were read.')


@dataclass(frozen=True)
class Source:
    name: str
    run: Callable
    needs_key: bool = False
    empty_on_404: bool = False


SOURCES = {
    'crtsh': Source('crt.sh', _crtsh),
    'certspotter': Source('Cert Spotter', _certspotter),
    'hackertarget': Source('HackerTarget', _hackertarget),
    'urlscan': Source('urlscan.io', _urlscan),
    'wayback': Source('Wayback Machine', _wayback),
    'dnsdumpster': Source('DNSDumpster', _dnsdumpster, needs_key=True),
    'otx': Source('AlienVault OTX', _otx, needs_key=True),
    'securitytrails': Source('SecurityTrails', _securitytrails, needs_key=True, empty_on_404=True),
    'shodan': Source('Shodan', _shodan, needs_key=True, empty_on_404=True),
    'virustotal': Source('VirusTotal', _virustotal, needs_key=True, empty_on_404=True),
}
INTERNETDB = 'internetdb'
INTERNETDB_NAME = 'Shodan InternetDB'


def _key(source_id):
    return settings.PASSIVE_API_KEYS.get(source_id, '')


def source_overview():
    """Which services a scan would ask, and which wait for a key."""
    off = settings.PASSIVE_DISABLED_SOURCES
    enabled = {key: source for key, source in SOURCES.items() if key not in off}
    used = [source.name for key, source in enabled.items() if _key(key) or not source.needs_key]
    if INTERNETDB not in off:
        used.append(INTERNETDB_NAME)
    return {'used': used, 'waiting': [source.name for key, source in enabled.items() if source.needs_key and not _key(key)]}


def _ask(source_id, domain):
    """Returns (records, status row)."""
    source, key = SOURCES[source_id], _key(source_id)
    status = {'type': 'SOURCE', 'value': source.name, 'status': 'ok', 'count': 0, 'detail': ''}
    if source.needs_key and not key:
        return [], {**status, 'status': 'skipped', 'detail': 'Needs an API key.'}
    records = []
    try:
        for record in source.run(quote(domain, safe='.'), key):
            records.append(record)
    except SourceError as exc:
        if not (exc.status == 404 and source.empty_on_404):
            status.update(status='failed', detail=str(exc))
    except (AttributeError, KeyError, TypeError, IndexError):
        # The service changed its format. The other sources still count.
        status.update(status='failed', detail='The service sent an answer in an unknown format.')
    return records, status


def _clean_name(value, domain):
    """A hostname at or below the domain, or None. Sources return a lot of noise."""
    if not isinstance(value, str):
        return None
    value = value.strip().lower().rstrip('.').removeprefix('*.')
    if value != domain and not value.endswith('.' + domain):
        return None
    try:
        return hostname(value)
    except ScopeViolation:
        return None


def _public_address(value, name, policy):
    try:
        address = ip_address(str(value).strip())
    except ValueError:
        return None
    if address.version != 4 or not address.is_global or address.is_multicast:
        return None
    if policy:
        try:
            policy.check_address(name, str(address))
        except ScopeViolation:
            return None
    return str(address)


def _internetdb(addresses):
    """What Shodan last saw on each address. Returns ({ip: report}, status row)."""
    status = {'type': 'SOURCE', 'value': INTERNETDB_NAME, 'status': 'ok', 'count': 0, 'detail': ''}
    asked, reports, errors = addresses[:MAX_ADDRESSES], {}, []

    def look_up(address):
        if any(error.status == 429 for error in errors):
            return
        try:
            data = _json(f'https://internetdb.shodan.io/{address}')
            reports[address] = {
                'ports': sorted({port for port in data.get('ports') or [] if isinstance(port, int)})[:200],
                'cves': sorted({str(cve)[:30] for cve in data.get('vulns') or []})[:100],
                'software': [str(cpe)[:200] for cpe in data.get('cpes') or []][:30],
                'names': [str(name)[:253] for name in data.get('hostnames') or []][:30],
                'tags': [str(tag)[:40] for tag in data.get('tags') or []][:20],
            }
        except SourceError as exc:
            if exc.status != 404:
                errors.append(exc)
        except (AttributeError, TypeError):
            errors.append(SourceError('The service sent an answer in an unknown format.'))

    with ThreadPoolExecutor(max_workers=5) as executor:
        list(executor.map(look_up, asked))
    status['count'] = len(reports)
    if errors:
        status.update(status='failed', detail=str(errors[0]))
    elif len(addresses) > len(asked):
        status['detail'] = f'Asked about {len(asked)} of {len(addresses)} addresses.'
    return reports, status


def collect(target, *, policy=None, known=()):
    """Ask every enabled source about a domain, or InternetDB about an address."""
    off = settings.PASSIVE_DISABLED_SOURCES
    try:
        ip_address(target)
        is_address = True
    except ValueError:
        is_address = False
    known = {name.lower() for name in known}
    hosts, urls, statuses = {}, {}, []
    if is_address:
        address = _public_address(target, target, policy)
        if address is None:
            raise ValueError('Public services only know public addresses.')
        hosts[target] = {'sources': set(), 'addresses': {address: ''}}
    else:
        chosen = [source_id for source_id in SOURCES if source_id not in off]
        with ThreadPoolExecutor(max_workers=max(len(chosen), 1)) as executor:
            answers = list(executor.map(lambda source_id: _ask(source_id, target), chosen))
        for records, status in answers:
            names = set()
            for record in records:
                name = _clean_name(record.get('name'), target)
                if not name:
                    continue
                names.add(name)
                host = hosts.setdefault(name, {'sources': set(), 'addresses': {}})
                host['sources'].add(status['value'])
                address = _public_address(record.get('ip'), name, None)
                if address:
                    host['addresses'][address] = max(host['addresses'].get(address, ''), record.get('seen') or '')
                if record.get('url'):
                    urls.setdefault(record['url'], name)
            status['count'] = len(names)
            statuses.append(status)

    def in_scope(name):
        if policy is None:
            return True
        try:
            policy.check(name)
        except ScopeViolation:
            return False
        return True

    rows = []
    for name, host in hosts.items():
        # The address seen last is the best guess. A date beats no date.
        addresses = sorted(host['addresses'], key=lambda address: host['addresses'][address], reverse=True)
        allowed = in_scope(name)
        if allowed:
            addresses = [address for address in addresses if _public_address(address, name, policy)]
        rows.append({'hostname': name, 'ip': addresses[0] if addresses else None, 'addresses': addresses[:10],
                     'sources': sorted(host['sources']), 'in_scope': allowed, 'new': name not in known})
    # When there are too many, keep what is in scope and what several sources agree on.
    rows.sort(key=lambda row: (not row['in_scope'], -len(row['sources']), row['hostname']))
    dropped = len(rows) - MAX_NAMES
    rows = sorted(rows[:MAX_NAMES], key=lambda row: (not row['in_scope'], row['hostname']))

    if INTERNETDB not in off:
        # Excluded hosts are not looked up, even though the target would not notice.
        addresses = list(dict.fromkeys(row['ip'] for row in rows if row['in_scope'] and row['ip']))
        if addresses:
            reports, status = _internetdb(addresses)
            statuses.append(status)
            for row in rows:
                if row['in_scope'] and row['ip'] in reports:
                    row['reported'] = reports[row['ip']]
                    if is_address:
                        row['sources'] = [INTERNETDB_NAME]
    if is_address:
        rows = [row for row in rows if row.get('reported')]

    asked = [status for status in statuses if status['status'] != 'skipped']
    if not asked:
        raise ValueError('No passive source is available for this target. Set an API key or enable a source.')
    if not rows and all(status['status'] == 'failed' for status in asked):
        raise ValueError('No source answered. ' + ' '.join(f'{status["value"]}: {status["detail"]}' for status in asked))
    if dropped > 0:
        rows.append({'note': f'{dropped} more names were left out. Scan a subdomain to narrow this down.'})
    listed = [url for url, name in sorted(urls.items()) if in_scope(name)]
    rows += [{'type': 'URL', 'hostname': urls[url], 'value': url} for url in listed[:MAX_URLS]]
    return rows + statuses

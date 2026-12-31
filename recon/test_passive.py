"""Passive recon against recorded answer formats. No test reaches the network."""
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from accounts.models import User
from engagements.models import Engagement, EngagementMember

from . import passive, surface
from .models import DiscoveredHost, ReconScan, ScanPipeline
from .passive import SourceError
from .services import merge_host
from .tasks import MAX_PIPELINE_HOSTS, run_pipeline, run_scan_async

ALL_KEYS = {name: 'k-secret' for name in passive.SOURCES}
ANSWERS = {
    'crt.sh': [{'name_value': '*.dev.example.com\nwww.example.com', 'common_name': 'example.com', 'not_after': '2027-03-01T10:00:00'},
               {'name_value': 'admin@example.com', 'common_name': 'notexample.com'}],
    'api.certspotter.com': [{'id': '1', 'dns_names': ['www.example.com', 'vpn.example.com']}],
    'api.hackertarget.com': 'www.example.com,8.8.8.8\nmail.example.com,10.0.0.5',
    'urlscan.io': {'results': [{'page': {'domain': 'shop.example.com', 'ip': '8.8.4.4', 'title': 'Shop', 'server': 'nginx'}, 'task': {'domain': 'cdn.other.net', 'time': '2026-01-02T00:00:00Z'}}]},
    'web.archive.org': 'http://old.example.com:80/backup.sql?token=abc\nhttps://www.example.com/about\nnot a url\nhttp://[bad/',
    'api.dnsdumpster.com': {'a': [{'host': 'api.example.com', 'ips': [{'ip': '1.1.1.1'}]}], 'ns': [{'host': 'ns1.cloud.net', 'ips': []}], 'mx': None, 'txt': ['"v=spf1 include:_spf.google.com -all"', 'MS=ms123']},
    'otx.alienvault.com': {'passive_dns': [
        {'hostname': 'www.example.com', 'address': '9.9.9.9', 'record_type': 'A', 'last': '2026-05-01T00:00:00'},
        {'hostname': 'alias.example.com', 'address': 'x.cdn.net', 'record_type': 'CNAME', 'last': '2020-01-01T00:00:00'},
        {'hostname': 'docs.example.com', 'address': 'acme.github.io', 'record_type': 'CNAME', 'last': '2020-01-01T00:00:00'}]},
    'api.securitytrails.com': {'subdomains': ['git', 'a.b']},
    'api.shodan.io': {'data': [{'subdomain': 'db', 'type': 'A', 'value': '1.0.0.1', 'last_seen': '2026-01-01T00:00:00'}], 'subdomains': ['db'], 'more': False},
    'www.virustotal.com': {'data': [{'id': 'vt.example.com'}], 'meta': {}},
    'internetdb.shodan.io': {'ports': [443, 22, 3306], 'vulns': ['CVE-2024-0001'], 'cpes': ['cpe:/a:nginx:nginx:1.2'], 'hostnames': [], 'tags': []},
}


CYMRU = {'8.8.8.8': (64500, 'CLIENT-NET, US'), '9.9.9.9': (64500, 'CLIENT-NET, US'), '1.1.1.1': (13335, 'CLOUDFLARENET, US')}


class FakeCymru:
    """The bulk answer of whois.cymru.com, header line included."""

    def __init__(self, *args, **kwargs):
        self.answer = b''

    __enter__ = lambda self: self
    __exit__ = lambda self, *args: None

    def sendall(self, data):
        lines = ['Bulk mode; whois.cymru.com [2026-12-31 00:00:00 +0000]']
        for address in data.decode().split()[2:-1]:
            asn, name = CYMRU.get(address, ('NA', 'NA'))
            lines.append(f'{asn} | {address} | {address[:-1]}0/24 | US | arin | 2000-01-01 | {name}')
        self.answer = '\n'.join(lines).encode()

    def recv(self, size):
        chunk, self.answer = self.answer[:size], self.answer[size:]
        return chunk


@contextmanager
def fake_fetch(answers=ANSWERS, calls=None):
    registry = [{'hostname': 'example.com', 'registrar': 'Good Names Ltd', 'expires': '2001-01-01T00:00:00Z'}]
    with _fake_http(answers, calls), patch.object(passive.socket, 'create_connection', FakeCymru), \
            patch('recon.scanners.lookup_whois', return_value=registry):
        yield


def _fake_http(answers, calls):
    def fetch(url, headers=None):
        parts = urlsplit(url)
        if calls is not None:
            calls.append((parts.hostname, headers or {}, parse_qs(parts.query)))
        answer = answers.get(parts.hostname)
        if parts.hostname == 'api.certspotter.com' and 'after=' in parts.query:
            answer = []
        if answer is None:
            raise SourceError('The service did not answer.')
        if isinstance(answer, Exception):
            raise answer
        return (answer if isinstance(answer, str) else json.dumps(answer)).encode()
    return patch.object(passive, '_fetch', fetch)


class SourceTests(SimpleTestCase):
    @override_settings(PASSIVE_API_KEYS=ALL_KEYS)
    def test_every_source_contributes_and_noise_is_dropped(self):
        with fake_fetch(), patch('socket.gethostbyname', side_effect=AssertionError('contacted DNS')):
            rows = passive.collect('example.com', known=['www.example.com'])
        hosts = {row['hostname']: row for row in rows if row.get('sources')}
        self.assertEqual(set(hosts), {f'{name}.example.com' for name in (
            'dev', 'www', 'vpn', 'mail', 'shop', 'old', 'api', 'alias', 'docs', 'git', 'a.b', 'db', 'vt')} | {'example.com'})
        self.assertEqual(hosts['www.example.com']['ip'], '9.9.9.9', 'the dated address wins')
        self.assertIsNone(hosts['mail.example.com']['ip'], 'private addresses are dropped')
        self.assertFalse(hosts['www.example.com']['new'])
        self.assertTrue(hosts['vpn.example.com']['new'])
        self.assertEqual(hosts['api.example.com']['reported']['ports'], [22, 443, 3306])
        self.assertEqual([row['value'] for row in rows if row.get('type') == 'URL'], ['http://old.example.com/backup.sql'])
        self.assertEqual({row['status'] for row in rows if row.get('type') == 'SOURCE'}, {'ok'})

    @override_settings(PASSIVE_API_KEYS=ALL_KEYS)
    def test_the_answers_become_an_attack_surface(self):
        with fake_fetch():
            rows = passive.collect('example.com')
        of = {}
        for row in rows:
            of.setdefault(row.get('type'), []).append(row)
        first = {(row['hostname'], reason['value']): row for row in of['PRIORITY'] for reason in row['reasons']}
        self.assertEqual(len({row['hostname'] for row in of['PRIORITY']}), len(of['PRIORITY']), 'one entry per host')
        self.assertEqual(first['www.example.com', 'Sensitive services reported open']['check_ports'], '22, 443, 3306')
        self.assertNotIn(('api.example.com', 'Sensitive services reported open'), first, 'a CDN address is not the client')
        self.assertIn(('docs.example.com', 'Points to GitHub Pages'), first)
        self.assertIn(('example.com', 'Domain registration has expired'), first)
        self.assertIn(('vpn.example.com', 'Name suggests a test, admin or internal system'), first)
        self.assertIn(('old.example.com', '1 archived backup, configuration or key file'), first)
        self.assertEqual({row['value']: row['cdn'] for row in of['NETWORK']}, {'CLIENT-NET, US': False, 'CLOUDFLARENET, US': True})
        self.assertEqual({row['value'] for row in of['SERVICE']}, {'Google Workspace', 'Microsoft 365'})
        self.assertEqual(of['WHOIS'][0]['registrar'], 'Good Names Ltd')
        hosts = {row['hostname']: row for row in of[None]}
        self.assertEqual((hosts['shop.example.com']['web']['server'], hosts['www.example.com']['cert_until']), ('nginx', '2027-03-01'))

    def test_takeover_and_path_rules_do_not_match_lookalikes(self):
        self.assertEqual(surface.takeover_service('b.s3.eu-west-1.amazonaws.com.'), 'Amazon S3')
        self.assertIsNone(surface.takeover_service('notgithub.io'))
        self.assertIsNone(surface.takeover_service('ec2-1-2-3-4.compute.amazonaws.com'))
        for path, kind in (('/a/backup.sql', 'file'), ('/.git/config', 'file'), ('/wp-login.php', 'admin'),
                           ('/api/v1/users', 'api'), ('/blog/administration-news', None), ('/therapist', None)):
            self.assertEqual(surface.archive_kind(path), kind, path)

    @override_settings(PASSIVE_API_KEYS={})
    def test_sources_without_a_key_are_skipped_not_asked(self):
        calls = []
        with fake_fetch(calls=calls):
            rows = passive.collect('example.com')
        self.assertNotIn('www.virustotal.com', {host for host, _, _ in calls})
        skipped = {row['value'] for row in rows if row.get('status') == 'skipped'}
        self.assertEqual(skipped, {'DNSDumpster', 'AlienVault OTX', 'SecurityTrails', 'Shodan', 'VirusTotal'})

    @override_settings(PASSIVE_API_KEYS={}, PASSIVE_DISABLED_SOURCES={'crtsh', 'internetdb', 'cymru', 'whois'})
    def test_disabled_sources_are_never_contacted(self):
        calls = []
        with fake_fetch(calls=calls):
            rows = passive.collect('example.com')
        self.assertFalse({'Team Cymru', 'Domain registry'} & {row.get('value') for row in rows})
        self.assertFalse({'crt.sh', 'internetdb.shodan.io'} & {host for host, _, _ in calls})
        self.assertNotIn('crt.sh', passive.source_overview()['used'])

    @override_settings(PASSIVE_API_KEYS={})
    def test_one_broken_source_does_not_cost_the_others(self):
        answers = {**ANSWERS, 'crt.sh': ['changed format'], 'api.hackertarget.com': 'API count exceeded - Increase Quota with Membership'}
        with fake_fetch(answers):
            rows = passive.collect('example.com')
        status = {row['value']: row for row in rows if row.get('type') == 'SOURCE'}
        self.assertIn('unknown format', status['crt.sh']['detail'])
        self.assertIn('limit', status['HackerTarget']['detail'])
        self.assertIn('vpn.example.com', [row.get('hostname') for row in rows])

    @override_settings(PASSIVE_API_KEYS={})
    def test_no_answer_at_all_is_a_failure_not_an_empty_result(self):
        with fake_fetch({}), self.assertRaisesRegex(ValueError, 'No source answered'):
            passive.collect('example.com')

    @override_settings(PASSIVE_API_KEYS={}, PASSIVE_DISABLED_SOURCES=set(passive.SOURCES) - {'crtsh'})
    def test_too_many_names_are_cut_with_a_note(self):
        answers = {'crt.sh': [{'name_value': f'h{n}.example.com'} for n in range(passive.MAX_NAMES + 5)]}
        with fake_fetch(answers):
            rows = passive.collect('example.com')
        self.assertEqual(sum('sources' in row for row in rows), passive.MAX_NAMES)
        self.assertTrue(any('5 more names' in row.get('note', '') for row in rows))

    def test_an_address_is_looked_up_without_name_sources(self):
        calls = []
        with fake_fetch(calls=calls):
            rows = passive.collect('8.8.8.8')
        self.assertEqual({host for host, _, _ in calls}, {'internetdb.shodan.io'})
        self.assertEqual(rows[0]['reported']['cves'], ['CVE-2024-0001'])
        with self.assertRaises(ValueError):
            passive.collect('10.0.0.1')

    def test_fetch_refuses_redirects_and_never_leaks_the_key(self):
        class Handler(BaseHTTPRequestHandler):
            seen = []

            def do_GET(self):
                self.seen.append(self.path)
                self.send_response(302 if 'move' in self.path else 429 if 'busy' in self.path else 200)
                self.send_header('Location', '/stolen')
                self.end_headers()
                self.wfile.write(b'x' * 100)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f'http://127.0.0.1:{server.server_port}'
        self.assertEqual(len(passive._fetch(base + '/ok')), 100)
        for path in ('/move?key=k-secret', '/busy?key=k-secret'):
            with self.assertRaises(SourceError) as caught:
                passive._fetch(base + path)
            self.assertNotIn('k-secret', str(caught.exception))
        self.assertNotIn('/stolen', Handler.seen)
        with patch.object(passive, 'MAX_BYTES', 10), self.assertRaisesRegex(SourceError, 'too large'):
            passive._fetch(base + '/ok')


@override_settings(PASSIVE_API_KEYS={}, PASSIVE_DISABLED_SOURCES=set())
class PassiveScanTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user('lead', password='x', role='pentester')
        self.eng = Engagement.objects.create(
            name='E', engagement_type='webapp', roe_signed_off=True,
            in_scope='example.com\n*.example.com', out_of_scope='vpn.example.com')
        EngagementMember.objects.create(engagement=self.eng, user=self.user, role='lead')

    def scan(self, **extra):
        scan = ReconScan.objects.create(engagement=self.eng, scan_type='passive', target='example.com', **extra)
        with fake_fetch():
            run_scan_async(str(scan.pk))
        scan.refresh_from_db()
        return scan

    def test_scope_decides_what_joins_the_inventory(self):
        scan = self.scan()
        self.assertEqual(scan.status, 'completed', scan.error_message)
        names = set(self.eng.discovered_hosts.values_list('hostname', flat=True))
        self.assertIn('www.example.com', names)
        self.assertNotIn('vpn.example.com', names)
        row = next(row for row in scan.parsed_results if row.get('hostname') == 'vpn.example.com')
        self.assertFalse(row['in_scope'])
        self.assertNotIn('reported', row)

    def test_reports_never_replace_what_a_scan_saw(self):
        self.scan()
        host = self.eng.discovered_hosts.get(hostname='www.example.com')
        self.assertTrue(host.is_unchecked)
        self.assertEqual((host.ip_address, host.ports), ('8.8.8.8', []))
        merge_host(self.eng, None, {'hostname': 'www.example.com', 'ip': '1.1.1.1', 'ports': [{'port': 443}]})
        host.refresh_from_db()
        self.assertEqual((host.ip_address, host.is_unchecked), ('1.1.1.1', False))
        self.scan()
        host.refresh_from_db()
        self.assertEqual((host.ip_address, len(host.ports)), ('1.1.1.1', 1))

    def test_live_check_confirms_known_names_without_guessing(self):
        DiscoveredHost.objects.create(engagement=self.eng, hostname='zx81-legacy.example.com', passive={'sources': ['crt.sh']})
        scan = ReconScan.objects.create(engagement=self.eng, scan_type='subdomain', target='example.com')
        with patch('recon.scanners.socket.gethostbyname', return_value='8.8.8.8'):
            run_scan_async(str(scan.pk))
        self.assertFalse(DiscoveredHost.objects.get(hostname='zx81-legacy.example.com').is_unchecked)
        # www exists on most domains, but nobody reported it here.
        self.assertFalse(self.eng.discovered_hosts.filter(hostname='www.example.com').exists())

    def test_pipeline_scans_live_names_up_to_a_limit(self):
        def live(target, known=()):
            self.assertIn('old.example.com', known)
            return [{'hostname': f'h{n}.example.com', 'ip': '8.8.8.8'} for n in range(MAX_PIPELINE_HOSTS + 10)]
        pipeline = ScanPipeline.objects.create(engagement=self.eng, name='P', target='example.com', steps=['passive', 'subdomain', 'port_scan'])
        with fake_fetch(), patch.dict('recon.scanners.SCANNERS', {'subdomain': live, 'port_scan': lambda target: []}):
            run_pipeline(str(pipeline.pk))
        pipeline.refresh_from_db()
        ports = pipeline.results_summary['port_scan']
        self.assertEqual((pipeline.status, ports['targets_scanned']), ('completed', MAX_PIPELINE_HOSTS))
        self.assertEqual(ports['blocked'][-1]['target'], '11 more hosts')

    def test_pages_name_the_services_and_mark_unchecked_hosts(self):
        scan = self.scan(started_by=self.user)
        self.client.force_login(self.user)
        with override_settings(MFA_REQUIRED_ROLES=[]):
            page = self.client.get(reverse('recon:scan_detail', args=[scan.pk])).content.decode()
            for text in ('Check which are live', 'Out of scope', 'CVE-2024-0001', 'backup.sql', 'Needs an API key', 'Look at these first', 'Check ports', 'CLIENT-NET', 'Good Names Ltd'):
                self.assertIn(text, page)
            self.assertNotIn('token=abc', page)
            dashboard = self.client.get(reverse('recon:dashboard', args=[self.eng.pk])).content.decode()
            self.assertIn('crt.sh', dashboard)
            self.assertIn('not checked', dashboard)
            host = self.eng.discovered_hosts.get(hostname='www.example.com')
            detail = self.client.get(reverse('recon:host_detail', args=[self.eng.pk, host.pk])).content.decode()
            self.assertIn('Reported by others', detail)

"""The scanners against real local sockets, and the jobs around them."""
import datetime
import gzip
import socket
import ssl
import tempfile
import threading
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts.models import User
from engagements.models import Engagement, EngagementMember
from vulns.models import Finding

from . import scanners
from .leads import CHECKS, create_finding, scan_leads
from .models import DiscoveredHost, ReconScan, ScanPipeline, ScheduledScan
from .parsers import parse_nmap_xml_to_hosts
from .scope import ScopeViolation, validate_scan
from .surface import SENSITIVE_PORTS
from .services import expire_stale_jobs, merge_host
from .tasks import run_pipeline, run_scan_async


def headers(*pairs):
    message = Message()
    for name, value in pairs:
        message[name] = value
    return message


class SiteHandler(BaseHTTPRequestHandler):
    """Answers every unknown address with the same page, as single-page apps do."""
    server_version, sys_version = 'nginx/1.25', ''

    def do_GET(self):
        body = {
            '/.git/HEAD': b'ref: refs/heads/main\n',
            '/.env': b'DB_PASSWORD=hunter2\nDEBUG=1\n',
        }.get(self.path, b'<html><script src="jquery-3.6.0.min.js"></script>app</html>')
        self.send_response(200)
        self.send_header('content-security-policy', "default-src 'self'")
        self.send_header('Set-Cookie', 'a=1; Secure; HttpOnly')
        self.send_header('Set-Cookie', 'PHPSESSID=topsecret')
        self.send_header('X-Seen-Host', self.headers['Host'])
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class LocalSiteTests(SimpleTestCase):
    """A TLS server that, like a CDN, refuses a handshake without the site's name."""
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'site.test')])
        now = datetime.datetime.now(datetime.timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                       .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
                       .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.NamedTemporaryFile() as pem:
            pem.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
            pem.write(certificate.public_bytes(serialization.Encoding.PEM))
            pem.flush()
            context.load_cert_chain(pem.name)
        context.sni_callback = lambda sock, name, ctx: None if name == 'site.test' else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), SiteHandler)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.server.handle_error = lambda *args: None
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        super().tearDownClass()

    def scan(self, scanner):
        real = scanners._pinned_http_get

        def only_https(host, ip, path, use_https, timeout=8, port=None):
            if not use_https:
                raise ConnectionRefusedError
            return real(host, ip, path, True, timeout, self.port)

        certificate = scanners._certificate_problem
        with patch.object(scanners, '_validate_target', return_value=('site.test', '127.0.0.1')), \
                patch.object(scanners, '_pinned_http_get', only_https), \
                patch.object(scanners, '_certificate_problem', lambda host, ip: certificate(host, ip, self.port)):
            return scanner('site.test')

    def test_handshake_names_the_site_and_connects_to_the_checked_address(self):
        with self.assertNoLogs():
            status, found, _ = scanners._pinned_http_get('site.test', '127.0.0.1', '/', True, port=self.port)
        self.assertEqual((status, found['x-seen-host']), (200, f'site.test:{self.port}'))

    def test_technology_scan(self):
        result, = self.scan(scanners.detect_technologies)
        self.assertEqual(result['technologies'], ['nginx/1.25', 'PHP', 'jQuery 3.6.0'])
        issues = {(i['key'], i.get('detail', '')) for i in result['issues']}
        self.assertNotIn(('missing-csp', ''), issues)  # sent in lower case
        self.assertIn(('missing-hsts', ''), issues)
        self.assertEqual({i for i in issues if i[0].startswith('cookie')},
                         {('cookie-without-secure', 'PHPSESSID'), ('cookie-without-httponly', 'PHPSESSID')})
        self.assertIn('untrusted-certificate', {key for key, _ in issues})
        self.assertNotIn('topsecret', result['response'])


class ScannerRuleTests(SimpleTestCase):
    def test_non_public_ranges_are_internal(self):
        for address in ('100.100.100.200', '100.64.0.1', '198.18.0.1', '192.0.2.1', '224.0.0.1', '169.254.169.254'):
            self.assertTrue(scanners._is_internal_ip(address), address)
        self.assertFalse(scanners._is_internal_ip('8.8.8.8'))

    def test_ports(self):
        self.assertEqual(scanners.parse_ports('443, 22 8000-8002'), [22, 443, 8000, 8001, 8002])
        for bad in ('0', '70000', '90-80', 'http', '1-65535', '80;id'):
            with self.subTest(bad), self.assertRaises(ValueError):
                scanners.parse_ports(bad)

    def test_live_check_resolves_known_names_only(self):
        asked = []

        def resolve(name):
            asked.append(name)
            if name == 'api.example.com':
                return '8.8.4.4'
            raise socket.gaierror(socket.EAI_NONAME, 'no such name')
        with patch.object(scanners.socket, 'gethostbyname', side_effect=resolve):
            found = scanners.check_live_hosts('example.com', known=['api.example.com', 'gone.example.com'])
        # The main domain has no address here, and the names below it still count.
        self.assertEqual(found, [{'hostname': 'api.example.com', 'ip': '8.8.4.4'}])
        self.assertEqual({name for name in asked if not name.startswith('vulnex-')},
                         {'example.com', 'api.example.com', 'gone.example.com'})

    def test_live_check_reports_wildcards_and_outages(self):
        with patch.object(scanners.socket, 'gethostbyname', return_value='8.8.8.8'):
            self.assertIn('any name', scanners.check_live_hosts('example.com')[-1]['note'])
        outage = socket.gaierror(socket.EAI_AGAIN, 'try again')
        with patch.object(scanners.socket, 'gethostbyname', side_effect=outage), self.assertRaisesRegex(ValueError, 'did not answer'):
            scanners.check_live_hosts('example.com')

    def test_redirects_stay_on_the_site(self):
        for location, leaves in (('https://site.test/', 'https://site.test/'), ('http://169.254.169.254/x', 'http://169.254.169.254/x'), ('/home', '')):
            calls = []

            def get(host, ip, path, use_https):
                calls.append(path)
                return (302 if path == '/' else 200), headers(('Location', location)), b''
            with patch.object(scanners, '_pinned_http_get', get):
                site = scanners._open_site('site.test', '8.8.8.8', False)
            self.assertEqual(site['leaves_to'], leaves)
            self.assertEqual(calls, ['/'] if leaves else ['/', '/home'])

    def dns_issues(self, records):
        with patch.object(scanners.socket, 'getaddrinfo', side_effect=socket.gaierror), \
                patch.object(scanners, '_dns_records', side_effect=lambda name, kind: records.get((name, kind), [])):
            rows = scanners.enum_dns('example.com')
        return [i['key'] for row in rows for i in row.get('issues', [])]

    def test_email_checks(self):
        mail = {('example.com', 'MX'): ['10 mail.example.com']}
        self.assertEqual(self.dns_issues(mail), ['missing-spf', 'missing-dmarc'])
        self.assertEqual(self.dns_issues({}), [])
        # DNS did not answer: that is not a missing record.
        self.assertEqual(self.dns_issues({**mail, ('example.com', 'TXT'): None, ('_dmarc.example.com', 'TXT'): None}), [])
        self.assertEqual(self.dns_issues({**mail, ('example.com', 'TXT'): ['v=spf1 -all'],
                                          ('_dmarc.example.com', 'TXT'): ['v=DMARC1; p=none']}), ['dmarc-not-enforced'])

    def test_a_dns_outage_is_not_reported_as_no_records(self):
        with patch.object(scanners.socket, 'getaddrinfo', side_effect=socket.gaierror), \
                patch.object(scanners, '_dns_records', return_value=None), self.assertRaisesRegex(ValueError, 'did not answer'):
            scanners.enum_dns('example.com')

    def test_whois_climbs_to_the_registered_domain(self):
        def query(server, name):
            if server == 'whois.iana.org':
                return 'refer: whois.registry.test\n'
            return 'Registrar: Good Names\nName Server: ns1.x\n' if name == 'example.com' else 'No match\n'
        with patch.object(scanners, '_whois_query', side_effect=query):
            self.assertEqual(scanners.lookup_whois('a.b.example.com')[0]['registrar'], 'Good Names')

    def test_whois_answer_is_bounded(self):
        connection = Mock()
        connection.recv.return_value = b'x' * 4096
        with patch.object(scanners.socket, 'create_connection') as create:
            create.return_value.__enter__.return_value = connection
            self.assertEqual(len(scanners._whois_query('w', 'q')), scanners.WHOIS_LIMIT)

    def test_nmap_import_limits_and_mac_address(self):
        with patch('recon.parsers.MAX_UNPACKED', 1000), self.assertRaisesRegex(ValueError, 'larger'):
            parse_nmap_xml_to_hosts(gzip.compress(b'<nmaprun>' + b' ' * 5000 + b'</nmaprun>'))
        xml = b'<nmaprun><host><address addr="AA:BB" addrtype="mac"/><address addr="10.0.0.9" addrtype="ipv4"/></host></nmaprun>'
        self.assertEqual(parse_nmap_xml_to_hosts(xml)[0]['ip'], '10.0.0.9')


@override_settings(MFA_REQUIRED_ROLES=[])
class JobTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user('op', role='pentester')
        self.eng = Engagement.objects.create(name='A', engagement_type='webapp', roe_signed_off=True,
                                             in_scope='example.com\n*.example.com\n10.0.0.0/24')
        EngagementMember.objects.create(engagement=self.eng, user=self.user, role='lead')
        self.client.force_login(self.user)

    def start(self, scanner=None, kind='port_scan', **data):
        with patch.dict('recon.scanners.SCANNERS', {kind: scanner or Mock(return_value=[])}):
            return self.client.post(reverse('recon:start_scan', args=[self.eng.pk]),
                                    {'scan_type': kind, 'target': 'example.com', **data}, follow=True)

    def scan(self, **fields):
        return ReconScan.objects.create(**{'engagement': self.eng, 'scan_type': 'port_scan', 'target': 'example.com', **fields})

    def test_scan_can_run_again_with_chosen_ports(self):
        scanner = Mock(return_value=[])
        self.start(scanner)
        self.start(scanner, ports='22, 8000-8001')
        scanner.assert_called_with('example.com', ports='22, 8000-8001')
        self.assertEqual(self.eng.scans.filter(status='completed').count(), 2)
        self.assertContains(self.start(scanner, ports='99999'), 'outside 1-65535')
        self.assertEqual(self.eng.scans.count(), 2)

    def test_no_second_copy_while_one_is_running(self):
        self.scan(status='running')
        self.assertContains(self.start(), 'already running')
        self.assertEqual(self.eng.scans.count(), 1)

    def test_unreachable_queue_is_reported(self):
        with patch('recon.tasks.run_scan_async.delay', side_effect=ConnectionError), self.assertLogs('recon.views', 'ERROR'):
            response = self.start()
        self.assertContains(response, 'queue could not be reached')
        self.assertEqual(self.eng.scans.get().status, 'failed')

    def test_cancelled_scan_discards_late_results(self):
        scan = self.scan()

        def cancelled_meanwhile(target):
            self.client.post(reverse('recon:scan_cancel', args=[scan.pk]))
            return [{'hostname': 'late.example.com'}]
        with patch.dict('recon.scanners.SCANNERS', {'port_scan': cancelled_meanwhile}):
            self.assertEqual(run_scan_async(str(scan.pk))['status'], 'cancelled')
        self.assertEqual(scan.parsed_results, [])
        self.assertFalse(DiscoveredHost.objects.exists())
        self.assertEqual(run_scan_async(str(scan.pk))['status'], 'skipped')

    def test_abandoned_jobs_fail_but_a_busy_pipeline_does_not(self):
        old = timezone.now() - datetime.timedelta(hours=3)
        dead = self.scan(status='running')
        pipelines = [ScanPipeline.objects.create(engagement=self.eng, name=n, target='example.com', steps=[], status='running')
                     for n in ('dead', 'busy')]
        ReconScan.objects.all().update(created_at=old)
        ScanPipeline.objects.all().update(created_at=old)
        self.scan(status='running', pipeline=pipelines[1])
        expire_stale_jobs(self.eng)
        dead.refresh_from_db()
        self.assertEqual(dead.status, 'failed')
        self.assertEqual([ScanPipeline.objects.get(pk=p.pk).status for p in pipelines], ['failed', 'running'])

    def test_pipeline_keeps_going_after_one_failure(self):
        pipeline = ScanPipeline.objects.create(engagement=self.eng, name='P', target='example.com', steps=['subdomain', 'port_scan'])

        def ports(target):
            if target == 'a.example.com':
                raise OSError('unreachable')
            return [{'hostname': target, 'ports': [{'port': 80}]}]
        names = Mock(return_value=[{'hostname': 'a.example.com'}, {'hostname': 'b.example.com'}])
        with patch.dict('recon.scanners.SCANNERS', {'subdomain': names, 'port_scan': ports}):
            result = run_pipeline(str(pipeline.pk))
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['results_summary']['port_scan'], {'count': 2, 'targets_scanned': 3, 'blocked': [], 'failed': 1})
        self.assertTrue(DiscoveredHost.objects.get(hostname='b.example.com').ports)
        page = self.client.get(reverse('recon:pipeline_detail', args=[self.eng.pk, pipeline.pk]))
        self.assertContains(page, 'Finished with errors')

    def test_cancelled_pipeline_starts_nothing_more(self):
        pipeline = ScanPipeline.objects.create(engagement=self.eng, name='P', target='example.com', steps=['dns_enum', 'port_scan'])
        ports = Mock()

        def dns(target):
            self.client.post(reverse('recon:pipeline_cancel', args=[self.eng.pk, pipeline.pk]))
            return []
        with patch.dict('recon.scanners.SCANNERS', {'dns_enum': dns, 'port_scan': ports}):
            self.assertEqual(run_pipeline(str(pipeline.pk))['status'], 'cancelled')
        ports.assert_not_called()

    def test_scans_stay_inside_the_engagement_dates(self):
        today, day = timezone.localdate(), datetime.timedelta(days=1)
        for dates, message in (({'start_date': today + day}, 'authorized from'), ({'end_date': today - day}, 'window ended')):
            Engagement.objects.filter(pk=self.eng.pk).update(**{'start_date': None, 'end_date': None, **dates})
            with self.assertRaisesRegex(ScopeViolation, message):
                validate_scan(self.eng.pk, 'example.com')
        Engagement.objects.filter(pk=self.eng.pk).update(start_date=today, end_date=today)
        validate_scan(self.eng.pk, 'example.com')

    def test_private_addresses_need_the_setting_and_an_ip_rule(self):
        def scan(target, address):
            with patch.dict('recon.scanners.SCANNERS', {'port_scan': scanners._validate_target}), \
                    patch.object(scanners.socket, 'gethostbyname', return_value=address):
                return scanners.run_scan('port_scan', target, engagement_id=self.eng.pk)
        with self.assertRaises(ValueError):
            scan('10.0.0.5', '10.0.0.5')
        with override_settings(SCAN_ALLOW_PRIVATE_TARGETS=True):
            self.assertEqual(scan('10.0.0.5', '10.0.0.5'), ('10.0.0.5', '10.0.0.5'))
            # A public name pointing somewhere else inside the network.
            with self.assertRaises(ValueError):
                scan('www.example.com', '10.9.9.9')
            Engagement.objects.filter(pk=self.eng.pk).update(in_scope='127.0.0.0/8\n169.254.0.0/16')
            for address in ('127.0.0.2', '169.254.169.254'):
                with self.assertRaises(ValueError):
                    scan(address, address)

    def test_deleting_an_engagement_removes_its_schedules(self):
        from django_celery_beat.models import PeriodicTask
        self.client.post(reverse('recon:create_scheduled', args=[self.eng.pk]),
                         {'scan_type': 'port_scan', 'target': 'example.com', 'frequency': 'daily'})
        self.assertEqual((ScheduledScan.objects.count(), PeriodicTask.objects.filter(task__contains='scheduled').count()), (1, 1))
        self.eng.delete()
        self.assertFalse(PeriodicTask.objects.filter(task__contains='scheduled').exists())


@override_settings(MFA_REQUIRED_ROLES=[])
class HostRecordTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user('op', role='pentester')
        self.eng = Engagement.objects.create(name='A', engagement_type='webapp')
        EngagementMember.objects.create(engagement=self.eng, user=self.user, role='lead')
        self.client.force_login(self.user)

    def test_merge_keeps_protocols_apart_and_refreshes_details(self):
        merge_host(self.eng, None, {'hostname': 'a', 'ports': [{'port': 53, 'protocol': 'udp', 'service': 'dns'}]})
        merge_host(self.eng, None, {'hostname': 'a', 'ports': [
            {'port': 53, 'protocol': 'tcp', 'service': 'unknown'}, {'port': 53, 'protocol': 'udp', 'service': 'unknown', 'product': 'bind 9'}]})
        self.assertEqual(self.eng.discovered_hosts.get().ports, [
            {'port': 53, 'protocol': 'udp', 'service': 'dns', 'product': 'bind 9'},
            {'port': 53, 'protocol': 'tcp', 'service': 'unknown'}])

    def test_scan_of_an_address_is_recorded_and_dns_rows_are_not_hosts(self):
        merge_host(self.eng, None, {'host': '8.8.8.8', 'hostname': '', 'ip': '8.8.8.8', 'ports': []})
        merge_host(self.eng, None, {'type': 'MX', 'hostname': 'x.test', 'value': '10 mail'})
        merge_host(self.eng, None, {'type': 'PTR', 'hostname': '1.1.1.1', 'value': 'one'})
        self.assertEqual([h.hostname for h in self.eng.discovered_hosts.all()], ['8.8.8.8'])

    def test_host_form(self):
        url = reverse('recon:host_add', args=[self.eng.pk])
        host = {'hostname': 'web.test', 'ports_text': '443/tcp https'}
        for ports in ('99999/tcp', '80/smoke', 'web'):
            self.assertContains(self.client.post(url, {**host, 'ports_text': ports}), 'is not a port')
        self.assertEqual(self.client.post(url, host).status_code, 302)
        self.assertContains(self.client.post(url, host), 'already has a host')
        self.client.post(url, {'hostname': 'other.test'})
        edit = reverse('recon:host_edit', args=[self.eng.pk, self.eng.discovered_hosts.get(hostname='other.test').pk])
        self.assertContains(self.client.post(edit, host), 'already has a host')

    def test_edit_keeps_the_product_an_import_found(self):
        host = DiscoveredHost.objects.create(engagement=self.eng, hostname='a', ports=[{'port': 22, 'protocol': 'tcp', 'service': 'ssh', 'product': 'OpenSSH 9'}])
        self.client.post(reverse('recon:host_edit', args=[self.eng.pk, host.pk]), {'hostname': 'a', 'ports_text': '22/tcp ssh'})
        host.refresh_from_db()
        self.assertEqual(host.ports[0]['product'], 'OpenSSH 9')


@override_settings(MFA_REQUIRED_ROLES=[])
class LeadTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user('op', role='pentester')
        self.reviewer = User.objects.create_user('rev', role='reviewer')
        self.eng = Engagement.objects.create(name='A', engagement_type='webapp')
        EngagementMember.objects.create(engagement=self.eng, user=self.user, role='pentester')
        EngagementMember.objects.create(engagement=self.eng, user=self.reviewer, role='reviewer')
        self.scan = ReconScan.objects.create(
            engagement=self.eng, scan_type='dir_brute', target='site.test', status='completed',
            parsed_results=[{'hostname': 'site.test', 'url': 'https://site.test', 'directories': [
                {'path': '/admin/', 'url': 'https://site.test/admin/', 'status': 403},
                {'path': '/.git/HEAD', 'url': 'https://site.test/.git/HEAD', 'status': 200,
                 'issues': [{'key': 'exposed-git'}], 'response': 'HTTP 200\n\nref: refs/heads/main'}]}])
        self.url = reverse('recon:scan_to_finding', args=[self.scan.pk])
        self.lead = scan_leads(self.scan)[0]['id']

    def test_a_result_becomes_one_draft_with_its_proof(self):
        self.client.force_login(self.user)
        self.assertContains(self.client.get(reverse('recon:scan_detail', args=[self.scan.pk])), 'Git repository is exposed')
        for _ in range(2):
            self.client.post(self.url, {'lead': self.lead})
        finding = Finding.objects.get()
        self.assertEqual((finding.severity, finding.severity_basis, finding.review_state, finding.endpoint, finding.port),
                         ('high', 'declared', 'draft', '/.git/HEAD', 443))
        self.assertIsNone(finding.cvss_score)
        evidence = finding.evidence.get()
        self.assertIn(b'ref: refs/heads/main', evidence.file.read())
        self.assertEqual(finding.proof_trail[0]['state'], 'done')

    def test_reviewers_and_unknown_results_create_nothing(self):
        self.client.force_login(self.reviewer)
        self.client.post(self.url, {'lead': self.lead})
        self.client.force_login(self.user)
        self.client.post(self.url, {'lead': 'exposed-git|https://evil.test|'})
        self.assertFalse(Finding.objects.exists())

    def test_every_check_a_scanner_can_raise_is_described(self):
        import re
        from pathlib import Path
        raised = set(re.findall(r"'key': '([a-z-]+)'", Path(scanners.__file__).read_text()))
        raised |= {key for key, _ in SENSITIVE_PORTS.values()}
        # Leads of the directory scan that was removed. Old scans can still use them.
        retired = {key for key in CHECKS if key.startswith('exposed-') and key not in raised} | {'directory-listing'}
        self.assertEqual(retired, {'exposed-git', 'exposed-env', 'exposed-htpasswd', 'exposed-phpinfo',
                                   'exposed-server-status', 'directory-listing'})
        self.assertEqual(raised | retired, set(CHECKS))
        self.assertTrue(all(check.severity in Finding.Severity.values for check in CHECKS.values()))

    def test_an_open_database_port_becomes_a_finding(self):
        with patch.object(scanners, '_validate_target', return_value=('d.test', '8.8.8.8')), \
                patch.object(scanners, '_check_port', side_effect=lambda ip, port, hostname='': {
                    'port': port, 'protocol': 'tcp', 'state': 'open', 'service': 'x'} if port in (443, 3306, 6379) else None):
            rows = scanners.scan_ports('d.test')
        scan = ReconScan.objects.create(engagement=self.eng, scan_type='port_scan', target='d.test', status='completed', parsed_results=rows)
        lead, = scan_leads(scan)
        self.assertEqual(lead['detail'], '3306/tcp MySQL, 6379/tcp Redis')
        finding, _ = create_finding(actor=self.user, scan=scan, lead_id=lead['id'])
        self.assertEqual((finding.port, finding.severity), (3306, 'medium'))
        self.assertIn('Connect to `d.test`', finding.proof_of_concept)
        self.assertIn(b'6379/tcp open', finding.evidence.get().file.read())

    def test_old_directory_scans_open_but_cannot_run_again(self):
        self.eng.roe_signed_off, self.eng.in_scope = True, 'site.test'
        self.eng.save()
        self.client.force_login(self.user)
        self.assertNotContains(self.client.get(reverse('recon:scan_detail', args=[self.scan.pk])), 'Run again')
        self.client.post(reverse('recon:start_scan', args=[self.eng.pk]), {'scan_type': 'dir_brute', 'target': 'site.test'})
        self.assertEqual(self.eng.scans.count(), 1)
        schedule = ScheduledScan.objects.create(engagement=self.eng, scan_type='dir_brute', target='site.test', is_active=False)
        self.client.post(reverse('recon:toggle_scheduled', args=[self.eng.pk, schedule.pk]))
        schedule.refresh_from_db()
        self.assertFalse(schedule.is_active)

    def test_dns_lead_attaches_the_records(self):
        scan = ReconScan.objects.create(engagement=self.eng, scan_type='dns_enum', target='d.test', status='completed', parsed_results=[
            {'type': 'MX', 'hostname': 'd.test', 'value': '10 mail.d.test'},
            {'type': 'CHECK', 'hostname': 'd.test', 'value': 'x', 'issues': [{'key': 'missing-spf'}]}])
        finding, _ = create_finding(actor=self.user, scan=scan, lead_id=scan_leads(scan)[0]['id'])
        self.assertIn(b'10 mail.d.test', finding.evidence.get().file.read())

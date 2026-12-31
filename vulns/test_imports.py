"""Scanner and CSV imports: odd files, unsafe values, repeats, and the API."""
import base64
import json
from unittest.mock import patch

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

from accounts.models import APIKey, User
from engagements.models import Engagement, EngagementMember

from .models import Finding
from .parsers import (
    ImportFormatError, parse_burp_xml, parse_nessus_xml, parse_nikto_json, parse_nuclei_json, parse_sarif, parse_zap_json,
)
from .services.imports import PARSERS, clean_item, classify_import, commit_import, parse_csv_findings


def dump(value):
    return json.dumps(value).encode()


NUCLEI = {'template-id': 'x', 'info': {'name': 'Panel', 'severity': 'high'}, 'host': 'https://a.test', 'matched-at': 'https://a.test/login'}
SARIF = {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'Trivy', 'rules': [
    {'id': 'CVE-1', 'shortDescription': {'text': 'Old library'}, 'helpUri': 'https://x.test',
     'properties': {'security-severity': '9.8', 'tags': ['external/cwe/cwe-079']}}]}},
    'results': [
        {'ruleId': 'CVE-1', 'message': {'text': 'Update it'}, 'locations': [
            {'physicalLocation': {'artifactLocation': {'uri': 'go.mod'}, 'region': {'startLine': 3}}}]},
        {'ruleId': 'other', 'level': 'note', 'message': {'text': 'Minor'}},
        {'ruleId': 'CVE-1', 'message': {'text': 'Accepted'}, 'suppressions': [{'kind': 'inSource'}]}]}]}


class ParserTests(SimpleTestCase):
    def test_wrong_files_are_refused_not_read_as_empty(self):
        for tool, parser in PARSERS.items():
            for content in (b'', b'not a report', b'{"a": 1}', b'[1]', b'<html/>', b'<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>'):
                with self.subTest(tool=tool, content=content):
                    if tool == 'nuclei' and not content:
                        self.assertEqual(parser(content), [])  # Nuclei writes an empty file for no results
                        continue
                    with self.assertRaises(ImportFormatError):
                        parser(content)

    def test_null_fields_do_not_stop_an_import(self):
        nothing = dict.fromkeys(('name', 'severity', 'description', 'reference', 'classification', 'remediation'))
        self.assertEqual(parse_nuclei_json(dump({'info': nothing, 'host': None, 'matched-at': None}))[0]['severity'], 'info')
        parse_nikto_json(dump({'ip': None, 'port': 'x', 'vulnerabilities': [{'msg': None, 'url': None}]}))
        parse_zap_json(dump({'site': [{'alerts': [{'instances': None, 'cweid': None}]}, None]}))
        parse_sarif(dump({'runs': [{'tool': None, 'results': [{'ruleIndex': 9, 'locations': None}]}]}))

    def test_truncated_jsonl_is_reported(self):
        with self.assertRaisesRegex(ImportFormatError, 'Line 2'):
            parse_nuclei_json(dump(NUCLEI) + b'\n{"info": {"na')

    def test_nuclei_host_and_request(self):
        row, = parse_nuclei_json(dump({**NUCLEI, 'matcher-name': 'v1', 'request': 'GET /login\n```\nx', 'extracted-results': ['1.2']}))
        self.assertEqual((row['host'], row['port'], row['endpoint'], row['title']), ('a.test', 443, '/login', 'Panel (v1)'))
        self.assertIn('    GET /login\n    ```', row['proof_of_concept'])

    def test_burp_text_messages_and_false_positives(self):
        request = base64.b64encode(b'GET /q HTTP/1.1').decode()
        issue = '<issue><name>{}</name><host ip="10.0.0.1">https://a.test:8443</host><path>/q</path><severity>{}</severity>' \
                '<issueDetail>&lt;p&gt;Reads &lt;b&gt;q&lt;/b&gt; &amp;amp; r&lt;/p&gt;</issueDetail>' \
                f'<requestresponse><request base64="true">{request}</request></requestresponse></issue>'
        row, = parse_burp_xml(f"<issues>{issue.format('XSS', 'High')}{issue.format('No', 'False positive')}</issues>".encode())
        self.assertEqual((row['host'], row['port'], row['url']), ('a.test', 8443, 'https://a.test:8443/q'))
        self.assertEqual(row['description'], 'Reads q & r')
        self.assertIn('GET /q HTTP/1.1', row['proof_of_concept'])

    def test_nessus_does_not_show_a_v2_score_as_v3(self):
        xml = b'<NessusClientData_v2><ReportHost name="h"><ReportItem port="1" severity="3" pluginName="P"><cvss_base_score>10.0</cvss_base_score></ReportItem></ReportHost></NessusClientData_v2>'
        row, = parse_nessus_xml(xml)
        self.assertEqual((row['severity'], row.get('cvss_score')), ('high', None))

    def test_zap_groups_pages_but_not_parameters(self):
        def alert(name, *instances):
            return {'alert': name, 'riskcode': '2', 'instances': [{'uri': f'https://a.test{u}', 'param': p} for u, p in instances]}
        report = {'site': [{'@host': 'a.test', '@port': '443', 'alerts': [
            alert('No CSP', ('/b', ''), ('/a', '')), alert('XSS', ('/s', 'q'), ('/s', 'name'))]}]}
        csp, *xss = parse_zap_json(dump(report))
        self.assertEqual((csp['endpoint'], csp['affected_hosts']), ('', 'https://a.test/a\nhttps://a.test/b'))
        self.assertEqual({(x['parameter'], x['endpoint']) for x in xss}, {('q', '/s'), ('name', '/s')})

    def test_sarif(self):
        library, other = parse_sarif(dump(SARIF))
        self.assertEqual((library['title'], library['severity'], library['cwe_id'], library['endpoint'], library['tool_source']),
                         ('Old library', 'critical', 'CWE-79', 'go.mod:3', 'Trivy'))
        self.assertEqual((other['severity'], other['title']), ('low', 'other'))


class CleaningTests(SimpleTestCase):
    def test_values_fit_the_database(self):
        item = clean_item({'title': 'a\x00\n' * 400, 'port': '99999', 'url': 'javascript:alert(1)', 'http_method': 'get',
                           'severity': 'high', 'host': None, 'review_state': 'approved', 'id': 'x', 'endpoint': 'e' * 900})
        self.assertEqual((len(item['title']), len(item['endpoint']), item['http_method'], item['host']), (300, 500, 'GET', ''))
        self.assertEqual(set(item), {'title', 'http_method', 'severity', 'host', 'endpoint'})

    def test_csv_multi_line_cells_and_reported_rows(self):
        rows, errors, fatal = parse_csv_findings(
            b'title,severity,port,url,description\r\n'
            b'A,high,443,https://a.test,"one\r\n\r\ntwo, three"\r\n'
            b'B,low,70000,,\r\nC,low,,ftp://x,\r\nD,low\r\n' + b'E' * 301 + b',low,,,\r\n')
        self.assertEqual(fatal, [])
        self.assertEqual([(row['title'], row['description']) for row in rows], [('A', 'one\r\n\r\ntwo, three'), ('D', '')])
        self.assertEqual([error['row'] for error in errors], [5, 6, 8])


@override_settings(MFA_REQUIRED_ROLES=[])
class ImportFlowTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user('op', role='pentester')
        self.reviewer = User.objects.create_user('rev', role='reviewer')
        self.eng = Engagement.objects.create(name='A', engagement_type='webapp')
        EngagementMember.objects.create(engagement=self.eng, user=self.user, role='pentester')
        EngagementMember.objects.create(engagement=self.eng, user=self.reviewer, role='reviewer')
        self.client.force_login(self.user)
        self.url = reverse('vulns:import', args=[self.eng.pk])

    def upload(self, content, tool='nuclei', **data):
        return self.client.post(self.url, {'tool': tool, 'file': SimpleUploadedFile('r.json', content), **data}, follow=True)

    def test_bad_and_empty_files_say_so(self):
        self.assertContains(self.upload(b'{"a":1}', 'zap'), 'not an OWASP ZAP report')
        self.assertContains(self.upload(b'[]'), 'contains no findings')

    def test_two_open_previews_do_not_import_twice(self):
        self.upload(dump(NUCLEI), preview='on')
        rows = parse_nuclei_json(dump(NUCLEI))
        commit_import(self.eng, self.user, 'nuclei', rows)
        self.assertContains(self.client.post(self.url, {'confirm_import': 1}, follow=True), 'Imported 0 findings')
        self.assertEqual(Finding.objects.count(), 1)

    def test_findings_from_before_hosts_were_cleaned_still_match(self):
        Finding.objects.create(engagement=self.eng, title='Panel', host='https://a.test', port=443, endpoint='/login')
        self.assertEqual(len(classify_import(self.eng, parse_nuclei_json(dump(NUCLEI)))[1]), 1)
        Finding.objects.create(engagement=self.eng, title='XSS', host='10.0.0.1', port=443, endpoint='/q')
        burp = b'<issues><issue><name>XSS</name><host ip="10.0.0.1">https://a.test</host><path>/q</path></issue></issues>'
        self.assertEqual(len(classify_import(self.eng, parse_burp_xml(burp))[1]), 1)

    def test_import_is_all_or_nothing(self):
        rows = [{'title': 'A', 'severity': 'low'}, {'title': 'B', 'severity': 'low'}]
        create = Finding.objects.create
        with patch.object(Finding.objects, 'create', side_effect=[create(engagement=self.eng, title='x'), RuntimeError]), \
                self.assertRaises(RuntimeError):
            commit_import(self.eng, self.user, 'csv', rows)
        self.assertFalse(self.eng.activity_logs.exists())

    def api(self, user, content, read_only=False, **data):
        client = APIClient()
        _, raw = APIKey.issue(user, 'ci', read_only=read_only)
        client.credentials(HTTP_AUTHORIZATION=f'ApiKey {raw}')
        return client.post(f'/api/v1/engagements/{self.eng.pk}/import/',
                           {'tool': 'sarif', 'file': SimpleUploadedFile('r.sarif', content), **data}, format='multipart')

    def test_api_import(self):
        dry = self.api(self.user, dump(SARIF), dry_run='true')
        self.assertEqual((dry.status_code, dry.data['would_create'], Finding.objects.count()), (200, 2, 0))
        first = self.api(self.user, dump(SARIF))
        self.assertEqual((first.status_code, first.data['created'], len(first.data['findings'])), (201, 2, 2))
        self.assertEqual(set(Finding.objects.values_list('review_state', 'tool_source')), {('draft', 'Trivy')})
        again = self.api(self.user, dump(SARIF))
        self.assertEqual((again.status_code, again.data['created'], again.data['duplicates']), (200, 0, 2))

    def test_api_import_of_csv_reports_skipped_rows(self):
        response = self.api(self.user, b'title,severity\nA,low\nB,odd\n', tool='csv')
        self.assertEqual((response.data['created'], response.data['errors'][0]['row']), (1, 3))

    def test_api_import_refusals(self):
        self.assertEqual(self.api(self.user, b'nope').status_code, 400)
        self.assertEqual(self.api(self.reviewer, dump(SARIF)).status_code, 403)
        self.assertEqual(self.api(self.user, dump(SARIF), read_only=True).status_code, 403)
        self.eng.members.all().delete()
        self.assertEqual(self.api(self.user, dump(SARIF)).status_code, 403)
        self.assertFalse(Finding.objects.exists())

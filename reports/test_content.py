"""What a report says, and what it must not say."""
import io
import signal
from datetime import date
from pathlib import Path

from django.core.files.base import ContentFile
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from PIL import Image
from reportlab import rl_config
from rest_framework.test import APIClient

from accounts.models import AuditLog, User
from engagements.models import AttackPath, AttackPathEdge, AttackPathNode, Engagement, EngagementMember
from vulns.models import Evidence, Finding
from vulns.services.retest import record_retest

from .generator import _attack_path_depths, generate_report_pdf
from .models import Report


@override_settings(MFA_REQUIRED_ROLES=[])
class ReportBase(TestCase):
    def setUp(self):
        cache.clear()
        self.lead = User.objects.create_user('lead', role='pentester')
        self.customer = User.objects.create_user('customer', role='client')
        self.eng = Engagement.objects.create(name='Assessment', engagement_type='webapp')
        EngagementMember.objects.create(engagement=self.eng, user=self.lead, role='lead')
        EngagementMember.objects.create(engagement=self.eng, user=self.customer, role='client')
        self.client.force_login(self.lead)

    def finding(self, title, state='approved', **fields):
        return Finding.objects.create(engagement=self.eng, title=title, review_state=state, description='D', **fields)

    def text(self, **options):
        """The words drawn on the pages."""
        compress, rl_config.pageCompression = rl_config.pageCompression, 0
        try:
            raw = generate_report_pdf(self.eng, **options).decode('latin-1')
        finally:
            rl_config.pageCompression = compress
        import re
        return ' '.join(re.sub(r'\\([()\\])', r'\1', part) for part in re.findall(r'\((.*?)(?<!\\)\) Tj', raw))


class ContentTests(ReportBase):
    def test_only_approved_findings_unless_a_draft_is_asked_for(self):
        self.finding('Approvedone')
        self.finding('Draftone', 'draft')
        self.finding('Ruledout', status='false_positive')
        text = self.text()
        self.assertIn('Approvedone', text)
        self.assertNotIn('Draftone', text)
        self.assertNotIn('WORKING DRAFT', text)
        draft = self.text(include_drafts=True)
        self.assertIn('Draftone', draft)
        self.assertIn('WORKING DRAFT', draft)
        self.assertNotIn('Ruledout', draft)

    def test_contents_list_only_sections_that_exist(self):
        self.finding('One')
        for kind, first, missing in (('full', '1. Executive summary', None), ('technical', '1. Scope', 'Executive summary'),
                                     ('executive', '1. Executive summary', 'Detailed findings')):
            text = self.text(report_type=kind)
            self.assertEqual(text.count(first), 2, kind)
            self.assertEqual(text.count('Remediation plan'), 2, kind)
            if missing:
                self.assertNotIn(missing, text)

    def test_special_characters_are_shown_as_written(self):
        self.finding('A & B <b>', host='x', endpoint='/a?b=1&c=2', cwe_id='CWE-1 & 2', url='https://x.test/?a=1&b=' + 'z' * 900)
        self.eng.client = None
        text = self.text()
        self.assertIn('/a?b=1&c=2', text.replace(' ', ''))
        self.assertNotIn('&amp;', text)

    def test_awkward_markdown_does_not_break_the_report(self):
        for body in ('[x](#section) [y](page)', '| a |\n|---|\n| ' + 'z ' * 6000 + ' |', '**a [b** c](https://x.test)', '&#0; \x01'):
            with self.subTest(body[:20]):
                Finding.objects.all().delete()
                self.finding('T', proof_of_concept=body)
                self.assertTrue(generate_report_pdf(self.eng))

    def test_evidence_and_retests(self):
        finding = self.finding('One', status='remediated')
        picture = io.BytesIO()
        Image.new('RGBA', (3000, 1200), (200, 30, 30, 120)).save(picture, 'PNG')
        for name, content in (('shot.png', picture.getvalue()), ('broken.png', b'not a picture'), ('log.txt', b'Seen (here) & there\n' * 90), ('old.txt', b'original words')):
            Evidence.objects.create(finding=finding, file=ContentFile(content, name), caption=name)
        record_retest(actor=self.lead, finding=finding, outcome='still_present', notes='internalnote', performed_on=date(2026, 5, 4))
        Finding.objects.update(review_state='approved')
        changed = finding.evidence.get(caption='old.txt')
        Path(changed.file.path).write_bytes(b'tampered words')
        text = self.text()
        self.assertIn('Seen (here) & there', text)
        self.assertIn(finding.evidence.get(caption='log.txt').sha256, text)
        self.assertIn('no longer matches', text)
        self.assertNotIn('tampered words', text)
        self.assertIn('May 04, 2026: Still present', text)
        self.assertNotIn('internalnote', text)
        self.assertLess(len(generate_report_pdf(self.eng)), 1_000_000)

    def test_attack_paths(self):
        self.eng.engagement_type = 'red_team'
        self.eng.save()
        self.finding('One')
        draft = self.finding('Secretdraft', 'draft')
        for name, shared in (('Sharedpath', True), ('Hiddenpath', False)):
            path = AttackPath.objects.create(engagement=self.eng, name=name, shared_with_client=shared)
            a, b = (AttackPathNode.objects.create(path=path, label=label) for label in 'ab')
            AttackPathEdge.objects.create(path=path, from_node=a, to_node=b, technique='Phish', finding=draft)
        text = self.text()
        self.assertIn('Sharedpath', text)
        self.assertNotIn('Hiddenpath', text)
        self.assertNotIn('Secretdraft', text)
        self.assertIn('Hiddenpath', self.text(include_drafts=True))

    def test_looped_attack_path_ends(self):
        class Row:
            def __init__(self, **fields):
                self.__dict__.update(fields)
        nodes = [Row(pk=n) for n in (1, 2, 3)]
        edges = [Row(from_node_id=a, to_node_id=b) for a, b in ((1, 2), (2, 3), (3, 2))]
        signal.signal(signal.SIGALRM, lambda *args: self.fail('never finished'))
        signal.alarm(5)
        try:
            _attack_path_depths(nodes, edges)
        finally:
            signal.alarm(0)


class PublishingTests(ReportBase):
    def generate(self, **data):
        return self.client.post(reverse('reports:generate', args=[self.eng.pk]), {'report_type': 'full', **data}, follow=True)

    def test_a_report_never_claims_nothing_was_found_while_findings_wait(self):
        self.finding('One', 'in_review')
        self.assertContains(self.generate(), 'No finding is approved yet')
        self.assertFalse(Report.objects.exists())
        self.finding('Two')
        self.assertContains(self.generate(), '1 finding was left out')
        self.assertTrue(Report.objects.get().approved_only)

    def test_working_draft_cannot_be_published(self):
        self.finding('One', 'draft')
        self.assertContains(self.generate(include_drafts='on'), 'Working draft')
        report = Report.objects.get()
        response = self.client.post(reverse('reports:publish', args=[report.pk]), {'action': 'publish', 'acknowledged': 'on'}, follow=True)
        self.assertContains(response, 'not approved')
        report.refresh_from_db()
        self.assertIsNone(report.published_at)

    def test_preview_checks_its_options(self):
        url = reverse('reports:preview', args=[self.eng.pk])
        for query, status in (('', 200), ('?type=nonsense', 400), ('?template=not-an-id', 400)):
            self.assertEqual(self.client.get(url + query).status_code, status, query)

    def test_rate_limit(self):
        self.finding('One')
        for _ in range(5):
            self.generate()
        self.assertContains(self.generate(), 'Too many report generations')
        self.assertEqual(Report.objects.count(), 5)


class EvidenceApiTests(ReportBase):
    def test_download_follows_finding_visibility(self):
        finding = self.finding('One', 'draft')
        evidence = Evidence.objects.create(finding=finding, file=ContentFile(b'proof', 'p.txt'))
        api = APIClient()
        api.force_authenticate(self.lead)
        listed, = api.get(f'/api/v1/findings/{finding.pk}/evidence/').data
        self.assertEqual((listed['sha256'], '/' in listed['file']), (evidence.sha256, False))
        response = api.get(listed['download_url'])
        self.assertEqual(b''.join(response.streaming_content), b'proof')
        self.assertTrue(AuditLog.objects.filter(action='evidence_download', details__via='api').exists())
        other = self.finding('Other')
        self.assertEqual(api.get(f'/api/v1/findings/{other.pk}/evidence/{evidence.pk}/').status_code, 404)
        api.force_authenticate(self.customer)
        self.assertEqual(api.get(listed['download_url']).status_code, 404)
        Finding.objects.filter(pk=finding.pk).update(review_state='approved')
        response = api.get(listed['download_url'])
        self.assertEqual(response.status_code, 200)
        b''.join(response.streaming_content)
        api.force_authenticate(self.lead)
        evidence.file.storage.delete(evidence.file.name)
        self.assertEqual(api.get(listed['download_url']).status_code, 404)
        self.assertEqual(self.client.get(reverse('vulns:evidence_download', args=[evidence.pk])).status_code, 404)

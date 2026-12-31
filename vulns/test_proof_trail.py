"""Severity provenance, evidence-bound approval and append-only retests."""
import importlib
import json
from datetime import timedelta

from django.apps import apps
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.files.base import ContentFile
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from accounts.models import User
from engagements.models import ActivityLog, Engagement, EngagementMember
from reports.generator import generate_report_pdf
from .models import Evidence, Finding, RetestAttempt
from .services.imports import classify_import, commit_import, parse_csv_findings
from .services.merge import merge_findings
from .services.retest import record_retest
from .parsers import parse_nessus_xml, parse_nuclei_json

VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'


@override_settings(MFA_REQUIRED_ROLES=[])
class Base(TestCase):
    def setUp(self):
        self.lead = User.objects.create_user('lead', role='pentester')
        self.customer = User.objects.create_user('customer', role='client')
        self.eng = Engagement.objects.create(name='E', created_by=self.lead)
        EngagementMember.objects.create(engagement=self.eng, user=self.lead, role='lead')
        EngagementMember.objects.create(engagement=self.eng, user=self.customer, role='client')

    def finding(self, **kwargs):
        return Finding.objects.create(**{'engagement': self.eng, 'title': 'F', 'description': 'd', **kwargs})

    def attach(self, finding):
        return Evidence.objects.create(finding=finding, uploaded_by=self.lead,
                                       file=ContentFile(b'proof', name='proof.txt'))


class SeverityTests(Base):
    def load(self, rows, tool='csv'):
        commit_import(self.eng, self.lead, tool, classify_import(self.eng, rows)[0])

    def csv(self, text):
        rows, errors, header_errors = parse_csv_findings(text.encode())
        self.assertEqual((errors, header_errors), ([], []))
        self.load(rows)

    def test_csv_rating_and_score_survive_import_and_later_saves(self):
        self.csv('title,severity,cvss_score\nRCE,critical,9.8\nSQLi,high,\n')
        rce, sqli = Finding.objects.get(title='RCE'), Finding.objects.get(title='SQLi')
        self.assertEqual((rce.severity, rce.cvss_score), ('critical', 9.8))
        self.assertEqual((sqli.severity, sqli.cvss_score, sqli.cvss_vector_string), ('high', None, ''))
        self.assertEqual((rce.due_date - rce.created_at.date()).days, Finding.SLA_DAYS['critical'])
        rce.status = 'confirmed'
        rce.save()
        rce.refresh_from_db()
        self.assertEqual((rce.severity, rce.cvss_score), ('critical', 9.8))

    def test_metrics_take_over_from_a_stated_rating(self):
        self.csv('title,severity\nRCE,low\n')
        finding = Finding.objects.get()
        finding.confidentiality_impact = finding.integrity_impact = finding.availability_impact = 'H'
        finding.save()
        self.assertEqual((finding.severity, finding.cvss_score, finding.severity_basis), ('critical', 9.8, 'cvss'))

    def test_csv_vector_round_trips_and_bad_values_are_reported(self):
        self.csv(f'title,severity,cvss_vector_string\nRCE,low,{VECTOR}\n')
        self.assertEqual(Finding.objects.get().cvss_vector_string, VECTOR)
        self.assertEqual(Finding.objects.get().severity, 'critical')
        for bad in ('A,high,,CVSS:3.1/AV:Z', 'A,high,42,', 'A,high,nan,'):
            _, errors, _ = parse_csv_findings(f'title,severity,cvss_score,cvss_vector_string\n{bad}\n'.encode())
            self.assertEqual(len(errors), 1, bad)

    def test_scanner_ratings_are_kept_and_only_supplied_vectors_are_used(self):
        items = [{'info': {'name': s, 'severity': s}, 'host': 'h'} for s in Finding.Severity.values]
        items.append({'info': {'name': 'cve', 'severity': 'low', 'classification': {'cvss-metrics': VECTOR}}, 'host': 'h'})
        self.load(parse_nuclei_json(json.dumps(items).encode()), 'nuclei')
        for severity in Finding.Severity.values:
            finding = Finding.objects.get(title=severity)
            self.assertEqual((finding.severity, finding.cvss_vector_string), (severity, ''))
        self.assertEqual(Finding.objects.get(title='cve').severity, 'critical')

    def test_nessus_vector_is_used(self):
        xml = f'''<NessusClientData_v2><Report><ReportHost name="h"><ReportItem port="443" severity="4" pluginName="P">
            <risk_factor>Critical</risk_factor><cvss3_vector>{VECTOR}</cvss3_vector></ReportItem></ReportHost></Report></NessusClientData_v2>'''
        self.load([{k: v for k, v in row.items()} for row in parse_nessus_xml(xml.encode())], 'nessus')
        self.assertEqual(Finding.objects.get().cvss_score, 9.8)

    def test_api_rating_is_kept_and_changing_it_withdraws_approval(self):
        api = APIClient()
        api.force_authenticate(self.lead)
        response = api.post('/api/v1/findings/', {'engagement': str(self.eng.pk), 'title': 'T', 'description': 'd', 'severity': 'high'})
        self.assertEqual((response.status_code, response.data['severity']), (201, 'high'))
        Finding.objects.update(review_state='approved')
        response = api.patch(f"/api/v1/findings/{response.data['id']}/", {'severity': 'low'}, format='json')
        self.assertEqual((response.data['severity'], response.data['review_state']), ('low', 'draft'))

    def test_report_and_pages_render_an_unscored_finding(self):
        self.csv('title,severity\nSQLi,high\n')
        self.assertTrue(generate_report_pdf(self.eng))
        self.client.force_login(self.lead)
        for url in (Finding.objects.get().get_absolute_url(), reverse('vulns:list', args=[self.eng.pk]),
                    reverse('dashboard:home') + '?queue=attention'):
            self.assertContains(self.client.get(url), 'Not scored')


class EvidenceReviewTests(Base):
    def setUp(self):
        super().setUp()
        self.f = self.finding(review_state='approved', reviewed_by=self.lead, reviewed_at=timezone.now())

    def approve(self):
        Finding.objects.filter(pk=self.f.pk).update(review_state='approved')

    def state(self):
        self.f.refresh_from_db()
        return self.f.review_state

    def test_adding_changing_and_deleting_evidence_withdraw_approval(self):
        evidence = self.attach(self.f)
        self.assertEqual(self.state(), 'draft')
        self.assertIsNone(self.f.reviewed_by)
        self.approve()
        evidence.caption = 'New claim'
        evidence.save()
        self.assertEqual(self.state(), 'draft')
        self.approve()
        evidence.delete(actor=self.lead)
        self.assertEqual(self.state(), 'draft')
        self.assertEqual(ActivityLog.objects.filter(action__startswith='Returned finding to draft').count(), 3)

    def test_marking_evidence_reviewed_keeps_approval(self):
        evidence = self.attach(self.f)
        self.approve()
        evidence.reviewed = True
        evidence.save(update_fields=['reviewed'])
        self.assertEqual(self.state(), 'approved')

    def test_uploading_through_the_page_explains_the_change(self):
        self.client.force_login(self.lead)
        response = self.client.post(self.f.get_absolute_url(), {
            'upload_evidence': '1', 'file': ContentFile(b'x', name='x.txt')}, follow=True)
        self.assertContains(response, 'This finding is a draft again')

    def test_deleting_a_finding_with_evidence_still_works(self):
        self.attach(self.f)
        self.f.delete()
        self.assertFalse(Evidence.objects.exists())


class RetestTests(Base):
    def setUp(self):
        super().setUp()
        self.f = self.finding(status='remediated')

    def test_every_attempt_is_kept_and_status_follows_the_latest(self):
        record_retest(actor=self.lead, finding=self.f, outcome='still_present', notes='first')
        self.f.refresh_from_db()
        self.assertEqual(self.f.status, 'confirmed')
        record_retest(actor=self.lead, finding=self.f, outcome='fixed', notes='second')
        self.f.refresh_from_db()
        self.assertEqual((self.f.status, self.f.retest_status, self.f.retest_notes), ('remediated', 'fixed', 'second'))
        self.assertEqual(list(self.f.retests.values_list('notes', flat=True)), ['first', 'second'])

    def test_a_second_fix_returns_to_the_retest_queue(self):
        record_retest(actor=self.lead, finding=self.f, outcome='still_present')
        self.f.refresh_from_db()
        self.assertFalse(Finding.objects.filter(Finding.READY_TO_RETEST).exists())
        self.f.status = 'remediated'
        self.f.save()
        self.assertEqual(self.f.proof_trail[3], {'name': 'Verify', 'state': 'active', 'detail': 'Ready to retest again'})
        self.client.force_login(self.lead)
        self.assertContains(self.client.get(reverse('vulns:list', args=[self.eng.pk]) + '?retest=ready'), self.f.get_absolute_url())
        self.assertEqual(self.client.get(reverse('dashboard:home') + '?queue=retest').context['page_obj'].paginator.count, 1)

    def test_reopening_a_verified_fix_needs_a_new_retest(self):
        record_retest(actor=self.lead, finding=self.f, outcome='fixed')
        self.f.refresh_from_db()
        self.f.status = 'confirmed'
        self.f.save(update_fields=['status'])
        self.f.refresh_from_db()
        self.assertEqual((self.f.retest_status, self.f.retests.count()), ('not_retested', 1))

    def test_attempts_cannot_be_edited(self):
        attempt = record_retest(actor=self.lead, finding=self.f, outcome='fixed')
        attempt.outcome = 'still_present'
        with self.assertRaises(ValidationError):
            attempt.save()

    def test_clients_cannot_record(self):
        with self.assertRaises(PermissionDenied):
            record_retest(actor=self.customer, finding=self.f, outcome='fixed')

    def test_api_adds_attempts_and_findings_cannot_bypass_the_history(self):
        api = APIClient()
        api.force_authenticate(self.lead)
        url = f'/api/v1/findings/{self.f.pk}/'
        self.assertEqual(api.post(url + 'retests/', {'outcome': 'fixed'}).status_code, 201)
        future = timezone.localdate() + timedelta(days=2)
        self.assertEqual(api.post(url + 'retests/', {'outcome': 'fixed', 'performed_on': future}).status_code, 400)
        api.patch(url, {'retest_status': 'still_present'}, format='json')
        self.assertEqual(api.get(url).data['retest_status'], 'fixed')
        self.assertEqual(len(api.get(url + 'retests/').data), 1)
        self.f.review_state = 'approved'
        self.f.save()
        api.force_authenticate(self.customer)
        self.assertEqual(api.post(url + 'retests/', {'outcome': 'fixed'}).status_code, 403)
        self.assertNotIn('notes', api.get(url + 'retests/').data[0])

    def test_merge_keeps_attempts(self):
        record_retest(actor=self.lead, finding=self.f, outcome='fixed')
        target = self.finding(title='Target')
        merge_findings(self.f, target, self.lead)
        self.assertEqual(target.retests.count(), 1)

    def test_migration_copies_the_latest_retest(self):
        Finding.objects.filter(pk=self.f.pk).update(retest_status='fixed', retest_notes='old')
        importlib.import_module('vulns.migrations.0014_copy_latest_retest').copy_latest_retest(apps, None)
        self.assertEqual(RetestAttempt.objects.get().notes, 'old')

    def test_proof_trail_states(self):
        states = lambda: [step['state'] for step in Finding.objects.get(pk=self.f.pk).proof_trail]
        self.assertEqual(states(), ['todo', 'todo', 'done', 'active'])
        self.attach(self.f)
        record_retest(actor=self.lead, finding=self.f, outcome='still_present')
        self.assertEqual(states(), ['done', 'todo', 'todo', 'failed'])
        Finding.objects.update(status='accepted', review_state='approved')
        self.assertEqual(states(), ['done', 'done', 'skipped', 'skipped'])

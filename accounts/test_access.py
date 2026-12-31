"""Who a person is, and what that lets them reach."""
from django.core.files.base import ContentFile
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django_otp.plugins.otp_totp.models import TOTPDevice

from credentials.models import Credential
from engagements.models import ActivityLog, AttackPath, Engagement, EngagementMember, Invitation
from recon.models import DiscoveredHost
from vulns.models import Evidence, Finding, FindingTemplate

from .models import APIKey, AuditLog, User
from .net import client_ip


class ClientIPTests(SimpleTestCase):
    def ip(self, forwarded):
        return client_ip(RequestFactory().get('/', HTTP_X_FORWARDED_FOR=forwarded, REMOTE_ADDR='10.0.0.1'))

    def test_forwarded_header_ignored_without_a_trusted_proxy(self):
        self.assertEqual(self.ip('1.2.3.4'), '10.0.0.1')

    @override_settings(TRUSTED_PROXY_COUNT=1)
    def test_only_the_entry_our_proxy_added_counts(self):
        self.assertEqual(self.ip('6.6.6.6, 1.2.3.4'), '1.2.3.4')
        self.assertEqual(self.ip(''), '10.0.0.1')


class Base(TestCase):
    def setUp(self):
        self.lead = User.objects.create_user('lead', password='x', role='pentester', email='lead@corp.test')
        self.eng = Engagement.objects.create(name='Acme', engagement_type='red_team')
        EngagementMember.objects.create(engagement=self.eng, user=self.lead, role='lead')

    def member(self, name, engagement_role, global_role='client'):
        user = User.objects.create_user(name, password='x', role=global_role)
        EngagementMember.objects.create(engagement=self.eng, user=user, role=engagement_role)
        return user

    def invite(self, email, role='pentester'):
        self.client.force_login(self.lead)
        return self.client.post(reverse('engagements:invite', args=[self.eng.pk]),
                                {'email': email, 'role': role}, follow=True)


@override_settings(MFA_REQUIRED_ROLES=[])
class EmailIdentityTests(Base):
    def test_a_person_cannot_claim_another_email(self):
        mallory = User.objects.create_user('mallory', role='client')
        self.client.force_login(mallory)
        self.client.post(reverse('accounts:profile'), {'first_name': 'M', 'email': 'alice@corp.test'})
        self.invite('alice@corp.test', 'lead')
        self.assertIsNone(self.eng.get_user_role(mallory))
        self.assertEqual(Invitation.objects.get().status, 'pending')

    def test_ambiguous_email_adds_nobody(self):
        for name in ('a', 'b'):
            User.objects.create_user(name, email='dup@corp.test')
        self.assertContains(self.invite('dup@corp.test'), 'More than one account')
        self.assertEqual(self.eng.members.count(), 1)

    def test_match_ignores_case_and_names_the_account(self):
        bob = User.objects.create_user('bob', email='Bob@Corp.test')
        self.assertContains(self.invite('bob@corp.test'), 'Added bob (bob@corp.test)')
        self.assertEqual(self.eng.get_user_role(bob), 'pentester')

    def test_admin_cannot_save_a_duplicate_email(self):
        admin = User.objects.create_user('root', role='admin')
        self.client.force_login(admin)
        response = self.client.post(reverse('accounts:user_create'), {
            'username': 'copy', 'email': 'LEAD@corp.test', 'role': 'client', 'is_active': 'on',
            'password1': 'Str0ngPass!xyz', 'password2': 'Str0ngPass!xyz'})
        self.assertContains(response, 'already uses this email')

    def test_invitation_works_once(self):
        carol = User.objects.create_user('carol')
        invitation = Invitation.objects.create(engagement=self.eng, email='carol@corp.test', role='pentester')
        User.objects.filter(pk=carol.pk).update(email='carol@corp.test')
        self.client.force_login(carol)
        url = reverse('engagements:accept_invitation', args=[invitation.token])
        self.assertEqual(self.client.get(url).status_code, 302)
        self.assertEqual(self.client.get(url).status_code, 404)

    @override_settings(EMAIL_BACKEND='django.core.mail.backends.smtp.EmailBackend', EMAIL_HOST='127.0.0.1', EMAIL_PORT=1)
    def test_undelivered_invitation_is_reported_and_only_admins_get_the_link(self):
        with self.assertLogs('engagements.views', 'ERROR'):
            response = self.invite('new@corp.test')
        token = str(Invitation.objects.get().token)
        self.assertContains(response, 'could not be sent')
        self.assertNotContains(response, token)
        self.client.force_login(User.objects.create_user('root', role='admin'))
        self.assertContains(self.client.get(reverse('engagements:detail', args=[self.eng.pk])), token)


class MFAPolicyTests(Base):
    def test_invited_lead_must_set_up_mfa(self):
        self.client.force_login(self.member('invited', 'lead'))
        response = self.client.get(reverse('credentials:list', args=[self.eng.pk]))
        self.assertRedirects(response, reverse('accounts:mfa_setup'), fetch_redirect_response=False)

    def test_plain_client_does_not(self):
        self.client.force_login(self.member('customer', 'client'))
        self.assertEqual(self.client.get(reverse('engagements:detail', args=[self.eng.pk])).status_code, 200)

    def test_api_key_needs_an_enrolled_owner(self):
        _, raw = APIKey.issue(self.lead, 'ci')
        call = lambda: self.client.get('/api/v1/engagements/', HTTP_AUTHORIZATION=f'ApiKey {raw}').status_code
        self.assertEqual(call(), 401)
        TOTPDevice.objects.create(user=self.lead, confirmed=True)
        self.assertEqual(call(), 200)


@override_settings(MFA_REQUIRED_ROLES=[])
class AdminAccountTests(Base):
    def setUp(self):
        super().setUp()
        self.admin = User.objects.create_user('root', role='admin')
        self.client.force_login(self.admin)

    def edit(self, **changes):
        return self.client.post(reverse('accounts:user_edit', args=[self.admin.pk]),
                                {'username': 'root', 'role': 'admin', 'is_active': 'on', **changes})

    def test_last_admin_cannot_step_down(self):
        self.assertContains(self.edit(role='client'), 'only active admin')
        self.assertContains(self.edit(is_active=''), 'only active admin')
        User.objects.create_user('second', role='admin')
        self.assertEqual(self.edit(role='pentester').status_code, 302)

    def test_mfa_reset(self):
        TOTPDevice.objects.create(user=self.lead, confirmed=True)
        self.client.post(reverse('accounts:user_reset_mfa', args=[self.lead.pk]))
        self.assertFalse(TOTPDevice.objects.filter(user=self.lead).exists())
        self.assertTrue(AuditLog.objects.filter(action='mfa_reset', target='lead').exists())

    def test_mfa_reset_refused_for_self_and_non_admins(self):
        TOTPDevice.objects.create(user=self.admin, confirmed=True, name='mine')
        # An enrolled session has to be verified, so check the view through the request factory path.
        from django.contrib.messages.storage.fallback import FallbackStorage
        from .views import user_reset_mfa
        for actor in (self.admin, self.lead):
            request = RequestFactory().post('/')
            request.user, request.session = actor, self.client.session
            request._messages = FallbackStorage(request)
            user_reset_mfa(request, pk=self.admin.pk)
        self.assertTrue(TOTPDevice.objects.filter(user=self.admin).exists())


@override_settings(MFA_REQUIRED_ROLES=[])
class APIKeyScopeTests(Base):
    def issue(self, **data):
        self.client.force_login(self.lead)
        self.client.post(reverse('accounts:api_key_create'), {'name': 'k', **data})
        return APIKey.objects.first()

    def test_expiry_and_access_choices(self):
        key = self.issue(expires='30', access='read')
        self.assertTrue(key.read_only)
        self.assertEqual((key.expires_at - timezone.now()).days, 29)
        self.assertIsNone(self.issue(expires='never', access='write').expires_at)
        before = APIKey.objects.count()
        self.issue(expires='forever')
        self.assertEqual(APIKey.objects.count(), before)

    def test_read_only_key_cannot_write_or_reveal(self):
        _, raw = APIKey.issue(self.lead, 'ci', read_only=True)
        auth = {'HTTP_AUTHORIZATION': f'ApiKey {raw}'}
        credential = Credential(engagement=self.eng, username='svc')
        credential.set_secret('hunter2')
        credential.save()
        url = f'/api/v1/credentials/{credential.pk}/'
        self.assertEqual(self.client.get(url, **auth).status_code, 200)
        self.assertEqual(self.client.get(url + '?reveal=true', **auth).status_code, 403)
        self.assertEqual(self.client.delete(url, **auth).status_code, 403)
        self.assertTrue(Credential.objects.filter(pk=credential.pk).exists())


@override_settings(MFA_REQUIRED_ROLES=[])
class EngagementRoleTests(Base):
    def setUp(self):
        super().setUp()
        self.finding = Finding.objects.create(engagement=self.eng, title='zz draft')
        self.host = DiscoveredHost.objects.create(engagement=self.eng, hostname='zz-db.corp.test')
        Credential.objects.create(engagement=self.eng, username='zz-service')

    def search(self, user):
        self.client.force_login(user)
        return self.client.get(reverse('dashboard:search'), {'q': 'zz'})

    def test_search_follows_the_role_on_each_engagement(self):
        response = self.search(self.member('elsewhere', 'client', 'pentester'))
        for hidden in ('zz draft', 'zz-db', 'zz-service'):
            self.assertNotContains(response, hidden)
        response = self.search(self.member('invited', 'lead'))
        for shown in ('zz draft', 'zz-db', 'zz-service'):
            self.assertContains(response, shown)

    def test_clients_cannot_read_form_helpers(self):
        template = FindingTemplate.objects.create(name='t', title='t')
        urls = [reverse('vulns:api_host', args=[self.host.pk]), reverse('vulns:api_template', args=[template.pk])]
        for user, status in ((self.member('c', 'client'), 403), (self.lead, 200)):
            self.client.force_login(user)
            for url in urls:
                self.assertEqual(self.client.get(url).status_code, status)

    def test_attack_path_reaches_clients_only_when_a_lead_shares_it(self):
        path = AttackPath.objects.create(engagement=self.eng, name='Route')
        url = reverse('engagements:attack_path_detail', args=[self.eng.pk, path.pk])
        customer, tester = self.member('c', 'client'), self.member('t', 'pentester')
        self.client.force_login(customer)
        self.assertEqual(self.client.get(url).status_code, 404)
        self.assertNotContains(self.client.get(reverse('engagements:attack_path_list', args=[self.eng.pk])), 'Route')
        self.client.force_login(tester)
        self.client.post(url, {'name': 'Route', 'shared_with_client': 'on'})
        self.client.force_login(customer)
        self.assertEqual(self.client.get(url).status_code, 404)
        self.client.force_login(self.lead)
        self.client.post(url, {'name': 'Route', 'shared_with_client': 'on'})
        self.client.force_login(customer)
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_reviewer_cannot_add_evidence(self):
        self.client.force_login(self.member('r', 'reviewer'))
        self.client.post(reverse('vulns:detail', args=[self.finding.pk]),
                         {'upload_evidence': '1', 'file': SimpleUploadedFile('a.txt', b'x')})
        self.assertFalse(self.finding.evidence.exists())


@override_settings(MFA_REQUIRED_ROLES=[])
class EvidenceIntegrityTests(Base):
    def setUp(self):
        super().setUp()
        self.finding = Finding.objects.create(engagement=self.eng, title='T' * 300)
        self.evidence = Evidence.objects.create(
            finding=self.finding, uploaded_by=self.lead, file=ContentFile(b'proof', 'proof.txt'))

    def test_a_changed_or_missing_file_is_noticed(self):
        self.assertEqual(len(self.evidence.sha256), 64)
        self.assertEqual(self.evidence.integrity, 'intact')
        with open(self.evidence.file.path, 'wb') as handle:
            handle.write(b'edited')
        self.assertEqual(Evidence.objects.get().integrity, 'changed')
        self.evidence.file.storage.delete(self.evidence.file.name)
        self.assertEqual(Evidence.objects.get().integrity, 'missing')

    def test_deleting_the_finding_removes_files_and_leaves_a_record(self):
        storage, name = self.evidence.file.storage, self.evidence.file.name
        self.client.force_login(self.lead)
        with self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse('vulns:delete', args=[self.finding.pk]))
        self.assertFalse(storage.exists(name))
        entry = AuditLog.objects.get(action='finding_delete')
        self.assertEqual(entry.details['evidence'], 1)
        self.assertLessEqual(len(ActivityLog.objects.first().action), 200)

    def test_file_survives_a_rolled_back_delete(self):
        storage, name = self.evidence.file.storage, self.evidence.file.name
        with self.captureOnCommitCallbacks(execute=False):
            self.evidence.delete()
        self.assertTrue(storage.exists(name))


@override_settings(MFA_REQUIRED_ROLES=[])
class FilterTests(Base):
    def test_bad_filters_show_nothing_instead_of_failing(self):
        self.client.force_login(self.lead)
        self.assertEqual(self.client.get(reverse('engagements:list'), {'client': 'nope'}).status_code, 200)
        self.assertEqual(self.client.get(reverse('credentials:list', args=[self.eng.pk]), {'host': 'nope'}).status_code, 200)

    def test_page_links_keep_special_characters(self):
        self.client.force_login(self.lead)
        response = self.client.get(reverse('engagements:list'), {'q': 'a&b=c'})
        self.assertEqual(response.context['query_string'], 'q=a%26b%3Dc&')

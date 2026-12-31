import base64
import csv
from datetime import timedelta
from vulnex.exports import csv_cell
import io

from django.core import signing
from django.utils.crypto import constant_time_compare
from django.db import transaction
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST
from .mfa import mfa_required, verify_code

import qrcode
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login as auth_login, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView, LogoutView
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django_otp import user_has_device, login as otp_login
from django_otp.plugins.otp_static.models import StaticDevice, StaticToken
from django_otp.plugins.otp_totp.models import TOTPDevice

from .decorators import role_required
from .forms import (
    AdminUserForm,
    CustomAuthenticationForm,
    MFACodeForm,
    UserPasswordChangeForm,
    UserProfileForm,
)
from .models import APIKey, AuditLog, User


class CustomLoginView(LoginView):
    form_class = CustomAuthenticationForm
    template_name = 'accounts/login.html'

    def form_valid(self, form):
        user = form.get_user()
        if user_has_device(user, confirmed=True):
            # Defer auth_login() until the second factor is verified.
            self.request.session.cycle_key()
            self.request.session['mfa_pending_proof'] = signing.dumps(
                user.get_session_auth_hash(), salt='mfa-password-proof')
            self.request.session['mfa_pending_user_id'] = user.pk
            self.request.session['mfa_pending_backend'] = getattr(
                user, 'backend', 'django.contrib.auth.backends.ModelBackend',
            )
            self.request.session['mfa_next'] = self.get_success_url()
            return redirect('accounts:mfa_verify')
        return super().form_valid(form)

    def form_invalid(self, form):
        username = self.request.POST.get('username', '')[:150]
        AuditLog.record(
            actor=None,
            action=AuditLog.Action.LOGIN_FAILED,
            target=username,
            request=self.request,
        )
        return super().form_invalid(form)


class CustomLogoutView(LogoutView):
    next_page = '/accounts/login/'


@login_required
def profile(request):
    form = UserProfileForm(instance=request.user)
    password_form = UserPasswordChangeForm(request.user)
    if request.method == 'POST':
        # Which form was submitted? The password card's button carries
        # `name="change_password"`; the profile card's does not.
        if 'change_password' in request.POST:
            password_form = UserPasswordChangeForm(request.user, request.POST)
            if password_form.is_valid():
                user = password_form.save()
                # Keep the current session alive despite the hash rotation.
                update_session_auth_hash(request, user)
                AuditLog.record(
                    actor=request.user,
                    action=AuditLog.Action.PASSWORD_CHANGE,
                    target=request.user.username,
                    request=request,
                )
                messages.success(request, 'Password changed.')
                return redirect('accounts:profile')
        else:
            form = UserProfileForm(request.POST, instance=request.user)
            if form.is_valid():
                form.save()
                messages.success(request, 'Profile updated.')
                return redirect('accounts:profile')
    return render(request, 'accounts/profile.html', {
        'form': form,
        'password_form': password_form,
        'mfa_enabled': user_has_device(request.user, confirmed=True),
        'mfa_required': mfa_required(request.user),
    })


# ── MFA ──

def _qr_png_data_uri(totp_device):
    img = qrcode.make(totp_device.config_url)
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    return 'data:image/png;base64,' + base64.b64encode(buf.getvalue()).decode()


@never_cache
@login_required
@transaction.atomic
def mfa_setup(request):
    existing = TOTPDevice.objects.filter(user=request.user, confirmed=True).first()
    if existing:
        messages.info(request, 'MFA is already enabled.')
        return redirect('accounts:profile')

    device, _ = TOTPDevice.objects.select_for_update().get_or_create(
        user=request.user, confirmed=False,
        defaults={'name': 'default'},
    )

    if request.method == 'POST':
        form = MFACodeForm(request.POST)
        if form.is_valid():
            code = form.cleaned_data['code'].strip()
            if device.verify_token(code):
                device.confirmed = True
                device.save()
                otp_login(request, device)
                static_device, _ = StaticDevice.objects.get_or_create(
                    user=request.user, name='backup',
                )
                static_device.token_set.all().delete()
                backup_tokens = []
                for _ in range(8):
                    t = StaticToken.random_token()
                    static_device.token_set.create(token=t)
                    backup_tokens.append(t)
                static_device.confirmed = True
                static_device.save()
                AuditLog.record(
                    actor=request.user,
                    action=AuditLog.Action.MFA_ENABLED,
                    target=request.user.username,
                    request=request,
                )
                return render(request, 'accounts/mfa_backup_tokens.html', {
                    'tokens': backup_tokens,
                })
            form.add_error('code', 'Invalid code — try again.')
    else:
        form = MFACodeForm()

    return render(request, 'accounts/mfa_setup.html', {
        'form': form,
        'qr_data_uri': _qr_png_data_uri(device),
        'secret': device.key,
    })


@never_cache
def mfa_verify(request):
    pending_pk = request.session.get('mfa_pending_user_id')
    if not pending_pk:
        return redirect('accounts:login')

    try:
        user = User.objects.get(pk=pending_pk, is_active=True)
    except User.DoesNotExist:
        request.session.pop('mfa_pending_user_id', None)
        return redirect('accounts:login')

    try:
        proof = signing.loads(request.session.get('mfa_pending_proof', ''),
                              salt='mfa-password-proof', max_age=300)
        valid_proof = constant_time_compare(proof, user.get_session_auth_hash())
    except signing.BadSignature:
        valid_proof = False
    if not valid_proof:
        for key in ('mfa_pending_user_id', 'mfa_pending_backend', 'mfa_pending_proof', 'mfa_next'):
            request.session.pop(key, None)
        return redirect('accounts:login')

    if request.method == 'POST':
        form = MFACodeForm(request.POST)
        if form.is_valid():
            code = form.cleaned_data['code'].strip()
            matched = verify_code(user, code)
            if matched:
                user.backend = request.session.pop(
                    'mfa_pending_backend', 'django.contrib.auth.backends.ModelBackend',
                )
                auth_login(request, user)
                otp_login(request, matched)
                request.session.pop('mfa_pending_proof', None)
                next_url = request.session.pop('mfa_next', None) or settings.LOGIN_REDIRECT_URL
                request.session.pop('mfa_pending_user_id', None)
                return redirect(next_url)
            AuditLog.record(
                actor=None,
                action=AuditLog.Action.MFA_CHALLENGE_FAILED,
                target=user.username,
                request=request,
            )
            form.add_error('code', 'Invalid code.')
    else:
        form = MFACodeForm()

    return render(request, 'accounts/mfa_verify.html', {
        'form': form, 'pending_username': user.username,
    })


@never_cache
@login_required
def mfa_disable(request):
    if mfa_required(request.user):
        messages.error(
            request,
            'Your role requires MFA. Ask an admin to reset it if you need to re-enroll.',
        )
        return redirect('accounts:profile')
    if request.method == 'POST':
        TOTPDevice.objects.filter(user=request.user).delete()
        StaticDevice.objects.filter(user=request.user).delete()
        AuditLog.record(
            actor=request.user,
            action=AuditLog.Action.MFA_DISABLED,
            target=request.user.username,
            request=request,
        )
        messages.success(request, 'MFA disabled.')
        return redirect('accounts:profile')
    return render(request, 'accounts/mfa_disable.html')


# ── Admin user management ──

@login_required
@role_required('admin')
def user_list(request):
    users = list(User.objects.all().order_by('role', 'username'))
    mfa_user_ids = set(
        TOTPDevice.objects.filter(confirmed=True).values_list('user_id', flat=True)
    )
    for u in users:
        u.has_mfa = u.id in mfa_user_ids
    mfa_enabled = sum(1 for u in users if u.has_mfa)
    return render(request, 'accounts/user_list.html', {
        'users': users,
        'total_users': len(users),
        'mfa_enabled': mfa_enabled,
        'without_mfa': len(users) - mfa_enabled,
        'roles_count': len({u.role for u in users}),
    })


@login_required
@role_required('admin')
def user_create(request):
    if request.method == 'POST':
        form = AdminUserForm(request.POST)
        if form.is_valid():
            user = form.save(commit=False)
            user.set_password(form.cleaned_data['password1'])
            user.save()
            AuditLog.record(
                actor=request.user,
                action=AuditLog.Action.USER_CREATE,
                target=user.username,
                details={'role': user.role},
                request=request,
            )
            messages.success(request, f'User "{user.username}" created.')
            return redirect('accounts:user_list')
    else:
        form = AdminUserForm()
    return render(request, 'accounts/user_form.html', {
        'form': form, 'title': 'Create user',
    })


@login_required
@role_required('admin')
def user_edit(request, pk):
    target_user = get_object_or_404(User, pk=pk)
    if request.method == 'POST':
        old_role = target_user.role
        form = AdminUserForm(request.POST, instance=target_user)
        if form.is_valid():
            user = form.save(commit=False)
            pwd = form.cleaned_data.get('password1')
            if pwd:
                user.set_password(pwd)
            user.save()
            if old_role != user.role:
                AuditLog.record(
                    actor=request.user,
                    action=AuditLog.Action.USER_ROLE_CHANGE,
                    target=user.username,
                    details={'from': old_role, 'to': user.role},
                    request=request,
                )
            else:
                AuditLog.record(
                    actor=request.user,
                    action=AuditLog.Action.USER_UPDATE,
                    target=user.username,
                    details={'password_changed': bool(pwd)},
                    request=request,
                )
            messages.success(request, f'User "{user.username}" updated.')
            return redirect('accounts:user_list')
    else:
        form = AdminUserForm(instance=target_user)
    return render(request, 'accounts/user_form.html', {
        'form': form, 'title': f'Edit {target_user.username}', 'target_user': target_user,
        'has_mfa': user_has_device(target_user, confirmed=True),
    })


@login_required
@role_required('admin')
@require_POST
@transaction.atomic
def user_reset_mfa(request, pk):
    """Remove a user's second factor, for a lost phone. They enroll again."""
    target_user = get_object_or_404(User, pk=pk)
    if target_user == request.user:
        # A stolen admin session must not be able to drop its own second factor.
        messages.error(request, 'Ask another admin to reset your MFA.')
        return redirect('accounts:user_edit', pk=pk)
    TOTPDevice.objects.filter(user=target_user).delete()
    StaticDevice.objects.filter(user=target_user).delete()
    AuditLog.record(
        actor=request.user, action=AuditLog.Action.MFA_RESET,
        target=target_user.username, request=request,
    )
    messages.success(request, f'MFA reset for "{target_user.username}". They set it up again at next sign-in.')
    return redirect('accounts:user_edit', pk=pk)


@login_required
@role_required('admin')
def user_delete(request, pk):
    target_user = get_object_or_404(User, pk=pk)
    if target_user == request.user:
        messages.error(request, 'You cannot delete your own account.')
        return redirect('accounts:user_list')
    if request.method == 'POST':
        username = target_user.username
        target_user.delete()
        AuditLog.record(
            actor=request.user,
            action=AuditLog.Action.USER_DELETE,
            target=username,
            request=request,
        )
        messages.success(request, f'User "{username}" deleted.')
        return redirect('accounts:user_list')
    return render(request, 'accounts/user_confirm_delete.html', {'target_user': target_user})


# Maps audit actions to a timeline dot tone for the feed.
_AUDIT_TONE = {
    'login_failed': 'danger', 'login_locked': 'danger',
    'user_delete': 'danger', 'engagement_delete': 'danger',
    'credential_delete': 'danger', 'credential_reveal': 'warn',
    'client_deleted': 'danger', 'comment_delete': 'danger',
    'mfa_disabled': 'warn', 'mfa_reset': 'warn', 'finding_delete': 'danger',
    'mfa_enabled': 'success', 'login_success': 'success',
    'user_create': 'success', 'invitation_accepted': 'success',
    'api_key_issued': 'success', 'client_created': 'success',
}


def _audit_tone(action):
    return _AUDIT_TONE.get(action, 'accent')


@login_required
@role_required('admin')
def audit_log(request):
    logs_qs = AuditLog.objects.select_related('actor').all()
    action_filter = request.GET.get('action')
    if action_filter:
        logs_qs = logs_qs.filter(action=action_filter)

    if request.GET.get('export') == 'csv':
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = 'attachment; filename="vulnex_audit_log.csv"'
        writer = csv.writer(response)
        writer.writerow(['timestamp', 'actor', 'action', 'target', 'details'])
        for log in logs_qs[:5000]:
            writer.writerow([
                log.timestamp.isoformat(),
                csv_cell(log.actor.username) if log.actor else 'system',
                log.get_action_display(),
                csv_cell(log.target),
                log.details,
            ])
        return response

    logs = list(logs_qs[:500])
    for log in logs:
        log.tone = _audit_tone(log.action)
    return render(request, 'accounts/audit_log.html', {
        'logs': logs,
        'action_choices': AuditLog.Action.choices,
        'action_filter': action_filter,
    })


API_KEY_EXPIRY = [('30', '30 days'), ('90', '90 days'), ('365', '1 year'), ('never', 'Never')]


@never_cache
@login_required
def api_key_list(request):
    keys = APIKey.objects.filter(user=request.user)
    return render(request, 'accounts/api_key_list.html', {
        'keys': keys,
        'expiry_choices': API_KEY_EXPIRY,
        'new_raw_key': request.session.pop('new_api_key', None),
    })


@never_cache
@login_required
def api_key_create(request):
    if request.method != 'POST':
        return redirect('accounts:api_key_list')
    name = (request.POST.get('name') or '').strip()
    if not name:
        messages.error(request, 'API key name is required.')
        return redirect('accounts:api_key_list')
    days = request.POST.get('expires', '90')
    if days not in dict(API_KEY_EXPIRY):
        messages.error(request, 'Choose when the key expires.')
        return redirect('accounts:api_key_list')
    key, raw = APIKey.issue(
        user=request.user, name=name[:100],
        expires_at=timezone.now() + timedelta(days=int(days)) if days != 'never' else None,
        read_only=request.POST.get('access') == 'read',
    )
    AuditLog.record(
        actor=request.user,
        action=AuditLog.Action.API_KEY_ISSUED,
        target=str(key.pk),
        details={'name': key.name, 'prefix': key.key_prefix, 'read_only': key.read_only,
                 'expires_at': key.expires_at.isoformat() if key.expires_at else None},
        request=request,
    )
    # Stash the raw key in the session so it can be shown exactly once on the
    # next page render, then deleted by the list view on pop().
    request.session['new_api_key'] = raw
    messages.success(request, 'API key created. Copy it now — it will not be shown again.')
    return redirect('accounts:api_key_list')


@login_required
def api_key_revoke(request, pk):
    key = get_object_or_404(APIKey, pk=pk, user=request.user)
    if request.method != 'POST':
        return redirect('accounts:api_key_list')
    key.revoke()
    AuditLog.record(
        actor=request.user,
        action=AuditLog.Action.API_KEY_REVOKED,
        target=str(key.pk),
        details={'name': key.name, 'prefix': key.key_prefix},
        request=request,
    )
    messages.success(request, f'Revoked API key "{key.name}".')
    return redirect('accounts:api_key_list')

"""Who needs a second factor, and how a code is checked."""
from django.conf import settings
from django.db import transaction
from django_otp import devices_for_user


def mfa_required(user):
    """True if this account must have a second factor.

    Invited people keep the global role "client" but may be a lead, pentester
    or reviewer on an engagement, which opens recon and the credential vault.
    So the engagement roles count as well as the global one.
    """
    roles = set(getattr(settings, 'MFA_REQUIRED_ROLES', []))
    if not roles:
        return False
    if user.role in roles:
        return True
    if 'pentester' in roles:
        roles.add('lead')
    return user.memberships.filter(role__in=roles).exists()


def verify_code(user, code):
    """Check a code under a row lock, so concurrent requests cannot reuse it."""
    if not code:
        return None
    # Commit failed-attempt counters too; callers raise only after we return.
    with transaction.atomic():
        for device in devices_for_user(user, confirmed=True, for_verify=True):
            if device.verify_token(code):
                return device
    return None

"""The caller's address, for rate limits and login lockout."""
from django.conf import settings


def client_ip(request):
    """Return the address of the caller.

    X-Forwarded-For is written by the caller, except for the entries our own
    proxies append at the end. It is ignored unless TRUSTED_PROXY_COUNT says
    how many proxies are in front of the app.
    """
    hops = getattr(settings, 'TRUSTED_PROXY_COUNT', 0)
    if hops > 0:
        forwarded = [part.strip() for part in request.META.get('HTTP_X_FORWARDED_FOR', '').split(',') if part.strip()]
        if len(forwarded) >= hops:
            return forwarded[-hops]
    return request.META.get('REMOTE_ADDR', '')

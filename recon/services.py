"""Recon result persistence and job control, shared by requests and workers."""
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import DiscoveredHost, ReconScan, ScanPipeline

STALE_AFTER = timedelta(minutes=60)
STALE_MESSAGE = 'No worker finished this within an hour. The worker may have stopped. Run it again.'


def clean_for_json(value):
    """Drop null bytes, which PostgreSQL refuses in JSON and text."""
    if isinstance(value, str):
        return value.replace('\x00', '')
    if isinstance(value, list):
        return [clean_for_json(item) for item in value]
    if isinstance(value, dict):
        return {clean_for_json(key): clean_for_json(item) for key, item in value.items()}
    return value


def _port_key(port):
    if isinstance(port, dict):
        return port.get('port'), port.get('protocol') or 'tcp'
    return port, 'tcp'


def merge_ports(existing, new):
    """Add new ports and refresh what is known about old ones.

    A port is its number and protocol: 53/udp is not 53/tcp. An unknown service
    never replaces a known one.
    """
    merged = {_port_key(port): port for port in existing}
    for port in new:
        key = _port_key(port)
        old = merged.get(key)
        if isinstance(old, dict) and isinstance(port, dict):
            known = {name: value for name, value in port.items() if value not in ('', None, 'unknown')}
            merged[key] = {**old, **known}
        elif old is None or isinstance(port, dict):
            merged[key] = port
    return list(merged.values())


@transaction.atomic
def merge_host(engagement, scan, result):
    """Merge scan result into DiscoveredHost without overwriting other scan data."""
    if result.get('in_scope') is False:
        return
    if result.get('type'):
        # DNS rows describe many names. Only an A record says something about the host.
        if result['type'] != 'A':
            return
        result = {'hostname': result['hostname'], 'ip': result['value']}
    hostname = result.get('hostname') or result.get('host') or result.get('ip')
    if not hostname:
        return
    host, _ = DiscoveredHost.objects.select_for_update().get_or_create(
        engagement=engagement, hostname=hostname[:500], defaults={'scan': scan},
    )
    if 'sources' in result:
        # Someone else's report. It adds to the host and never replaces what a scan saw.
        host.passive = {
            'sources': sorted({*host.passive.get('sources', []), *result['sources']}),
            **{key: result.get(key) or host.passive.get(key) or empty
               for key, empty in (('reported', {}), ('network', {}), ('web', {}), ('cert_until', ''))},
            'seen_at': timezone.now().isoformat(),
        }
        host.ip_address = host.ip_address or result.get('ip') or None
        host.save()
        return
    if result.get('ip'):
        if host.is_unchecked or not host.ip_address:
            host.ip_address = result['ip']
        host.verified_at = timezone.now()
    host.ports = merge_ports(host.ports, result.get('ports') or [])
    known = {name.lower() for name in host.technologies}
    for name in result.get('technologies') or []:
        if name.lower() not in known:
            known.add(name.lower())
            host.technologies.append(name)
    host.save()


def finish_scan(scan, **changes):
    """Close a running scan. False if someone cancelled it in the meantime."""
    changes['completed_at'] = timezone.now()
    updated = ReconScan.objects.filter(pk=scan.pk, status=ReconScan.Status.RUNNING).update(**changes)
    scan.refresh_from_db()
    return bool(updated)


def expire_stale_jobs(engagement):
    """Fail jobs whose worker died, so they do not look alive forever."""
    limit = timezone.now() - STALE_AFTER
    failed = {'status': 'failed', 'error_message': STALE_MESSAGE, 'completed_at': timezone.now()}
    active = ('pending', 'running')
    engagement.scans.filter(status__in=active, created_at__lt=limit).update(**failed)
    # A long pipeline is alive as long as it keeps starting scans.
    engagement.scan_pipelines.filter(status__in=active, created_at__lt=limit).exclude(
        scans__created_at__gte=limit).update(**failed)


def cancel_job(job):
    """Stop a scan or pipeline. Results that arrive later are thrown away.

    A probe that is already on the wire finishes, but no new one starts.
    """
    active = ('pending', 'running')
    changes = {'status': 'cancelled', 'completed_at': timezone.now()}
    with transaction.atomic():
        cancelled = type(job).objects.filter(pk=job.pk, status__in=active).update(**changes)
        if cancelled and isinstance(job, ScanPipeline):
            job.scans.filter(status__in=active).update(**changes)
    return bool(cancelled)

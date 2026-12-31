from django.db import models
from django.conf import settings
from engagements.models import Engagement
import uuid


class ReconScan(models.Model):
    class ScanType(models.TextChoices):
        PASSIVE = 'passive', 'Passive Recon'
        PORT_SCAN = 'port_scan', 'Port Scan'
        SUBDOMAIN = 'subdomain', 'Subdomain Enumeration'
        TECH_DETECT = 'tech_detect', 'Technology Detection'
        DIR_BRUTE = 'dir_brute', 'Directory Bruteforce'
        DNS_ENUM = 'dns_enum', 'DNS Enumeration'
        WHOIS = 'whois', 'WHOIS Lookup'

    class Status(models.TextChoices):
        PENDING = 'pending', 'Pending'
        RUNNING = 'running', 'Running'
        COMPLETED = 'completed', 'Completed'
        FAILED = 'failed', 'Failed'
        CANCELLED = 'cancelled', 'Cancelled'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(Engagement, on_delete=models.CASCADE, related_name='scans')
    pipeline = models.ForeignKey(
        'ScanPipeline', on_delete=models.SET_NULL,
        null=True, blank=True, related_name='scans',
        help_text='Pipeline this scan was created by (null for ad-hoc scans).',
    )
    scan_type = models.CharField(max_length=20, choices=ScanType.choices)
    target = models.CharField(max_length=500)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)
    options = models.JSONField(default=dict, blank=True, help_text='Scan options as JSON')

    # Results
    raw_output = models.TextField(blank=True)
    parsed_results = models.JSONField(default=list, blank=True)
    error_message = models.TextField(blank=True)

    # Meta
    started_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self) -> str:
        return f"{self.get_scan_type_display()} — {self.target}"  # type: ignore[attr-defined]

    @property
    def duration(self):
        if self.started_at and self.completed_at:
            delta = self.completed_at - self.started_at
            return str(delta).split('.')[0]
        return None

    @property
    def result_count(self):
        """How many things were found: ports, paths, names or records."""
        total = 0
        for result in self.parsed_results if isinstance(self.parsed_results, list) else []:
            if 'ports' in result:
                total += len(result['ports'])
            elif 'directories' in result:
                total += len(result['directories'])
            elif 'note' not in result and result.get('type') not in ('INFO', 'CHECK', 'SOURCE'):
                total += 1
        return total

    @property
    def is_active(self):
        return self.status in (self.Status.PENDING, self.Status.RUNNING)


class DiscoveredHost(models.Model):
    """Hosts/subdomains discovered during recon."""
    engagement = models.ForeignKey(Engagement, on_delete=models.CASCADE, related_name='discovered_hosts')
    scan = models.ForeignKey(ReconScan, on_delete=models.CASCADE, related_name='hosts', null=True)
    hostname = models.CharField(max_length=500)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    ports = models.JSONField(default=list, blank=True)
    technologies = models.JSONField(default=list, blank=True)
    notes = models.TextField(blank=True)
    passive = models.JSONField(
        default=dict, blank=True,
        help_text='What outside services report about this host. Not confirmed by a scan.')
    verified_at = models.DateTimeField(null=True, blank=True, help_text='When a scan last reached or resolved this host.')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['hostname']
        unique_together = ['engagement', 'hostname']

    @property
    def is_unchecked(self):
        return bool(self.passive) and self.verified_at is None

    def __str__(self):
        return self.hostname


class ScheduledScan(models.Model):
    """Recurring scan that runs on a cron schedule via Celery Beat."""

    class Frequency(models.TextChoices):
        HOURLY = 'hourly', 'Every hour'
        DAILY = 'daily', 'Daily'
        WEEKLY = 'weekly', 'Weekly'
        MONTHLY = 'monthly', 'Monthly'

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(Engagement, on_delete=models.CASCADE, related_name='scheduled_scans')
    scan_type = models.CharField(max_length=20, choices=ReconScan.ScanType.choices)
    target = models.CharField(max_length=500)
    frequency = models.CharField(max_length=20, choices=Frequency.choices, default=Frequency.DAILY)
    is_active = models.BooleanField(default=True)

    # Link to django-celery-beat PeriodicTask
    periodic_task_name = models.CharField(max_length=200, blank=True)

    # Tracking
    last_run = models.DateTimeField(null=True, blank=True)
    run_count = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"[{self.get_frequency_display()}] {self.get_scan_type_display()} on {self.target}"


class ScanPipeline(models.Model):
    """Chain multiple scan types to run sequentially on a target.
    e.g. subdomain enum → port scan each subdomain → tech detect each host.
    """

    class Status(models.TextChoices):
        PENDING = 'pending', 'Pending'
        RUNNING = 'running', 'Running'
        COMPLETED = 'completed', 'Completed'
        PARTIAL = 'partial', 'Finished with errors'
        FAILED = 'failed', 'Failed'
        CANCELLED = 'cancelled', 'Cancelled'

    PIPELINE_PRESETS = {
        'full_recon': {
            'name': 'Full Recon',
            'steps': ['passive', 'subdomain', 'port_scan', 'tech_detect', 'dir_brute'],
            'description': 'Ask public services for known names, check which are live and guess more, then scan ports, detect technology and look for exposed paths on each',
        },
        'web_recon': {
            'name': 'Web Recon',
            'steps': ['tech_detect', 'dir_brute'],
            'description': 'Detect technology, then look for exposed paths',
        },
        'network_recon': {
            'name': 'Network Recon',
            'steps': ['dns_enum', 'port_scan', 'whois'],
            'description': 'Read DNS records, scan ports, then look up the registration',
        },
        'subdomain_deep': {
            'name': 'Subdomain Deep Dive',
            'steps': ['passive', 'subdomain', 'port_scan', 'tech_detect'],
            'description': 'Ask public services for known names, check which are live and guess more, then scan ports and detect technology on each',
        },
    }

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    engagement = models.ForeignKey(Engagement, on_delete=models.CASCADE, related_name='scan_pipelines')
    name = models.CharField(max_length=200)
    target = models.CharField(max_length=500)
    steps = models.JSONField(default=list, help_text='Ordered list of scan_type strings')
    current_step = models.IntegerField(default=0)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)

    # Results tracking
    results_summary = models.JSONField(default=dict, blank=True)
    error_message = models.TextField(blank=True)

    # Meta
    started_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.name} — {self.target}"

    @property
    def is_active(self):
        return self.status in (self.Status.PENDING, self.Status.RUNNING)

    @property
    def progress_percent(self):
        if not self.steps:
            return 0
        if self.status in ('completed', 'partial'):
            return 100
        return int((self.current_step / len(self.steps)) * 100)

    @property
    def total_results(self):
        return sum(self.results_summary.get(step, {}).get('count', 0) for step in self.steps)


def _remove_periodic_task(sender, instance, **kwargs):
    """Also runs when an engagement is deleted, so no schedule is left behind."""
    if instance.periodic_task_name:
        from django_celery_beat.models import PeriodicTask
        PeriodicTask.objects.filter(name=instance.periodic_task_name).delete()


models.signals.post_delete.connect(_remove_periodic_task, sender=ScheduledScan)

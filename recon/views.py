import json
import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from engagements.models import ActivityLog
from .models import ReconScan, DiscoveredHost, ScheduledScan, ScanPipeline
from .forms import ReconScanForm, NmapImportForm, DiscoveredHostForm, ScheduledScanForm, ScanPipelineForm
from .parsers import parse_nmap_xml_to_hosts
from .passive import source_overview
from .leads import create_finding, leads_with_status
from .scanners import SCANNERS
from .scope import validate_scan, ScopeViolation
from .services import cancel_job, expire_stale_jobs, merge_host
from accounts.decorators import engagement_access, engagement_edit_required

logger = logging.getLogger(__name__)


def _enqueue(task, job):
    """Hand a job to a worker. Without a broker setting it runs here and now.

    If a broker is set but cannot be reached, fail the job. Running a long scan
    inside the web request would only end in a timeout.
    """
    try:
        task.delay(str(job.pk))
    except Exception:
        logger.exception('Could not queue %s %s', type(job).__name__, job.pk)
        type(job).objects.filter(pk=job.pk, status='pending').update(
            status='failed', completed_at=timezone.now(),
            error_message='The job queue could not be reached. Check that Redis and the Celery worker are running.')
    job.refresh_from_db()


def _report_job(request, job, name):
    if job.status == 'pending' or job.status == 'running':
        messages.success(request, f'{name} is running in the background.')
    elif job.status == 'completed':
        messages.success(request, f'{name} finished.')
    elif job.status == 'partial':
        messages.warning(request, f'{name} finished. {job.error_message}')
    else:
        messages.error(request, f'{name} failed: {job.error_message}')


@login_required
@engagement_access(allow_client=False)
def recon_dashboard(request, engagement_pk):
    engagement = request.engagement
    expire_stale_jobs(engagement)
    scans = engagement.scans.all().select_related('pipeline')
    hosts = engagement.discovered_hosts.all()

    # Aggregate stats for the recon header strip.
    open_ports = 0
    services = set()
    for h in hosts:
        for p in (h.ports or []):
            open_ports += 1
            if isinstance(p, dict):
                svc = p.get('service')
                if svc and svc != 'unknown':
                    services.add(svc)
    recon_stats = {
        'hosts': hosts.count(),
        'open_ports': open_ports,
        'services': len(services),
        'scans_run': scans.count(),
        'unchecked': sum(host.is_unchecked for host in hosts),
        'running': scans.filter(status__in=('pending', 'running')).count(),
    }

    scan_form = ReconScanForm()
    import_form = NmapImportForm()
    scheduled_form = ScheduledScanForm()
    pipeline_form = ScanPipelineForm()
    scheduled_scans = engagement.scheduled_scans.all()
    pipelines = engagement.scan_pipelines.all()[:10]
    pipeline_count = engagement.scan_pipelines.count()

    context = {
        'engagement': engagement,
        'scans': scans,
        'hosts': hosts,
        'scan_form': scan_form,
        'import_form': import_form,
        'scheduled_form': scheduled_form,
        'pipeline_form': pipeline_form,
        'scheduled_scans': scheduled_scans,
        'pipelines': pipelines,
        'pipeline_count': pipeline_count,
        'pipeline_presets': ScanPipeline.PIPELINE_PRESETS,
        'recon_stats': recon_stats,
        'passive_sources': source_overview(),
        'can_edit': engagement.user_can_edit(request.user),
        'schedules_run': not settings.CELERY_TASK_ALWAYS_EAGER,
    }
    return render(request, 'recon/dashboard.html', context)


@login_required
@engagement_edit_required
@require_POST
def start_scan(request, engagement_pk):
    from .tasks import run_scan_async

    engagement = request.engagement
    form = ReconScanForm(request.POST)
    if not form.is_valid():
        messages.error(request, ' '.join(error for errors in form.errors.values() for error in errors))
        return redirect('recon:dashboard', engagement_pk=engagement_pk)
    scan_type = form.cleaned_data['scan_type']
    try:
        target = validate_scan(engagement.pk, form.cleaned_data['target'])
    except ScopeViolation as exc:
        messages.error(request, str(exc))
        return redirect('recon:dashboard', engagement_pk=engagement_pk)

    expire_stale_jobs(engagement)
    active = engagement.scans.filter(scan_type=scan_type, target__iexact=target, status__in=('pending', 'running')).first()
    if active:
        messages.info(request, 'This scan is already running.')
        return redirect('recon:scan_detail', pk=active.pk)

    ports = form.cleaned_data['ports'] if scan_type == 'port_scan' else ''
    scan = ReconScan.objects.create(
        engagement=engagement, scan_type=scan_type, target=target, started_by=request.user,
        options={'ports': ports} if ports else {},
    )
    ActivityLog.objects.create(
        engagement=engagement, user=request.user,
        action=f'Started {scan.get_scan_type_display()} on {scan.target}',
    )
    _enqueue(run_scan_async, scan)
    _report_job(request, scan, scan.get_scan_type_display())
    return redirect('recon:scan_detail', pk=scan.pk)


@login_required
def scan_detail(request, pk):
    scan = get_object_or_404(ReconScan.objects.select_related('engagement', 'started_by', 'pipeline'), pk=pk)
    if not scan.engagement.user_can_access(request.user) or scan.engagement.user_is_client(request.user):
        messages.error(request, 'You do not have access to this section.')
        return redirect('engagements:list')
    if scan.is_active:
        expire_stale_jobs(scan.engagement)
        scan.refresh_from_db()
    results = scan.parsed_results if isinstance(scan.parsed_results, list) else []
    if scan.scan_type == 'passive':
        context = {
            'passive_hosts': [row for row in results if row.get('hostname') and not row.get('type')],
            **{f'passive_{name}': [row for row in results if row.get('type') == kind] for name, kind in (
                ('first', 'PRIORITY'), ('networks', 'NETWORK'), ('services', 'SERVICE'), ('records', 'DNS'),
                ('urls', 'URL'), ('registration', 'WHOIS'), ('sources', 'SOURCE'))},
            'passive_notes': [row['note'] for row in results if row.get('note')],
        }
    else:
        context = {}
    return render(request, 'recon/scan_detail.html', {
        **context, 'scan': scan, 'can_rerun': scan.scan_type in SCANNERS, 'engagement': scan.engagement, 'leads': leads_with_status(scan),
        'can_edit': scan.engagement.user_can_edit(request.user),
    })


def _editable_scan(request, pk):
    scan = get_object_or_404(ReconScan.objects.select_related('engagement'), pk=pk)
    if scan.engagement.user_can_edit(request.user):
        return scan
    messages.error(request, 'You do not have permission to change scans on this engagement.')
    return None


@login_required
@require_POST
def scan_cancel(request, pk):
    scan = _editable_scan(request, pk)
    if scan is None:
        return redirect('engagements:list')
    if cancel_job(scan):
        messages.success(request, 'Scan cancelled. Anything it still finds is discarded.')
    else:
        messages.info(request, 'This scan had already ended.')
    return redirect('recon:scan_detail', pk=pk)


@login_required
@require_POST
def scan_to_finding(request, pk):
    """Turn one scan result into a draft finding with the response attached."""
    scan = _editable_scan(request, pk)
    if scan is None:
        return redirect('engagements:list')
    try:
        finding, created = create_finding(actor=request.user, scan=scan, lead_id=request.POST.get('lead', ''))
    except LookupError as exc:
        messages.error(request, str(exc))
        return redirect('recon:scan_detail', pk=pk)
    if created:
        messages.success(request, 'Draft finding created with the scan output as evidence. Confirm it before you submit it for review.')
    else:
        messages.info(request, 'This result already has a finding.')
    return redirect('vulns:detail', pk=finding.pk)


@login_required
def scan_delete(request, pk):
    scan = get_object_or_404(ReconScan.objects.select_related('engagement'), pk=pk)
    engagement = scan.engagement
    if not engagement.user_can_edit(request.user):
        messages.error(request, 'You do not have permission to delete scans.')
        return redirect('recon:scan_detail', pk=pk)
    if request.method == 'POST':
        scan_type = scan.get_scan_type_display()  # type: ignore
        target = scan.target
        scan.delete()
        ActivityLog.objects.create(
            engagement=engagement,
            user=request.user,
            action=f'Deleted {scan_type} scan on {target}'
        )
        messages.success(request, 'Scan deleted.')
        return redirect('recon:dashboard', engagement_pk=engagement.pk)
    return render(request, 'recon/confirm_delete.html', {'scan': scan, 'engagement': engagement})


@login_required
@engagement_edit_required
def import_nmap(request, engagement_pk):
    engagement = request.engagement
    if request.method == 'POST':
        form = NmapImportForm(request.POST, request.FILES)
        if form.is_valid():
            content = request.FILES['file'].read()
            try:
                hosts_data = parse_nmap_xml_to_hosts(content)
                count = 0
                for hd in hosts_data:
                    merge_host(engagement, None, hd)
                    count += 1
                ActivityLog.objects.create(
                    engagement=engagement, user=request.user,
                    action=f'Imported {count} hosts from Nmap XML'
                )
                messages.success(request, f'Imported {count} hosts from Nmap scan.')
            except Exception as e:
                messages.error(request, f'Nmap import failed: {str(e)}')
        else:
            messages.error(request, ' '.join(error for errors in form.errors.values() for error in errors))
        return redirect('recon:dashboard', engagement_pk=engagement_pk)
    return redirect('recon:dashboard', engagement_pk=engagement_pk)


# ── Scheduled scans ──

@login_required
@engagement_edit_required
def create_scheduled_scan(request, engagement_pk):
    engagement = request.engagement
    if request.method == 'POST':
        form = ScheduledScanForm(request.POST)
        if form.is_valid():
            try:
                validate_scan(engagement.pk, form.cleaned_data['target'])
            except ScopeViolation as exc:
                messages.error(request, str(exc))
                return redirect('recon:dashboard', engagement_pk=engagement_pk)
            ss = form.save(commit=False)
            ss.engagement = engagement
            ss.created_by = request.user
            ss.save()

            # Create the django-celery-beat PeriodicTask
            _sync_periodic_task(ss)

            ActivityLog.objects.create(
                engagement=engagement, user=request.user,
                action=f'Scheduled {ss.get_scan_type_display()} on {ss.target} ({ss.get_frequency_display()})',
            )
            messages.success(request, f'Scheduled scan created: {ss.get_frequency_display()}.')
            return redirect('recon:dashboard', engagement_pk=engagement_pk)
    return redirect('recon:dashboard', engagement_pk=engagement_pk)


@login_required
@engagement_edit_required
def toggle_scheduled_scan(request, engagement_pk, pk):
    engagement = request.engagement
    ss = get_object_or_404(ScheduledScan, pk=pk, engagement=engagement)
    if request.method == 'POST':
        if not ss.is_active:
            if ss.scan_type not in SCANNERS:
                messages.error(request, 'This scan type was removed. Delete the schedule.')
                return redirect('recon:dashboard', engagement_pk=engagement_pk)
            try:
                validate_scan(engagement.pk, ss.target)
            except ScopeViolation as exc:
                messages.error(request, str(exc))
                return redirect('recon:dashboard', engagement_pk=engagement_pk)
        ss.is_active = not ss.is_active
        ss.save(update_fields=['is_active'])
        _sync_periodic_task(ss)
        state = 'enabled' if ss.is_active else 'paused'
        messages.success(request, f'Scheduled scan {state}.')
    return redirect('recon:dashboard', engagement_pk=engagement_pk)


@login_required
@engagement_edit_required
def delete_scheduled_scan(request, engagement_pk, pk):
    engagement = request.engagement
    ss = get_object_or_404(ScheduledScan, pk=pk, engagement=engagement)
    if request.method == 'POST':
        ss.delete()
        messages.success(request, 'Scheduled scan deleted.')
    return redirect('recon:dashboard', engagement_pk=engagement_pk)


def _sync_periodic_task(scheduled_scan):
    """Create or update the django-celery-beat PeriodicTask for a ScheduledScan."""
    from django_celery_beat.models import PeriodicTask, IntervalSchedule

    intervals = {
        'hourly': (1, IntervalSchedule.HOURS),
        'daily': (1, IntervalSchedule.DAYS),
        'weekly': (7, IntervalSchedule.DAYS),
        'monthly': (30, IntervalSchedule.DAYS),
    }
    every, period = intervals[scheduled_scan.frequency]

    schedule, _ = IntervalSchedule.objects.get_or_create(every=every, period=period)

    task_name = f'scheduled-scan-{scheduled_scan.pk}'

    if scheduled_scan.periodic_task_name:
        PeriodicTask.objects.filter(name=scheduled_scan.periodic_task_name).delete()

    if scheduled_scan.is_active:
        PeriodicTask.objects.create(
            name=task_name,
            task='recon.tasks.run_scheduled_scan',
            interval=schedule,
            args=json.dumps([str(scheduled_scan.pk)]),
            enabled=True,
        )
        scheduled_scan.periodic_task_name = task_name
        scheduled_scan.save(update_fields=['periodic_task_name'])
    else:
        scheduled_scan.periodic_task_name = ''
        scheduled_scan.save(update_fields=['periodic_task_name'])


# ── Scan pipelines ──

@login_required
@engagement_edit_required
@require_POST
def start_pipeline(request, engagement_pk):
    from .tasks import run_pipeline

    engagement = request.engagement
    form = ScanPipelineForm(request.POST)
    if not form.is_valid():
        messages.error(request, 'Choose a pipeline and a target.')
        return redirect('recon:dashboard', engagement_pk=engagement_pk)
    try:
        target = validate_scan(engagement.pk, form.cleaned_data['target'])
    except ScopeViolation as exc:
        messages.error(request, str(exc))
        return redirect('recon:dashboard', engagement_pk=engagement_pk)
    preset = ScanPipeline.PIPELINE_PRESETS[form.cleaned_data['preset']]
    pipeline = ScanPipeline.objects.create(
        engagement=engagement, name=preset['name'], target=target, steps=preset['steps'],
        started_by=request.user,
    )
    ActivityLog.objects.create(
        engagement=engagement, user=request.user, action=f'Started pipeline "{preset["name"]}" on {target}')
    _enqueue(run_pipeline, pipeline)
    _report_job(request, pipeline, pipeline.name)
    return redirect('recon:pipeline_detail', engagement_pk=engagement_pk, pk=pipeline.pk)


@login_required
@engagement_edit_required
@require_POST
def pipeline_cancel(request, engagement_pk, pk):
    pipeline = get_object_or_404(ScanPipeline, pk=pk, engagement=request.engagement)
    if cancel_job(pipeline):
        messages.success(request, 'Pipeline cancelled. Results found so far are kept.')
    else:
        messages.info(request, 'This pipeline had already ended.')
    return redirect('recon:pipeline_detail', engagement_pk=engagement_pk, pk=pk)


@login_required
@engagement_access(allow_client=False)
def pipeline_detail(request, engagement_pk, pk):
    engagement = request.engagement
    expire_stale_jobs(engagement)
    pipeline = get_object_or_404(ScanPipeline, pk=pk, engagement=engagement)
    related_scans = engagement.scans.filter(pipeline=pipeline)

    context = {
        'engagement': engagement,
        'pipeline': pipeline,
        'related_scans': related_scans,
        'can_edit': engagement.user_can_edit(request.user),
    }
    return render(request, 'recon/pipeline_detail.html', context)


@login_required
@engagement_access(allow_client=False)
def host_detail(request, engagement_pk, host_pk):
    engagement = request.engagement
    host = get_object_or_404(DiscoveredHost, pk=host_pk, engagement=engagement)
    related_scans = engagement.scans.filter(
        target__iexact=host.hostname
    ) | engagement.scans.filter(target__iexact=host.ip_address or '')
    context = {
        'engagement': engagement,
        'host': host,
        'related_scans': related_scans.distinct(),
        'can_edit': engagement.user_can_edit(request.user),
    }
    return render(request, 'recon/host_detail.html', context)


@login_required
@engagement_edit_required
def host_add(request, engagement_pk):
    engagement = request.engagement
    if request.method == 'POST':
        form = DiscoveredHostForm(request.POST, engagement=engagement)
        if form.is_valid():
            host = form.save(commit=False)
            host.engagement = engagement
            host.save()
            ActivityLog.objects.create(
                engagement=engagement, user=request.user, action=f'Added host: {host.hostname}')
            messages.success(request, f'Host "{host.hostname}" added.')
            return redirect('recon:host_detail', engagement_pk=engagement_pk, host_pk=host.pk)
    else:
        form = DiscoveredHostForm()
    return render(request, 'recon/host_form.html', {
        'form': form, 'engagement': engagement, 'title': 'Add host',
    })


@login_required
@engagement_edit_required
def host_edit(request, engagement_pk, host_pk):
    engagement = request.engagement
    host = get_object_or_404(DiscoveredHost, pk=host_pk, engagement=engagement)
    if request.method == 'POST':
        form = DiscoveredHostForm(request.POST, instance=host, engagement=engagement)
        if form.is_valid():
            form.save()
            messages.success(request, f'Host "{host.hostname}" updated.')
            return redirect('recon:host_detail', engagement_pk=engagement_pk, host_pk=host.pk)
    else:
        form = DiscoveredHostForm(instance=host)
    return render(request, 'recon/host_form.html', {
        'form': form, 'engagement': engagement, 'title': f'Edit {host.hostname}', 'host': host,
    })


@login_required
@engagement_edit_required
def host_delete(request, engagement_pk, host_pk):
    engagement = request.engagement
    host = get_object_or_404(DiscoveredHost, pk=host_pk, engagement=engagement)
    if request.method == 'POST':
        hostname = host.hostname
        host.delete()
        ActivityLog.objects.create(
            engagement=engagement, user=request.user,
            action=f'Deleted host: {hostname}'
        )
        messages.success(request, f'Host "{hostname}" deleted.')
        return redirect('recon:dashboard', engagement_pk=engagement_pk)
    return render(request, 'recon/host_confirm_delete.html', {
        'host': host, 'engagement': engagement,
    })

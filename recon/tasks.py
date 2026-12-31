"""Celery tasks for recon scans, schedules, and pipelines."""
import logging

from celery import shared_task
from django.db.models import F
from django.utils import timezone

from .scope import ScopeViolation, current_scope

logger = logging.getLogger(__name__)
MAX_PIPELINE_HOSTS = 100


def execute_scan(scan):
    """Run one scan that is already marked running, and store what it finds."""
    from .scanners import run_scan
    from .services import clean_for_json, finish_scan, merge_host

    try:
        results = clean_for_json(run_scan(
            scan.scan_type, scan.target, engagement_id=scan.engagement_id, options=scan.options))
    except Exception as exc:
        # The reason belongs to the person who started it, not only to the log.
        finish_scan(scan, status='failed', error_message=clean_for_json(str(exc)))
        logger.warning('Scan %s failed: %s', scan.pk, exc)
        return []
    if not finish_scan(scan, status='completed', parsed_results=results):
        return []
    for result in results:
        merge_host(scan.engagement, scan, result)
    return results


@shared_task
def run_scan_async(scan_id):
    """Run a single ReconScan. Does nothing if it was cancelled or already taken."""
    from .models import ReconScan

    claimed = ReconScan.objects.filter(pk=scan_id, status='pending').update(
        status='running', started_at=timezone.now())
    if not claimed:
        return {'status': 'skipped'}
    scan = ReconScan.objects.select_related('engagement').get(pk=scan_id)
    results = execute_scan(scan)
    return {'status': scan.status, 'result_count': len(results), 'error': scan.error_message}


@shared_task
def run_scheduled_scan(scheduled_scan_id):
    """Execute a scheduled (recurring) scan and create a new ReconScan record."""
    from .models import ScheduledScan, ReconScan

    try:
        ss = ScheduledScan.objects.get(pk=scheduled_scan_id)
    except ScheduledScan.DoesNotExist:
        logger.error(f'ScheduledScan {scheduled_scan_id} not found')
        return

    if not ss.is_active:
        return

    # Create a new ReconScan record
    scan = ReconScan.objects.create(
        engagement=ss.engagement,
        scan_type=ss.scan_type,
        target=ss.target,
        started_by=ss.created_by,
        status='pending',
    )

    # Update tracking
    ScheduledScan.objects.filter(pk=ss.pk).update(last_run=timezone.now(), run_count=F('run_count') + 1)

    # Run the actual scan
    return run_scan_async(str(scan.pk))


@shared_task
def run_pipeline(pipeline_id):
    """Run a pipeline's steps in order. What one step finds feeds the next.

    A scan that fails is recorded and the rest carries on: one dead subdomain
    must not cost the results for the others.
    """
    from engagements.models import ActivityLog
    from .models import ReconScan, ScanPipeline

    if not ScanPipeline.objects.filter(pk=pipeline_id, status='pending').update(
        status='running', started_at=timezone.now(),
    ):
        return {'status': 'skipped'}
    pipeline = ScanPipeline.objects.select_related('engagement', 'started_by').get(pk=pipeline_id)
    running = ScanPipeline.objects.filter(pk=pipeline_id, status='running')
    targets = [pipeline.target]
    summary = {}
    error = ''
    try:
        for index, step in enumerate(pipeline.steps):
            policy = current_scope(pipeline.engagement_id)
            policy.check(pipeline.target)
            blocked, permitted = [], []
            for candidate in targets:
                try:
                    permitted.append(policy.check(candidate))
                except ScopeViolation as exc:
                    blocked.append({'target': candidate, 'reason': str(exc)})
            if len(permitted) > MAX_PIPELINE_HOSTS:
                blocked.append({'target': f'{len(permitted) - MAX_PIPELINE_HOSTS} more hosts',
                                'reason': f'A pipeline scans up to {MAX_PIPELINE_HOSTS} hosts. Start scans for the others yourself.'})
                permitted = permitted[:MAX_PIPELINE_HOSTS]
            summary[step] = {'count': 0, 'targets_scanned': 0, 'blocked': blocked, 'failed': 0}
            for target in permitted:
                # Also saves progress, and stops here when someone cancelled.
                if not running.update(current_step=index, results_summary=summary):
                    return {'status': 'cancelled', 'results_summary': summary}
                scan = ReconScan.objects.create(
                    engagement=pipeline.engagement, pipeline=pipeline, scan_type=step, target=target,
                    started_by=pipeline.started_by, status='running', started_at=timezone.now(),
                )
                results = execute_scan(scan)
                summary[step]['targets_scanned'] += 1
                summary[step]['failed'] += scan.status == 'failed'
                summary[step]['count'] += scan.result_count if results else 0
                if step == 'subdomain':
                    targets += [r['hostname'] for r in results if r.get('hostname') and r['hostname'] not in targets]
        scanned = sum(step['targets_scanned'] for step in summary.values())
        failed = sum(step['failed'] for step in summary.values())
        if failed:
            error = f'{failed} of {scanned} scans failed. Open them to see why.'
        status = 'completed' if not failed else 'failed' if failed == scanned else 'partial'
    except Exception as exc:
        status, error = 'failed', str(exc)
        logger.warning('Pipeline %s stopped: %s', pipeline_id, exc)

    changes = {'status': status, 'error_message': error, 'results_summary': summary, 'completed_at': timezone.now()}
    if status != 'failed':
        changes['current_step'] = len(pipeline.steps)
    if not running.update(**changes):
        return {'status': 'cancelled', 'results_summary': summary}
    ActivityLog.objects.create(
        engagement=pipeline.engagement, user=pipeline.started_by,
        action=f'Pipeline "{pipeline.name}" on {pipeline.target}: {pipeline.Status(status).label.lower()}',
    )
    return {'status': status, 'results_summary': summary, 'error': error}

"""Append-only retest history, shared by the browser and the API."""
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.utils import timezone

from engagements.models import ActivityLog
from ..models import Finding, RetestAttempt


@transaction.atomic
def record_retest(*, actor, finding, outcome, performed_on=None, notes=''):
    """Add an attempt and move the finding's status to match its outcome."""
    finding = Finding.objects.select_for_update().select_related('engagement').get(pk=finding.pk)
    if not finding.engagement.user_can_edit(actor):
        raise PermissionDenied('You cannot record retests on this engagement.')
    attempt = RetestAttempt.objects.create(
        finding=finding, outcome=outcome, notes=notes, performed_by=actor,
        performed_on=performed_on or timezone.localdate(),
    )
    finding.retest_status = attempt.outcome
    finding.retest_date = attempt.performed_on
    finding.retest_notes = attempt.notes
    finding.retested_by = actor
    if attempt.outcome == RetestAttempt.Outcome.FIXED:
        finding.status = Finding.Status.REMEDIATED
    elif finding.status == Finding.Status.REMEDIATED:
        # The reported fix did not hold.
        finding.status = Finding.Status.CONFIRMED
    finding.save(update_fields=[
        'retest_status', 'retest_date', 'retest_notes', 'retested_by', 'status', 'updated_at',
    ])
    ActivityLog.objects.create(
        engagement=finding.engagement, user=actor,
        action=f'Retested finding: {finding.title}: {attempt.get_outcome_display()}',
    )
    return attempt

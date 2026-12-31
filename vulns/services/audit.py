"""Records that must outlive the finding they describe."""
from accounts.models import AuditLog
from engagements.models import ActivityLog


def record_finding_deletion(actor, finding, *, via='browser'):
    """Call before deleting. The finding's own history is about to go with it."""
    ActivityLog.objects.create(
        engagement=finding.engagement, user=actor, action=f'Deleted finding: {finding.title}'[:200],
    )
    AuditLog.record(
        actor=actor, action=AuditLog.Action.FINDING_DELETE, target=str(finding.pk),
        details={
            'title': finding.title, 'engagement': finding.engagement.name,
            'severity': finding.severity, 'review_state': finding.review_state,
            'evidence': finding.evidence.count(), 'retests': finding.retests.count(), 'via': via,
        },
    )

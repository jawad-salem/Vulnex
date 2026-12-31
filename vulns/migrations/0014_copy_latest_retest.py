from django.db import migrations


def copy_latest_retest(apps, schema_editor):
    """Findings kept only their latest retest. Make it the first history entry."""
    Finding = apps.get_model('vulns', 'Finding')
    RetestAttempt = apps.get_model('vulns', 'RetestAttempt')
    for f in Finding.objects.exclude(retest_status='not_retested').iterator():
        RetestAttempt.objects.create(
            finding=f, outcome=f.retest_status, notes=f.retest_notes,
            performed_by_id=f.retested_by_id, performed_on=f.retest_date or f.updated_at.date())


class Migration(migrations.Migration):
    # Separate from 0013: PostgreSQL cannot alter a table with pending row events.
    dependencies = [("vulns", "0013_severity_basis_and_retest_history")]
    operations = [migrations.RunPython(copy_latest_retest, migrations.RunPython.noop)]

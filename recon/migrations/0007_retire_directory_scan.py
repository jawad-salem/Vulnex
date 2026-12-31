from django.db import migrations, models


def pause_schedules(apps, schema_editor):
    """The directory scan is gone, so its schedules would only fail."""
    schedules = apps.get_model('recon', 'ScheduledScan').objects.filter(scan_type='dir_brute')
    names = [name for name in schedules.values_list('periodic_task_name', flat=True) if name]
    apps.get_model('django_celery_beat', 'PeriodicTask').objects.filter(name__in=names).delete()
    schedules.update(is_active=False, periodic_task_name='')


CHOICES = [
    ('passive', 'Passive Recon'), ('port_scan', 'Port Scan'), ('subdomain', 'Live Host Check'),
    ('tech_detect', 'Technology Detection'), ('dir_brute', 'Directory Scan (removed)'),
    ('dns_enum', 'DNS Enumeration'), ('whois', 'WHOIS Lookup'),
]


class Migration(migrations.Migration):

    dependencies = [
        ('recon', '0006_live_host_check'),
        ('django_celery_beat', '0001_initial'),
    ]

    operations = [
        migrations.AlterField('reconscan', 'scan_type', models.CharField(choices=CHOICES, max_length=20)),
        migrations.AlterField('scheduledscan', 'scan_type', models.CharField(choices=CHOICES, max_length=20)),
        migrations.RunPython(pause_schedules, migrations.RunPython.noop),
    ]

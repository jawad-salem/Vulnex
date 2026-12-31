from urllib.parse import quote

from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.cache import cache
from django.http import HttpResponse, FileResponse, Http404
from django.views.decorators.http import require_POST
from django.db import transaction
from django.utils import timezone
from .selectors import visible_reports
from engagements.models import Engagement, ActivityLog
from .models import Report, ReportTemplate
from .forms import ReportGenerateForm, ReportTemplateForm
from .generator import generate_report_pdf, report_findings
from accounts.decorators import engagement_access, engagement_edit_required, role_required
from accounts.models import AuditLog


_UNSAFE_FILENAME_CHARS = str.maketrans({
    '\r': '', '\n': '', '"': '', '/': '_', '\\': '_',
})


def _safe_content_disposition(raw_filename: str, fallback: str = 'report.pdf') -> str:
    """Build a Content-Disposition header value that can't be broken by
    injected quotes or CRLF. Uses RFC 5987's `filename*` for Unicode and an
    ASCII-safe `filename=` fallback for older clients."""
    cleaned = (raw_filename or fallback).translate(_UNSAFE_FILENAME_CHARS).strip()
    if not cleaned:
        cleaned = fallback
    ascii_fallback = cleaned.encode('ascii', 'replace').decode('ascii').replace('?', '_')
    encoded = quote(cleaned, safe='')
    return (
        f'attachment; filename="{ascii_fallback}"; '
        f"filename*=UTF-8''{encoded}"
    )


REPORT_RATE_LIMIT_WINDOW = 60  # seconds
REPORT_RATE_LIMIT_MAX = 5      # max generations per window per user


def _rate_limit_report(user_id: int) -> bool:
    """Returns True if the request is allowed, False if rate-limited."""
    key = f'report_gen_rate:{user_id}'
    if cache.add(key, 1, REPORT_RATE_LIMIT_WINDOW):
        return True
    try:
        return cache.incr(key) <= REPORT_RATE_LIMIT_MAX
    except ValueError:  # expired between the two calls
        return True


def _unapproved(engagement):
    return report_findings(engagement, include_drafts=True).exclude(review_state='approved').count()


@login_required
@engagement_access(allow_client=True)
def report_dashboard(request, engagement_pk):
    engagement = request.engagement
    reports = list(visible_reports(request.user, engagement.reports.all()))
    # Each stored artifact has its own publication state and explicit controls.
    report_groups = [{'primary': report, 'stacked': []} for report in reports]

    generate_form = ReportGenerateForm()
    context = {
        'engagement': engagement,
        'reports': reports,
        'report_groups': report_groups,
        'can_publish': engagement.user_is_lead(request.user),
        'can_generate': request.eng_role in ('admin', 'lead', 'pentester'),
        'generate_form': generate_form,
        'approved_total': report_findings(engagement).count(),
        'unapproved_total': _unapproved(engagement),
        'templates': ReportTemplate.objects.all(),
    }
    return render(request, 'reports/dashboard.html', context)


@login_required
@engagement_edit_required
@require_POST
def generate_report(request, engagement_pk):
    engagement = request.engagement
    form = ReportGenerateForm(request.POST)
    if not form.is_valid():
        messages.error(request, 'Invalid report options.')
        return redirect('reports:dashboard', engagement_pk=engagement_pk)

    report_type = form.cleaned_data['report_type']
    template = form.cleaned_data.get('template')
    include_drafts = form.cleaned_data['include_drafts']
    left_out = 0 if include_drafts else _unapproved(engagement)
    if left_out and not report_findings(engagement).exists():
        # It would tell the client that nothing was found.
        messages.error(request, f'No finding is approved yet, and {left_out} still need review. Approve them first, or generate a working draft.')
        return redirect('reports:dashboard', engagement_pk=engagement_pk)

    if not _rate_limit_report(request.user.pk):
        messages.error(request, 'Too many report generations. Please wait a minute and try again.')
        return redirect('reports:dashboard', engagement_pk=engagement_pk)

    pdf_bytes = generate_report_pdf(engagement, report_type, template=template, include_drafts=include_drafts)

    report = Report.objects.create(
        engagement=engagement,
        title=f'{engagement.name} — {dict(Report.ReportType.choices).get(report_type, "Report")}',
        report_type=report_type,
        generated_by=request.user,
        approved_only=not include_drafts,
    )

    from django.core.files.base import ContentFile
    import re
    safe_name = re.sub(r'[^\w\-]', '_', engagement.name)
    filename = f'pentest_report_{safe_name}_{report_type}.pdf'
    report.file.save(filename, ContentFile(pdf_bytes))

    ActivityLog.objects.create(
        engagement=engagement, user=request.user,
        action=f'Generated {report.get_report_type_display()} report'
    )
    AuditLog.record(
        actor=request.user,
        action=AuditLog.Action.REPORT_GENERATED,
        target=str(report.pk),
        details={
            'engagement': engagement.name,
            'type': report_type,
            'template': template.name if template else None,
            'approved_only': not include_drafts,
        },
        request=request,
    )
    if include_drafts:
        messages.success(request, 'Working draft generated. It cannot be published to the client.')
    elif left_out:
        messages.success(request, f'Report generated. {left_out} finding{"s were" if left_out > 1 else " was"} left out because the review is not finished.')
    else:
        messages.success(request, 'Report generated.')
    return redirect('reports:dashboard', engagement_pk=engagement_pk)


@login_required
def download_report(request, pk):
    report = get_object_or_404(visible_reports(request.user).select_related('engagement'), pk=pk)
    if not report.file:
        raise Http404('Report file missing.')
    try:
        file = report.file.open('rb')
    except FileNotFoundError:
        raise Http404('Report file missing.')
    response = FileResponse(file, content_type='application/pdf')
    response['Content-Disposition'] = _safe_content_disposition(
        report.file.name.split('/')[-1],
    )
    AuditLog.record(
        actor=request.user,
        action=AuditLog.Action.REPORT_DOWNLOADED,
        target=str(report.pk),
        details={'engagement': report.engagement.name, 'type': report.report_type},
        request=request,
    )
    return response


@login_required
@engagement_access(allow_client=False)
def preview_report(request, engagement_pk):
    engagement = request.engagement
    form = ReportGenerateForm({'report_type': request.GET.get('type', 'full'), 'template': request.GET.get('template'),
                               'include_drafts': request.GET.get('drafts')})
    if not form.is_valid():
        return HttpResponse('Invalid report options.', status=400)

    if not _rate_limit_report(request.user.pk):
        return HttpResponse('Too many requests. Please wait a minute.', status=429)

    pdf_bytes = generate_report_pdf(
        engagement, form.cleaned_data['report_type'], template=form.cleaned_data['template'],
        include_drafts=form.cleaned_data['include_drafts'],
    )

    response = HttpResponse(pdf_bytes, content_type='application/pdf')
    response['Content-Disposition'] = 'inline; filename="preview.pdf"'
    return response


# --- ReportTemplate CRUD (admin only) ----------------------------------------

@login_required
@role_required('admin')
def template_list(request):
    templates = ReportTemplate.objects.all()
    return render(request, 'reports/template_list.html', {'templates': templates})


@login_required
@role_required('admin')
def template_create(request):
    if request.method == 'POST':
        form = ReportTemplateForm(request.POST, request.FILES)
        if form.is_valid():
            template = form.save()
            messages.success(request, f'Template "{template.name}" created.')
            return redirect('reports:template_list')
    else:
        form = ReportTemplateForm()
    return render(request, 'reports/template_form.html', {
        'form': form, 'template': None,
    })


@login_required
@role_required('admin')
def template_edit(request, pk):
    template = get_object_or_404(ReportTemplate, pk=pk)
    if request.method == 'POST':
        form = ReportTemplateForm(request.POST, request.FILES, instance=template)
        if form.is_valid():
            form.save()
            messages.success(request, f'Template "{template.name}" updated.')
            return redirect('reports:template_list')
    else:
        form = ReportTemplateForm(instance=template)
    return render(request, 'reports/template_form.html', {
        'form': form, 'template': template,
    })


@login_required
@role_required('admin')
def template_delete(request, pk):
    template = get_object_or_404(ReportTemplate, pk=pk)
    if request.method == 'POST':
        name = template.name
        template.delete()
        messages.success(request, f'Template "{name}" deleted.')
        return redirect('reports:template_list')
    return render(request, 'reports/template_confirm_delete.html', {'template': template})


@login_required
@role_required('admin')
def template_preview(request, pk):
    """Render just the cover page of the given template using a sample
    engagement so the admin can eyeball branding without committing."""
    template = get_object_or_404(ReportTemplate, pk=pk)
    engagement = Engagement.objects.order_by('-created_at').first()
    if engagement is None:
        # No engagements yet — build a throwaway stub for rendering.
        engagement = Engagement(
            name='Sample Engagement',
            engagement_type=Engagement.EngagementType.EXTERNAL,
        )
    pdf_bytes = generate_report_pdf(engagement, 'full', template=template, cover_only=True)
    response = HttpResponse(pdf_bytes, content_type='application/pdf')
    response['Content-Disposition'] = 'inline; filename="template-cover-preview.pdf"'
    return response


@login_required
@require_POST
@transaction.atomic
def publish_report(request, pk):
    report = get_object_or_404(Report.objects.select_for_update().select_related('engagement'), pk=pk)
    if not report.engagement.user_is_lead(request.user):
        return HttpResponse('Only the engagement lead can publish or withdraw reports.', status=403)
    action = request.POST.get('action')
    if action == 'publish':
        if request.POST.get('acknowledged') != 'on':
            messages.error(request, 'Review this PDF and confirm that it is ready to share with the client.')
        elif report.approved_only is False:
            messages.error(request, 'This is a working draft with findings that are not approved. Generate a report without them to publish.')
        elif not report.file or not report.file.storage.exists(report.file.name):
            messages.error(request, 'The report file is missing; generate a new report.')
        elif not report.published_at:
            report.published_at = timezone.now()
            report.published_by = request.user
            report.save(update_fields=['published_at', 'published_by'])
            AuditLog.record(actor=request.user, action=AuditLog.Action.REPORT_PUBLICATION, target=str(report.pk), details={'operation':'publish', 'engagement':str(report.engagement_id)}, request=request)
            messages.success(request, 'This report is now available to client members.')
    elif action == 'withdraw':
        if report.published_at:
            report.published_at = None
            report.published_by = None
            report.save(update_fields=['published_at', 'published_by'])
            AuditLog.record(actor=request.user, action=AuditLog.Action.REPORT_PUBLICATION, target=str(report.pk), details={'operation':'withdraw', 'engagement':str(report.engagement_id)}, request=request)
            messages.success(request, 'Client access to this report has been withdrawn.')
    else:
        return HttpResponse('Invalid publication action.', status=400)
    return redirect('reports:dashboard', engagement_pk=report.engagement_id)

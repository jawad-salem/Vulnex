from django.views.decorators.http import require_POST
from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.db import transaction
from django.utils import timezone
from engagements.models import ActivityLog
from .models import Methodology, EngagementChecklist, ChecklistItem
from accounts.decorators import engagement_access, engagement_edit_required


@login_required
@engagement_access(allow_client=False)
def methodology_dashboard(request, engagement_pk):
    engagement = request.engagement
    methodologies = Methodology.objects.prefetch_related('categories__items').all()

    checklist_progress = {}
    for ec in engagement.checklist_items.select_related('checklist_item').all():
        checklist_progress[ec.checklist_item_id] = ec

    # Pre-compute coverage so the template can render progress bars cleanly.
    methodology_data = []
    overall_total = 0
    overall_done = 0
    for m in methodologies:
        cats = []
        m_total = m_done = 0
        for cat in m.categories.all():
            items = []
            c_total = c_done = 0
            for it in cat.items.all():
                ec = checklist_progress.get(it.pk)
                status = ec.status if ec else 'not_started'
                items.append({'item': it, 'status': status, 'notes': ec.notes if ec else ''})
                c_total += 1
                # N/A counts as decided, as it does on the engagement overview.
                if status in ('completed', 'not_applicable'):
                    c_done += 1
            cats.append({'category': cat, 'items': items, 'done': c_done, 'total': c_total})
            m_total += c_total
            m_done += c_done
        methodology_data.append({
            'methodology': m, 'categories': cats, 'done': m_done, 'total': m_total,
        })
        overall_total += m_total
        overall_done += m_done

    context = {
        'engagement': engagement,
        'methodologies': methodologies,
        'checklist_progress': checklist_progress,
        'methodology_data': methodology_data,
        'overall_total': overall_total,
        'overall_done': overall_done,
    }
    return render(request, 'methodology/dashboard.html', context)


@login_required
@engagement_edit_required
@require_POST
def apply_methodology(request, engagement_pk, methodology_pk):
    engagement = request.engagement
    methodology = get_object_or_404(Methodology, pk=methodology_pk)

    items = ChecklistItem.objects.filter(category__methodology=methodology)
    created = 0
    with transaction.atomic():
        for item in items:
            _, was_created = EngagementChecklist.objects.get_or_create(
                engagement=engagement,
                checklist_item=item,
            )
            if was_created:
                created += 1

    ActivityLog.objects.create(
        engagement=engagement, user=request.user,
        action=f'Applied methodology: {methodology.name} ({created} items)'
    )
    messages.success(request, f'Applied "{methodology.name}" — {created} checklist items added.')
    return redirect('methodology:dashboard', engagement_pk=engagement_pk)


@login_required
@engagement_edit_required
@require_POST
def update_checklist_item(request, engagement_pk, item_id):
    engagement = request.engagement
    checklist_item = get_object_or_404(ChecklistItem, pk=item_id)

    ec, _ = EngagementChecklist.objects.get_or_create(
        engagement=engagement,
        checklist_item=checklist_item,
    )

    new_status = request.POST.get('status')
    notes = request.POST.get('notes', '')

    if new_status and new_status in dict(EngagementChecklist.ItemStatus.choices):
        ec.status = new_status
        ec.notes = notes
        if new_status == 'completed':
            ec.completed_by = request.user
            ec.completed_at = timezone.now()
        else:
            ec.completed_by = None
            ec.completed_at = None
        ec.save()

    return redirect('methodology:dashboard', engagement_pk=engagement_pk)

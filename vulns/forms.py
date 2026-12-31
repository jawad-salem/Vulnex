from django import forms
from django.utils import timezone
from .models import Finding, Evidence, FindingComment, RetestAttempt
from recon.models import DiscoveredHost


class FindingForm(forms.ModelForm):
    class Meta:
        model = Finding
        fields = [
            'title', 'description',
            # Host link
            'discovered_host',
            # Assignment
            'assigned_to',
            # Location
            'host', 'port', 'url', 'endpoint', 'http_method', 'parameter',
            # Additional
            'affected_hosts', 'proof_of_concept',
            'remediation', 'references', 'cwe_id', 'tool_source',
            # CVSS
            'attack_vector', 'attack_complexity', 'privileges_required',
            'user_interaction', 'scope', 'confidentiality_impact',
            'integrity_impact', 'availability_impact', 'status',
        ]
        widgets = {
            'description': forms.Textarea(attrs={'rows': 4}),
            'affected_hosts': forms.Textarea(attrs={'rows': 2}),
            'proof_of_concept': forms.Textarea(attrs={'rows': 5}),
            'remediation': forms.Textarea(attrs={'rows': 3}),
            'references': forms.Textarea(attrs={'rows': 2}),
            'url': forms.URLInput(attrs={'placeholder': 'https://api.example.com/login'}),
            'host': forms.TextInput(attrs={'placeholder': 'api.example.com'}),
            'port': forms.NumberInput(attrs={'placeholder': '443'}),
            'endpoint': forms.TextInput(attrs={'placeholder': '/api/v1/login'}),
            'parameter': forms.TextInput(attrs={'placeholder': 'username, id'}),
        }

    def __init__(self, *args, engagement=None, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            if not isinstance(field.widget, (forms.CheckboxInput, forms.RadioSelect)):
                field.widget.attrs.setdefault('class', 'form-input')

        # Scope host dropdown to this engagement's discovered hosts
        if engagement:
            self.fields['discovered_host'].queryset = DiscoveredHost.objects.filter(
                engagement=engagement
            )
            # Scope assignee to non-client members of this engagement
            User = self.fields['assigned_to'].queryset.model
            member_ids = engagement.members.exclude(role='client').values_list(
                'user_id', flat=True,
            )
            self.fields['assigned_to'].queryset = User.objects.filter(
                pk__in=list(member_ids)
            )
        else:
            self.fields['discovered_host'].queryset = DiscoveredHost.objects.none()
            self.fields['assigned_to'].queryset = self.fields['assigned_to'].queryset.none()

        self.fields['discovered_host'].required = False
        self.fields['discovered_host'].empty_label = '— Select from recon (optional) —'
        self.fields['assigned_to'].required = False
        self.fields['assigned_to'].empty_label = '— Unassigned —'


class EvidenceForm(forms.ModelForm):
    # Whitelist of allowed evidence file extensions. Anything that the browser
    # could execute as script (html, svg, js, xml, etc.) is intentionally excluded
    # to prevent stored XSS via the media folder.
    ALLOWED_EXTENSIONS = {
        'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp',
        'pdf', 'txt', 'log', 'json', 'csv', 'md',
        'zip', 'tar', 'gz',
    }
    MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB

    class Meta:
        model = Evidence
        fields = ['file', 'caption', 'request_response']
        widgets = {
            'caption': forms.TextInput(attrs={'placeholder': 'What does this screenshot show?'}),
            'request_response': forms.Textarea(attrs={
                'rows': 5,
                'placeholder': 'Optional — the request / response / payload that produced this evidence',
            }),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'form-input')

    def clean_file(self):
        f = self.cleaned_data.get('file')
        if not f:
            return f

        if f.size > self.MAX_FILE_SIZE:
            raise forms.ValidationError(
                f'File too large ({f.size // 1024} KB). Maximum size is '
                f'{self.MAX_FILE_SIZE // (1024 * 1024)} MB.'
            )

        name = f.name or ''
        if '/' in name or '\\' in name or '..' in name or name.startswith('.'):
            raise forms.ValidationError('Invalid filename.')
        if '.' not in name:
            raise forms.ValidationError('File must have an extension.')

        ext = name.rsplit('.', 1)[-1].lower()
        if ext not in self.ALLOWED_EXTENSIONS:
            allowed = ', '.join(sorted(self.ALLOWED_EXTENSIONS))
            raise forms.ValidationError(
                f'File type ".{ext}" is not allowed. Allowed types: {allowed}.'
            )

        return f


class RetestForm(forms.Form):
    """One new attempt. Field names match the finding columns they update."""
    retest_status = forms.ChoiceField(label='Outcome', choices=RetestAttempt.Outcome.choices)
    retest_date = forms.DateField(
        label='Date', required=False, widget=forms.DateInput(attrs={'type': 'date'}, format='%Y-%m-%d'))
    retest_notes = forms.CharField(
        label='What you checked', required=False,
        widget=forms.Textarea(attrs={'rows': 3, 'placeholder': 'Steps repeated, response received'}))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['retest_date'].initial = timezone.localdate
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'form-input')

    def clean_retest_date(self):
        value = self.cleaned_data['retest_date']
        if value and value > timezone.localdate():
            raise forms.ValidationError('The retest date cannot be in the future.')
        return value


class FindingCommentForm(forms.ModelForm):
    """Comment post/edit form. `internal_only` and `is_review_feedback`
    are gated in the view — hidden on the form for roles that can't use them.
    """
    class Meta:
        model = FindingComment
        fields = ['body', 'internal_only', 'is_review_feedback', 'parent']
        widgets = {
            'body': forms.Textarea(attrs={
                'rows': 4, 'placeholder': 'Markdown supported — **bold**, `code`, lists, tables.',
            }),
            'parent': forms.HiddenInput(),
        }

    def __init__(self, *args, can_mark_internal=False, can_mark_review=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['body'].widget.attrs.setdefault('class', 'form-input')
        if not can_mark_internal:
            self.fields.pop('internal_only', None)
        if not can_mark_review:
            self.fields.pop('is_review_feedback', None)

    def clean_body(self):
        body = (self.cleaned_data.get('body') or '').strip()
        if not body:
            raise forms.ValidationError('Comment cannot be empty.')
        if len(body) > 10000:
            raise forms.ValidationError('Comment is too long (10,000 char max).')
        return body


class ToolImportForm(forms.Form):
    MAX_FILE_SIZE = 10 * 1024 * 1024

    def clean_file(self):
        upload = self.cleaned_data['file']
        if upload.size > self.MAX_FILE_SIZE:
            raise forms.ValidationError('Scanner imports must be 10 MB or smaller.')
        return upload

    TOOL_CHOICES = [
        ('nuclei', 'Nuclei JSON'),
        ('nikto', 'Nikto JSON'),
        ('burp', 'Burp Suite XML (issues export)'),
        ('nessus', 'Nessus XML (.nessus v2)'),
        ('zap', 'OWASP ZAP JSON'),
        ('semgrep', 'Semgrep JSON (SAST)'),
    ]
    tool = forms.ChoiceField(choices=TOOL_CHOICES)
    file = forms.FileField()
    preview = forms.BooleanField(
        required=False, initial=False,
        help_text='Show a preview of new vs duplicate entries before importing.',
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            if not isinstance(field.widget, forms.CheckboxInput):
                field.widget.attrs.setdefault('class', 'form-input')


class CsvImportForm(forms.Form):
    """CSV bulk import. Format mirrors the JSON/CSV export — see
    ``vulns.views.EXPORT_FIELDS``. Header validation and per-row checks
    happen in the view so we can surface a per-row error list.
    """
    MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB — CSV is plain text, this is plenty.

    file = forms.FileField()
    preview = forms.BooleanField(
        required=False, initial=True,
        help_text='Recommended — shows new vs duplicate rows and any per-row errors before committing.',
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            if not isinstance(field.widget, forms.CheckboxInput):
                field.widget.attrs.setdefault('class', 'form-input')

    def clean_file(self):
        f = self.cleaned_data['file']
        if f.size > self.MAX_FILE_SIZE:
            raise forms.ValidationError(
                f'File too large ({f.size // 1024} KB). Maximum is '
                f'{self.MAX_FILE_SIZE // (1024 * 1024)} MB.'
            )
        name = (f.name or '').lower()
        if not name.endswith('.csv'):
            raise forms.ValidationError('File must be a .csv file.')
        return f


class FindingMergeForm(forms.Form):
    """Pick a target finding to merge the source into.

    Target queryset is scoped to the source's engagement and excludes the
    source itself in __init__.
    """
    target = forms.ModelChoiceField(
        queryset=Finding.objects.none(),
        empty_label='— Select a target finding —',
    )

    def __init__(self, *args, source=None, **kwargs):
        super().__init__(*args, **kwargs)
        if source is not None:
            qs = (Finding.objects
                  .filter(engagement_id=source.engagement_id)
                  .exclude(pk=source.pk)
                  .order_by('-created_at'))
            self.fields['target'].queryset = qs
        self.fields['target'].widget.attrs['class'] = 'form-input'


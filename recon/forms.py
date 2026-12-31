from django import forms
from django.utils import timezone
from .models import ReconScan, DiscoveredHost, ScheduledScan, ScanPipeline
from .scanners import SCANNERS, parse_ports
from .services import _port_key


class ReconScanForm(forms.ModelForm):
    ports = forms.CharField(
        required=False, max_length=500, label='Ports',
        widget=forms.TextInput(attrs={'placeholder': 'e.g. 22, 443, 8000-8100'}),
        help_text='Port scan only. Leave empty for the common ports.',
    )

    class Meta:
        model = ReconScan
        fields = ['scan_type', 'target']
        widgets = {
            'target': forms.TextInput(attrs={'placeholder': 'e.g. api.example.com or an in-scope IPv4 address'}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        scan_type = self.fields.get('scan_type')
        if scan_type is not None:
            choices = [choice for choice in scan_type.choices if not choice[0] or choice[0] in SCANNERS]
            if choices and choices[0][0] in ('', None):
                choices[0] = ('', 'Select a scan type…')
            else:
                choices = [('', 'Select a scan type…')] + choices
            scan_type.choices = choices
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'form-input')


    def clean_ports(self):
        try:
            parse_ports(self.cleaned_data['ports'])
        except ValueError as exc:
            raise forms.ValidationError(str(exc))
        return self.cleaned_data['ports'].strip()


class NmapImportForm(forms.Form):
    MAX_FILE_SIZE = 10 * 1024 * 1024

    def clean_file(self):
        upload = self.cleaned_data['file']
        if upload.size > self.MAX_FILE_SIZE:
            raise forms.ValidationError('Scanner imports must be 10 MB or smaller.')
        return upload

    file = forms.FileField(label='Nmap XML file')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['file'].widget.attrs['class'] = 'form-input'
        self.fields['file'].widget.attrs['accept'] = '.xml'


class DiscoveredHostForm(forms.ModelForm):
    ports_text = forms.CharField(
        label='Open ports',
        required=False,
        widget=forms.Textarea(attrs={
            'rows': 3,
            'placeholder': 'One per line: port/protocol service\ne.g. 80/tcp http\n443/tcp https\n22/tcp ssh',
        }),
        help_text='One port per line: port/protocol service (e.g. 443/tcp https)',
    )
    techs_text = forms.CharField(
        label='Technologies',
        required=False,
        widget=forms.TextInput(attrs={
            'placeholder': 'e.g. Apache, PHP, WordPress (comma-separated)',
        }),
        help_text='Comma-separated list of detected technologies.',
    )

    class Meta:
        model = DiscoveredHost
        fields = ['hostname', 'ip_address', 'notes']
        widgets = {
            'hostname': forms.TextInput(attrs={'placeholder': 'e.g. api.example.com'}),
            'ip_address': forms.TextInput(attrs={'placeholder': 'e.g. 192.168.1.10'}),
            'notes': forms.Textarea(attrs={'rows': 3, 'placeholder': 'Additional notes about this host...'}),
        }

    def __init__(self, *args, engagement=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.engagement = engagement or (self.instance.engagement if self.instance.pk else None)
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'form-input')

        # Pre-populate text fields from JSON on edit
        if self.instance.pk:
            # Ports
            lines = []
            for p in self.instance.ports:
                if isinstance(p, dict):
                    line = f"{p.get('port', '')}/{p.get('protocol', 'tcp')}"
                    svc = p.get('service', '')
                    if svc and svc != 'unknown':
                        line += f" {svc}"
                    lines.append(line)
                else:
                    lines.append(str(p))
            self.fields['ports_text'].initial = '\n'.join(lines)

            # Technologies
            self.fields['techs_text'].initial = ', '.join(self.instance.technologies)

    def clean_hostname(self):
        hostname = self.cleaned_data['hostname'].strip()
        taken = DiscoveredHost.objects.filter(engagement=self.engagement, hostname__iexact=hostname)
        if self.engagement and taken.exclude(pk=self.instance.pk).exists():
            raise forms.ValidationError('This engagement already has a host with this name.')
        return hostname

    def clean_ports_text(self):
        """Parse 'port/protocol service' lines, keeping details the form does not show."""
        known = {_port_key(port): port for port in self.instance.ports if isinstance(port, dict)}
        ports = {}
        for line in filter(None, map(str.strip, self.cleaned_data['ports_text'].splitlines())):
            address, _, service = line.partition(' ')
            number, _, protocol = address.partition('/')
            protocol = protocol.lower() or 'tcp'
            if not number.isdecimal() or not 1 <= int(number) <= 65535 or protocol not in ('tcp', 'udp', 'sctp'):
                raise forms.ValidationError(f'"{line[:60]}" is not a port. Write it like 443/tcp https.')
            key = int(number), protocol
            ports[key] = {**known.get(key, {}), 'port': key[0], 'protocol': protocol,
                          'service': service.strip() or 'unknown', 'state': 'open'}
        self.cleaned_data['ports'] = list(ports.values())
        return self.cleaned_data['ports_text']

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.ports = self.cleaned_data['ports']
        if 'ip_address' in self.changed_data and instance.ip_address:
            # A person looked this up, so a scan must not treat it as a guess.
            instance.verified_at = timezone.now()

        # Parse technologies from text
        techs_raw = self.cleaned_data.get('techs_text', '')
        instance.technologies = [
            t.strip() for t in techs_raw.split(',') if t.strip()
        ]

        if commit:
            instance.save()
        return instance


class ScheduledScanForm(forms.ModelForm):
    class Meta:
        model = ScheduledScan
        fields = ['scan_type', 'target', 'frequency']
        widgets = {
            'target': forms.TextInput(attrs={'placeholder': 'e.g. example.com'}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        scan_type = self.fields.get('scan_type')
        if scan_type is not None:
            choices = [choice for choice in scan_type.choices if not choice[0] or choice[0] in SCANNERS]
            if choices and choices[0][0] in ('', None):
                choices[0] = ('', 'Select a scan type…')
            else:
                choices = [('', 'Select a scan type…')] + choices
            scan_type.choices = choices
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'form-input')


class ScanPipelineForm(forms.Form):
    PRESET_CHOICES = [
        (key, preset['name'])
        for key, preset in ScanPipeline.PIPELINE_PRESETS.items()
    ]

    preset = forms.ChoiceField(choices=PRESET_CHOICES, label='Pipeline type')
    target = forms.CharField(
        max_length=500,
        widget=forms.TextInput(attrs={'placeholder': 'e.g. example.com'}),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'form-input')

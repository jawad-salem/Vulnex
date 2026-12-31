"""Read an external attack surface out of data that was already collected.

Pure functions: nothing here opens a connection. They decide what to look at
first, not what is vulnerable.
"""
import datetime
import re

# Ports that should rarely face a network outside their own: {port: (check key, service)}.
SENSITIVE_PORTS = {
    1433: ('exposed-database', 'SQL Server'), 1521: ('exposed-database', 'Oracle'),
    3306: ('exposed-database', 'MySQL'), 5432: ('exposed-database', 'PostgreSQL'),
    5984: ('exposed-database', 'CouchDB'), 6379: ('exposed-database', 'Redis'),
    9200: ('exposed-database', 'Elasticsearch'), 11211: ('exposed-database', 'Memcached'),
    27017: ('exposed-database', 'MongoDB'),
    135: ('exposed-remote-access', 'Windows RPC'), 139: ('exposed-remote-access', 'NetBIOS'),
    445: ('exposed-remote-access', 'SMB'), 3389: ('exposed-remote-access', 'Remote Desktop'),
    5900: ('exposed-remote-access', 'VNC'), 5985: ('exposed-remote-access', 'WinRM'),
    2375: ('exposed-control-api', 'Docker'), 2379: ('exposed-control-api', 'etcd'),
    6443: ('exposed-control-api', 'Kubernetes'), 10250: ('exposed-control-api', 'Kubelet'),
    21: ('cleartext-service', 'FTP'), 23: ('cleartext-service', 'Telnet'), 873: ('cleartext-service', 'rsync'),
}

# Shared front ends. An address here belongs to the provider, and so do its ports.
CDN_NETWORK = re.compile(r'cloudflare|akamai|fastly|incapsula|imperva|sucuri|edgecast|edgio|stackpath|highwinds|cdn77', re.I)

# Services where a forgotten DNS record can sometimes be claimed by a stranger.
TAKEOVER_TARGETS = {
    'github.io': 'GitHub Pages', 'herokuapp.com': 'Heroku', 'herokudns.com': 'Heroku',
    'azurewebsites.net': 'Azure App Service', 'cloudapp.net': 'Azure', 'cloudapp.azure.com': 'Azure',
    'trafficmanager.net': 'Azure Traffic Manager', 'blob.core.windows.net': 'Azure Storage',
    'azureedge.net': 'Azure CDN', 'elasticbeanstalk.com': 'AWS Elastic Beanstalk',
    'ghost.io': 'Ghost', 'myshopify.com': 'Shopify', 'surge.sh': 'Surge', 'bitbucket.io': 'Bitbucket',
    'readthedocs.io': 'Read the Docs', 'wordpress.com': 'WordPress.com', 'pantheonsite.io': 'Pantheon',
    'helpscoutdocs.com': 'Help Scout', 'zendesk.com': 'Zendesk', 'webflow.io': 'Webflow',
    'unbouncepages.com': 'Unbounce', 'netlify.app': 'Netlify', 'fastly.net': 'Fastly',
}
S3_BUCKET = re.compile(r'(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com$')

# DNS values that show which outside services an organization uses.
SERVICE_CLUES = [
    ('MX', r'(google|googlemail)\.com$', 'Google Workspace'), ('MX', r'\.outlook\.com$', 'Microsoft 365'),
    ('MX', r'\.pphosted\.com$', 'Proofpoint'), ('MX', r'\.mimecast', 'Mimecast'), ('MX', r'\.messagelabs\.com$', 'Symantec Email Security'),
    ('MX', r'\.zoho\.', 'Zoho Mail'), ('MX', r'\.barracudanetworks\.com$', 'Barracuda'),
    ('TXT', r'include:_spf\.google\.com', 'Google Workspace'), ('TXT', r'include:spf\.protection\.outlook\.com|^MS=', 'Microsoft 365'),
    ('TXT', r'include:\S*sendgrid\.net', 'SendGrid'), ('TXT', r'include:\S*amazonses\.com', 'Amazon SES'),
    ('TXT', r'include:\S*mailgun\.org', 'Mailgun'), ('TXT', r'include:servers\.mcsv\.net|include:spf\.mandrillapp\.com', 'Mailchimp'),
    ('TXT', r'include:_spf\.salesforce\.com', 'Salesforce'), ('TXT', r'include:mail\.zendesk\.com', 'Zendesk'),
    ('TXT', r'hubspot', 'HubSpot'), ('TXT', r'^google-site-verification=', 'Google Search Console'),
    ('TXT', r'^atlassian-domain-verification=', 'Atlassian'), ('TXT', r'^docusign=', 'DocuSign'),
    ('TXT', r'^stripe-verification=', 'Stripe'), ('TXT', r'^slack-domain-verification=', 'Slack'),
    ('TXT', r'^facebook-domain-verification=', 'Meta'), ('TXT', r'^apple-domain-verification=', 'Apple'),
    ('TXT', r'^adobe-idp-site-verification=', 'Adobe'), ('TXT', r'^dropbox-domain-verification=', 'Dropbox'),
    ('TXT', r'^(okta|onelogin)', 'Okta or OneLogin'), ('TXT', r'^openai-domain-verification=', 'OpenAI'),
    ('TXT', r'^miro-verification=', 'Miro'), ('TXT', r'^notion[-_]domain[-_]verification=', 'Notion'),
    ('TXT', r'^ZOOM_verify_', 'Zoom'), ('TXT', r'^webexdomainverification', 'Webex'),
    ('TXT', r'^1password-site-verification=', '1Password'), ('TXT', r'^teamviewer-sso-verification=', 'TeamViewer'),
    ('NS', r'\.cloudflare\.com$', 'Cloudflare DNS'), ('NS', r'\.awsdns-', 'AWS Route 53'), ('NS', r'\.azure-dns\.', 'Azure DNS'),
    ('NS', r'\.googledomains\.com$', 'Google Cloud DNS'), ('NS', r'\.domaincontrol\.com$', 'GoDaddy DNS'),
]

# Paths in a web archive that are worth opening by hand. The first match wins.
ARCHIVE_KINDS = [
    ('file', 'Backup, configuration or key', re.compile(
        r'(/\.(git|svn|hg|env|aws|ssh|htpasswd|DS_Store)(/|$|\.))'
        r'|(\.(sql|bak|old|orig|swp|zip|rar|7z|tgz|gz|tar|log|conf|config|cfg|ini|ya?ml|pem|key|p12|pfx|jks|kdbx|sqlite3?|db|env)$)', re.I)),
    ('admin', 'Admin or login page', re.compile(
        r'/(phpinfo|phpmyadmin|adminer|jenkins|server-status|wp-admin|wp-login|admin|administrator|login|signin|sso|owa|console|manager/html)([/.]|$)', re.I)),
    ('api', 'API', re.compile(r'/(swagger|openapi|api-docs|graphql|actuator|api)([/.-]|$)', re.I)),
]

NAME_HINTS = {
    'dev', 'development', 'test', 'testing', 'qa', 'uat', 'staging', 'stage', 'stg', 'preprod', 'sandbox', 'demo',
    'old', 'legacy', 'backup', 'bak', 'admin', 'vpn', 'citrix', 'rdp', 'remote', 'owa', 'internal', 'intranet',
    'jenkins', 'gitlab', 'git', 'jira', 'confluence', 'grafana', 'kibana', 'phpmyadmin', 'db', 'database',
}


def archive_kind(path):
    return next((key for key, _, pattern in ARCHIVE_KINDS if pattern.search(path)), None)


def port_issues(ports):
    """Issues for open ports that should not be open to everyone, one per kind."""
    groups = {}
    for port in ports:
        if port in SENSITIVE_PORTS:
            key, service = SENSITIVE_PORTS[port]
            groups.setdefault(key, []).append((port, service))
    return [{'key': key, 'port': found[0][0], 'detail': ', '.join(f'{port}/tcp {service}' for port, service in found)}
            for key, found in groups.items()]


def takeover_service(alias):
    alias = alias.lower().rstrip('.')
    if S3_BUCKET.search(alias):
        return 'Amazon S3'
    return next((name for suffix, name in TAKEOVER_TARGETS.items() if alias.endswith('.' + suffix)), None)


def services_in_use(records):
    """Outside services that DNS records give away: [{'value', 'detail'}]."""
    found = {}
    for _, kind, value in records:
        for clue_kind, pattern, service in SERVICE_CLUES:
            if kind == clue_kind and re.search(pattern, value, re.I):
                found.setdefault(service, set()).add(f'{kind} record')
    return [{'type': 'SERVICE', 'value': service, 'detail': ', '.join(sorted(found[service]))} for service in sorted(found)]


def networks(rows):
    """Who runs the addresses, largest first."""
    groups = {}
    for row in rows:
        network = row.get('network')
        if network:
            group = groups.setdefault(network['name'], {'prefixes': set(), 'hosts': 0, 'asn': network['asn'], 'cdn': network['cdn']})
            group['prefixes'].add(network['prefix'])
            group['hosts'] += 1
    return [{'type': 'NETWORK', 'value': name, 'asn': group['asn'], 'cdn': group['cdn'], 'hosts': group['hosts'],
             'prefixes': sorted(group['prefixes'])[:20]}
            for name, group in sorted(groups.items(), key=lambda item: (-item[1]['hosts'], item[0]))]


def _days_left(expires):
    match = re.match(r'\d{4}-\d{2}-\d{2}', expires or '')
    try:
        return (datetime.date.fromisoformat(match[0]) - datetime.date.today()).days if match else None
    except ValueError:
        return None


def look_first(rows, records, urls, registration, domain):
    """What deserves attention first, one entry per host. All of it still needs to be confirmed."""
    reasons = {}

    def add(rank, host, value, detail, ports=()):
        reasons.setdefault(host, []).append((rank, value, detail, ports))

    allowed = {row['hostname'] for row in rows if row['in_scope']}
    for row in rows:
        if not row['in_scope']:
            continue
        host, report = row['hostname'], row.get('reported') or {}
        # Behind a CDN these describe the provider, not the client.
        if not (row.get('network') or {}).get('cdn'):
            sensitive = [port for port in report.get('ports') or [] if port in SENSITIVE_PORTS]
            if sensitive:
                add(0, host, 'Sensitive services reported open',
                    ', '.join(f'{port} {SENSITIVE_PORTS[port][1]}' for port in sensitive), sensitive)
            if report.get('cves'):
                add(2, host, f'{len(report["cves"])} possible CVE{"s" if len(report["cves"]) > 1 else ""}, guessed from version numbers',
                    ', '.join(report['cves'][:8]), report.get('ports') or [])
        below = host[:-len(domain)].strip('.') if host != domain else ''
        hints = sorted(NAME_HINTS & set(re.split(r'[.-]', below)))
        if hints:
            add(4, host, 'Name suggests a test, admin or internal system', ', '.join(hints))
    for name, kind, value in records:
        service = takeover_service(value) if kind == 'CNAME' and name in allowed else None
        if service:
            add(1, name, f'Points to {service}', f'{value}. Check that the client still owns it, or a stranger could claim it.')
    files = {}
    for url, (host, kind) in urls.items():
        if kind == 'file' and host in allowed:
            files.setdefault(host, []).append(url)
    for host, found in files.items():
        add(3, host, f'{len(found)} archived backup, configuration or key file{"s" if len(found) > 1 else ""}', sorted(found)[0])
    days = _days_left(registration.get('expires'))
    if days is not None and days <= 30:
        add(1, domain, 'Domain registration has expired' if days < 0 else f'Domain registration ends in {days} days', registration['expires'][:10])
    entries = []
    for host, found in sorted(reasons.items(), key=lambda item: (min(reason[0] for reason in item[1]), item[0]))[:100]:
        found.sort(key=lambda reason: reason[0])
        entries.append({'type': 'PRIORITY', 'hostname': host,
                        'reasons': [{'value': value, 'detail': detail} for _, value, detail, _ in found],
                        'check_ports': ', '.join(map(str, sorted({port for *_, ports in found for port in ports})))})
    return entries

"""Turn something a scan noticed into a draft finding with its proof attached.

A lead is not a finding. A tester has to pick it, and the result is a draft that
still goes through review.
"""
from dataclasses import dataclass

from django.core.files.base import ContentFile
from django.db import transaction
from django.utils import timezone

from engagements.models import ActivityLog
from vulns.models import Evidence, Finding


@dataclass(frozen=True)
class Check:
    title: str
    severity: str
    cwe: str
    description: str
    remediation: str


CHECKS = {
    'exposed-database': Check(
        'Database service accepts outside connections', 'medium', 'CWE-668',
        'A database port answers connections from outside its own network. Anyone who can reach it can try passwords, use known flaws, or read data if it needs no login.',
        'Allow only the application servers to reach the port, and require authentication and encryption.'),
    'exposed-remote-access': Check(
        'Remote administration service accepts outside connections', 'medium', 'CWE-668',
        'A Windows or remote desktop service answers connections from outside its own network. These services are common targets for password guessing and ransomware.',
        'Put the service behind a VPN or gateway with multi-factor authentication and block the port at the firewall.'),
    'exposed-control-api': Check(
        'Container or cluster control port accepts outside connections', 'medium', 'CWE-668',
        'A Docker, etcd or Kubernetes control port answers connections from outside its own network. Without a login, it can give full control of the servers behind it. Confirm whether it asks for one.',
        'Allow only administration hosts to reach the port, and require client certificates.'),
    'cleartext-service': Check(
        'Service sends data without encryption', 'low', 'CWE-319',
        'An FTP, Telnet or rsync port is open. These protocols normally send logins and data in clear text. Confirm that encryption is not in use.',
        'Replace the service with SFTP, SSH or another encrypted protocol, then close the port.'),
    'plain-http': Check(
        'Site is available without encryption', 'medium', 'CWE-319',
        'The site answers over plain HTTP without sending visitors to HTTPS. Anyone on the network path can read or change the traffic.',
        'Redirect every HTTP request to HTTPS, then enable HSTS.'),
    'untrusted-certificate': Check(
        'TLS certificate is not trusted', 'medium', 'CWE-295',
        'Browsers cannot verify the certificate this server presents, so visitors get used to clicking through warnings that would also appear during an attack.',
        'Install a valid certificate for this hostname, include the intermediate chain, and automate renewal.'),
    'missing-hsts': Check(
        'HSTS is not enabled', 'low', 'CWE-319',
        'Without Strict-Transport-Security, a first visit over HTTP can be intercepted before the redirect to HTTPS.',
        'Send Strict-Transport-Security with a max-age of at least one year once every subdomain supports HTTPS.'),
    'missing-csp': Check(
        'No Content-Security-Policy', 'info', 'CWE-693',
        'The page sets no Content-Security-Policy, so nothing limits what an injected script could load or send. This is a missing second layer, not a vulnerability by itself.',
        'Add a policy that limits scripts to trusted sources. Start in report-only mode.'),
    'missing-frame-protection': Check(
        'Page can be framed by other sites', 'low', 'CWE-1021',
        'Neither X-Frame-Options nor a frame-ancestors policy is set. Another site can load this page in a frame and trick a signed-in visitor into clicking on it.',
        "Send Content-Security-Policy: frame-ancestors 'self', or X-Frame-Options: SAMEORIGIN."),
    'missing-nosniff': Check(
        'MIME sniffing is not disabled', 'info', 'CWE-693',
        'X-Content-Type-Options is missing, so some browsers may treat an uploaded or text response as script.',
        'Send X-Content-Type-Options: nosniff.'),
    'cookie-without-secure': Check(
        'Cookie can be sent without encryption', 'low', 'CWE-614',
        'A cookie set over HTTPS has no Secure attribute, so the browser also sends it over plain HTTP.',
        'Add the Secure attribute to every cookie.'),
    'cookie-without-httponly': Check(
        'Cookie is readable by scripts', 'info', 'CWE-1004',
        'A cookie has no HttpOnly attribute, so an injected script could read it. This matters if the cookie identifies a session. Confirm what it is for.',
        'Add HttpOnly to session cookies and any cookie the page itself does not read.'),
    'exposed-git': Check(
        'Git repository is exposed', 'high', 'CWE-527',
        'The .git directory is served to anyone. The full source code and its history, including deleted secrets, can usually be rebuilt from it.',
        'Block access to .git on the web server, deploy without it, and rotate every secret the history contains.'),
    'exposed-env': Check(
        'Environment file is exposed', 'high', 'CWE-538',
        'The .env file is served to anyone. These files normally hold database passwords, API keys and signing secrets. Values are masked in the attached evidence.',
        'Move the file outside the web root, block dot files on the web server, and rotate every secret in it.'),
    'exposed-htpasswd': Check(
        'Password file is exposed', 'high', 'CWE-538',
        'The .htpasswd file is served to anyone. Its password hashes can be cracked offline. Hashes are masked in the attached evidence.',
        'Move the file outside the web root and change the passwords in it.'),
    'exposed-phpinfo': Check(
        'phpinfo page is public', 'low', 'CWE-200',
        'A phpinfo page shows versions, paths, modules and environment variables that help an attacker choose the next step.',
        'Delete the page.'),
    'exposed-server-status': Check(
        'Apache server status is public', 'low', 'CWE-200',
        'The status page lists client addresses and the URLs being requested, which can include tokens.',
        'Limit the status page to localhost or an admin network.'),
    'directory-listing': Check(
        'Directory listing is enabled', 'low', 'CWE-548',
        'The server lists the files in this directory, so files nobody links to can be found.',
        'Turn directory listing off and check whether anything sensitive was listed.'),
    'missing-spf': Check(
        'No SPF record', 'low', 'CWE-290',
        'The domain receives email but publishes no SPF record, so receivers cannot tell which servers may send in its name.',
        'Publish an SPF record that lists the real senders and ends in -all.'),
    'missing-dmarc': Check(
        'No DMARC record', 'low', 'CWE-290',
        'The domain receives email but publishes no DMARC policy, so forged messages in its name are not rejected or reported.',
        'Publish a DMARC record with reporting, then move it to quarantine and reject.'),
    'dmarc-not-enforced': Check(
        'DMARC does not reject forged email', 'info', 'CWE-290',
        'The DMARC policy is p=none. Forged messages are reported but still delivered.',
        'After reading the reports, move the policy to quarantine and then reject.'),
}


def scan_leads(scan):
    """Everything in this scan that could become a finding, most severe first."""
    leads, seen = [], set()
    for row in scan.parsed_results if isinstance(scan.parsed_results, list) else []:
        if not isinstance(row, dict):
            continue
        for source in [row, *(row.get('directories') or [])]:
            for issue in source.get('issues') or []:
                check = CHECKS.get(issue.get('key'))
                if check is None:
                    continue
                url = source.get('url') or ''
                detail = issue.get('detail', '')
                lead_id = '|'.join((issue['key'], url, detail))
                if lead_id in seen:
                    continue
                seen.add(lead_id)
                leads.append({
                    'id': lead_id, 'key': issue['key'], 'title': check.title, 'severity': check.severity,
                    'detail': detail, 'url': url, 'host': row.get('hostname') or scan.target,
                    'response': source.get('response') or '', 'port': issue.get('port'),
                })
    order = {name: rank for rank, name in enumerate(Finding.Severity.values)}
    return sorted(leads, key=lambda lead: order[lead['severity']])


def _existing_finding(scan, lead):
    endpoint, _ = _location(lead)
    return Finding.objects.filter(
        engagement=scan.engagement, title=CHECKS[lead['key']].title, host=lead['host'], endpoint=endpoint,
        parameter=lead['detail'][:200] if lead['key'].startswith('cookie') else '',
    ).first()


def _location(lead):
    from urllib.parse import urlsplit
    parts = urlsplit(lead['url'])
    port = {'https': 443, 'http': 80}.get(parts.scheme)
    return parts.path[:Finding._meta.get_field('endpoint').max_length], port or lead.get('port')


def _how_to_confirm(lead):
    if lead['url']:
        return f'Request `{lead["url"]}` and check the response.'
    if lead.get('port'):
        return f'Connect to `{lead["host"]}` on {lead["detail"]} and check whether it asks for a login.'
    return f'Look up the DNS records of `{lead["host"]}`.'


def leads_with_status(scan):
    leads = scan_leads(scan)
    for lead in leads:
        lead['finding'] = _existing_finding(scan, lead)
    return leads


@transaction.atomic
def create_finding(*, actor, scan, lead_id):
    """Create the draft for a lead. Returns (finding, created)."""
    lead = next((lead for lead in scan_leads(scan) if lead['id'] == lead_id), None)
    if lead is None:
        raise LookupError('This scan has no such result.')
    existing = _existing_finding(scan, lead)
    if existing:
        return existing, False
    check = CHECKS[lead['key']]
    endpoint, port = _location(lead)
    host = scan.engagement.discovered_hosts.filter(hostname=lead['host']).first()
    observed = (scan.completed_at or timezone.now()).strftime('%Y-%m-%d %H:%M UTC')
    description = check.description
    if lead['detail']:
        description += f'\n\nObserved: `{lead["detail"].replace("`", "")}`'
    finding = Finding.objects.create(
        engagement=scan.engagement, found_by=actor, discovered_host=host,
        title=check.title, severity=check.severity, severity_basis=Finding.SeverityBasis.DECLARED,
        description=description, remediation=check.remediation, cwe_id=check.cwe,
        host=lead['host'], port=port, url=lead['url'], endpoint=endpoint,
        parameter=lead['detail'][:200] if lead['key'].startswith('cookie') else '',
        tool_source='Vulnex scan',
        proof_of_concept=_how_to_confirm(lead),
    )
    lines = [f'{scan.get_scan_type_display()} of {scan.target}', f'Observed {observed}', f'Check: {check.title}']
    if lead['detail']:
        lines.append(f'Detail: {lead["detail"]}')
    if lead['response']:
        lines += ['', f'GET {lead["url"]}', '', lead['response']]
    elif not lead['url']:
        lines += [''] + [f'{row["type"]:6} {row["hostname"]}  {row["value"]}'
                         for row in scan.parsed_results if row.get('type') not in (None, 'CHECK')]
        for row in scan.parsed_results:
            lines += [f'{port["port"]}/{port.get("protocol", "tcp")} {port.get("state", "open")} {port.get("service", "")} {port.get("product", "")}'.rstrip()
                      for port in row.get('ports') or []]
    Evidence.objects.create(
        finding=finding, uploaded_by=actor, caption=f'Scan output, {observed}',
        request_response=f'GET {lead["url"]}\n\n{lead["response"]}' if lead['response'] else '',
        file=ContentFile('\n'.join(lines).encode(), f'{lead["key"]}.txt'),
    )
    ActivityLog.objects.create(
        engagement=scan.engagement, user=actor, action=f'Added finding from scan: {finding.title}')
    return finding, True

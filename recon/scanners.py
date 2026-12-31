"""Built-in scanners: sockets, HTTP and DNS from Python, no external tools.

They cover the first look at a target. For depth, run Nmap or Nuclei and import
the result.
"""
import http.client
import ipaddress
import re
import secrets
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextvars import ContextVar
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.resolver
from django.conf import settings

from .scope import ScopeViolation, current_scope

_ACTIVE_SCOPE = ContextVar("scan_scope", default=None)
MAX_PORTS = 1024
USER_AGENT = 'Mozilla/5.0 (compatible; Vulnex/1.0)'


# ── Common ports to scan ──
COMMON_PORTS = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
    80: 'http', 81: 'http-alt', 88: 'kerberos', 110: 'pop3', 111: 'rpcbind', 135: 'msrpc',
    139: 'netbios-ssn', 143: 'imap', 389: 'ldap', 443: 'https', 445: 'microsoft-ds',
    465: 'smtps', 587: 'submission', 636: 'ldaps', 873: 'rsync',
    993: 'imaps', 995: 'pop3s', 1433: 'ms-sql', 1521: 'oracle', 2049: 'nfs',
    2375: 'docker', 3000: 'http-alt', 3306: 'mysql', 3389: 'ms-wbt-server', 5000: 'http-alt',
    5432: 'postgresql', 5601: 'kibana', 5672: 'amqp', 5900: 'vnc', 5985: 'winrm',
    6379: 'redis', 6443: 'kubernetes', 8000: 'http-alt', 8080: 'http-proxy', 8081: 'http-alt',
    8443: 'https-alt', 8888: 'http-alt', 9000: 'http-alt', 9090: 'http-alt',
    9200: 'elasticsearch', 9443: 'https-alt', 10250: 'kubelet', 11211: 'memcached', 27017: 'mongodb',
}

# ── Subdomain wordlist ──
SUBDOMAIN_WORDLIST = [
    'www', 'mail', 'ftp', 'api', 'dev', 'staging', 'test', 'admin',
    'portal', 'blog', 'shop', 'store', 'app', 'secure', 'vpn',
    'remote', 'ns1', 'ns2', 'mx', 'smtp', 'pop', 'imap', 'webmail',
    'cpanel', 'whm', 'autodiscover', 'autoconfig', 'cdn', 'media',
    'static', 'assets', 'img', 'images', 'docs', 'wiki', 'git',
    'gitlab', 'jenkins', 'ci', 'jira', 'confluence', 'grafana',
    'monitor', 'status', 'dashboard', 'sso', 'auth', 'login',
    'register', 'beta', 'demo', 'sandbox', 'internal', 'intranet',
    'backup', 'db', 'database', 'redis', 'elastic', 'kibana',
    'm', 'mobile', 'ws', 'socket', 'proxy', 'gateway', 'edge',
]

# ── Common directories ──
COMMON_DIRS = [
    '/', '/robots.txt', '/sitemap.xml', '/.env', '/.git/HEAD',
    '/admin/', '/login/', '/wp-admin/', '/wp-login.php',
    '/administrator/', '/phpmyadmin/', '/cpanel/', '/webmail/',
    '/.htaccess', '/.htpasswd', '/server-status', '/server-info',
    '/api/', '/api/v1/', '/graphql', '/swagger/', '/docs/',
    '/backup/', '/backups/', '/dump/', '/config/', '/conf/',
    '/.well-known/security.txt', '/security.txt',
    '/info.php', '/phpinfo.php', '/test/', '/debug/',
    '/uploads/', '/upload/', '/files/', '/tmp/',
    '/console/', '/shell/', '/cmd/', '/exec/',
    '/wp-content/', '/wp-includes/', '/wp-json/',
    '/.svn/', '/.git/', '/.hg/', '/.bzr/',
    '/elmah.axd', '/trace.axd', '/web.config',
]


def _is_internal_ip(ip_str: str) -> bool:
    """True for every address that is not on the public internet."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # is_global also covers ranges is_private misses, such as 100.64.0.0/10,
    # where some clouds keep their metadata service.
    return not ip.is_global or ip.is_multicast


def _private_scan_allowed(ip_str: str) -> bool:
    """An internal address may be scanned only when the server owner turned this
    on and the engagement lists the address itself. A hostname that happens to
    resolve to an internal address does not count. Loopback, link-local and
    metadata addresses are never allowed.
    """
    if not getattr(settings, 'SCAN_ALLOW_PRIVATE_TARGETS', False):
        return False
    policy = _ACTIVE_SCOPE.get()
    ip = ipaddress.ip_address(ip_str)
    lan = any(ip in ipaddress.ip_network(block) for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
    return bool(policy and lan and policy.lists_address(ip_str))


def _host_of(target: str) -> str:
    """The bare hostname of a target that may carry a scheme, port or path."""
    target = target.strip().rstrip('/')
    if target.startswith(('http://', 'https://')):
        target = target.split('://')[1].split('/')[0]
    if ':' in target and not target.startswith('['):
        target = target.split(':')[0]
    return target


def _validate_target(target: str) -> tuple[str, str]:
    """Return ``(hostname, ip)`` after checking that the address may be scanned.

    Callers must connect to the returned IP. Resolving the name again would let
    a DNS server give a public address here and an internal one to the scanner.
    """
    if target.strip().rstrip('/') == '::1':
        raise ValueError('Scanning internal targets is not allowed: ::1')
    target = _host_of(target)
    if target in ('localhost', '127.0.0.1', '0.0.0.0'):
        raise ValueError(f'Scanning internal targets is not allowed: {target}')
    try:
        resolved_ip = socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError(f'Could not resolve hostname: {target}')
    if _is_internal_ip(resolved_ip) and not _private_scan_allowed(resolved_ip):
        raise ValueError(f'Scanning internal/private IPs is not allowed: {target} ({resolved_ip})')
    policy = _ACTIVE_SCOPE.get()
    if policy:
        policy.check_address(target, resolved_ip)
    return target, resolved_ip


def parse_ports(text: str) -> list[int]:
    """'22, 80, 8000-8010' as a sorted list. Raises ValueError with the reason."""
    ports = set()
    for part in text.replace(' ', ',').split(','):
        if not part:
            continue
        match = re.fullmatch(r'(\d{1,5})(?:-(\d{1,5}))?', part)
        if not match:
            raise ValueError(f'"{part}" is not a port or a range such as 8000-8010.')
        low, high = int(match[1]), int(match[2] or match[1])
        if not 1 <= low <= high <= 65535:
            raise ValueError(f'"{part}" is outside 1-65535 or the wrong way round.')
        ports.update(range(low, high + 1))
        if len(ports) > MAX_PORTS:
            raise ValueError(f'Scan at most {MAX_PORTS} ports at a time. Use Nmap for full ranges and import the result.')
    return sorted(ports)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a fixed IP that still names the site during the handshake.

    Servers that host many sites on one address choose the certificate, and
    often whether to answer at all, by that name.
    """

    def __init__(self, hostname, ip, port, timeout, context):
        super().__init__(hostname, port, timeout=timeout, context=context)
        self._ip, self._tls = ip, context

    def connect(self):
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)


def _pinned_http_get(hostname: str, ip: str, path: str, use_https: bool, timeout: int = 8, port: int | None = None):
    """GET from an address that _validate_target already approved.

    Returns (status, headers, body). Header lookups ignore case. The body is
    capped at 50 KB.
    """
    port = port or (443 if use_https else 80)
    if use_https:
        # Certificates are checked separately (_certificate_problem). Here an
        # expired or self-signed one must not stop us from looking at the site.
        conn = _PinnedHTTPSConnection(hostname, ip, port, timeout, ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    default = port == (443 if use_https else 80)
    try:
        conn.request('GET', path or '/', headers={
            'Host': hostname if default else f'{hostname}:{port}',
            'User-Agent': USER_AGENT,
            'Accept': '*/*',
            'Connection': 'close',
        })
        resp = conn.getresponse()
        return resp.status, resp.headers, resp.read(50000)
    finally:
        conn.close()


def _certificate_problem(hostname: str, ip: str, port: int = 443) -> str:
    """Why a browser would not trust this certificate, or '' if it would."""
    try:
        with socket.create_connection((ip, port), timeout=6) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=hostname):
                return ''
    except ssl.SSLCertVerificationError as exc:
        return exc.verify_message or 'certificate verification failed'
    except OSError:
        return ''


def _response_text(status, headers, body: bytes = b'', limit: int = 4000) -> str:
    """A response as it goes into evidence. Cookie values are masked."""
    lines = [f'HTTP {status}']
    for name, value in headers.items():
        if name.lower() == 'set-cookie':
            value = re.sub(r'=[^;]*', '=[masked]', value, count=1)
        lines.append(f'{name}: {value}')
    text = '\n'.join(lines)
    if body:
        text += '\n\n' + body.decode('utf-8', errors='replace')
    return text.replace('\x00', '')[:limit]


def _sanitize_banner(raw: str) -> str:
    """Remove null bytes and control chars that break PostgreSQL jsonb."""
    return raw.replace('\x00', '').replace('\u0000', '')[:200]


def _grab_banner(ip: str, port: int, timeout: float = 2.0, hostname: str = '') -> str:
    """Try to grab service banner from an open port."""
    try:
        if port in (443, 465, 636, 993, 995, 6443, 8443, 9443, 10250):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=hostname or None) as s:
                    s.settimeout(timeout)
                    try:
                        # Send HTTP request for web ports
                        if port in (443, 6443, 8443, 9443, 10250):
                            s.sendall(b'HEAD / HTTP/1.0\r\nHost: ' + (hostname or ip).encode() + b'\r\n\r\n')
                        banner = s.recv(512).decode('utf-8', errors='replace').strip()
                        return _sanitize_banner(banner)
                    except (socket.timeout, OSError):
                        return ''
        else:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                s.settimeout(timeout)
                if COMMON_PORTS.get(port, 'unknown').startswith(('http', 'elastic', 'kibana', 'docker', 'unknown')):
                    s.sendall(b'HEAD / HTTP/1.0\r\nHost: ' + (hostname or ip).encode() + b'\r\n\r\n')
                try:
                    banner = s.recv(512).decode('utf-8', errors='replace').strip()
                    return _sanitize_banner(banner)
                except (socket.timeout, OSError):
                    return ''
    except Exception:
        return ''


def _service_name(port: int) -> str:
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    try:
        return socket.getservbyport(port, 'tcp')
    except OSError:
        return 'unknown'


def _product_from_banner(banner: str) -> str:
    lines = [line.strip() for line in banner.splitlines() if line.strip()]
    for line in lines:
        if line.lower().startswith('server:'):
            return line.split(':', 1)[1].strip()
    if lines and not lines[0].startswith(('HTTP', '<')) and len(lines[0]) < 100:
        return lines[0]
    return ''


def _check_port(ip: str, port: int, timeout: float = 1.5, hostname: str = '') -> dict | None:
    """Check if a single port is open."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            pass
    except OSError:
        return None
    result = {'port': port, 'protocol': 'tcp', 'state': 'open', 'service': _service_name(port)}
    product = _product_from_banner(_grab_banner(ip, port, hostname=hostname))
    if product:
        result['product'] = product
    return result


def scan_ports(target: str, ports: str = '') -> list[dict]:
    """TCP connect scan of the common ports, or of the ports given."""
    clean_target, ip = _validate_target(target)
    numbers = parse_ports(ports) or list(COMMON_PORTS)
    open_ports = []
    with ThreadPoolExecutor(max_workers=50) as executor:
        futures = [executor.submit(_check_port, ip, port, hostname=clean_target if clean_target != ip else '')
                   for port in numbers]
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
    open_ports.sort(key=lambda x: x['port'])
    return [{
        'host': clean_target,
        'hostname': clean_target,
        'ip': ip,
        'ports': open_ports,
        'note': f'{len(open_ports)} open of {len(numbers)} TCP ports checked.',
    }]


def scan_subdomains(target: str, known=()) -> list[dict]:
    """Resolve a list of common names, plus names that are already known."""
    target = _host_of(target)
    # Refuses a base domain on an internal address.
    _validate_target(target)

    found = []
    policy = _ACTIVE_SCOPE.get()

    def _try_resolve(fqdn):
        # Runs in worker threads, where _ACTIVE_SCOPE is not set: use `policy`.
        try:
            if policy:
                policy.check(fqdn)
            ip = socket.gethostbyname(fqdn)
            if policy:
                policy.check_address(fqdn, ip)
        except (socket.gaierror, ScopeViolation):
            return None
        # Drop subdomains that resolve to internal IPs (split-horizon DNS).
        if _is_internal_ip(ip):
            return None
        return {'hostname': fqdn, 'ip': ip}

    # Some domains answer for every name. Such an answer proves nothing.
    wildcard = _try_resolve(f'vulnex-{secrets.token_hex(6)}.{target}')

    with ThreadPoolExecutor(max_workers=40) as executor:
        futures = {
            executor.submit(_try_resolve, name): name
            for name in dict.fromkeys([*known, *(f'{word}.{target}' for word in SUBDOMAIN_WORDLIST)])
        }
        for future in as_completed(futures):
            result = future.result()
            # A known name has other proof that it exists.
            if result and (futures[future] in known or not (wildcard and result['ip'] == wildcard['ip'])):
                found.append(result)

    # Also check the base domain itself
    try:
        base_ip = socket.gethostbyname(target)
        if policy:
            policy.check_address(target, base_ip)
        if not _is_internal_ip(base_ip):
            found.insert(0, {'hostname': target, 'ip': base_ip})
    except (socket.gaierror, ScopeViolation):
        pass

    found.sort(key=lambda x: x['hostname'])
    if wildcard:
        found.append({'note': f'*.{target} resolves to {wildcard["ip"]} for any name. Guessed names with that address were left out.'})
    return found


def _fingerprint(headers, body_bytes: bytes) -> list[str]:
    """Technologies named by one response."""
    body = body_bytes.decode('utf-8', errors='replace')
    technologies = [headers[name] for name in ('Server', 'X-Powered-By', 'X-Generator') if headers.get(name)]
    if headers.get('X-AspNet-Version'):
        technologies.append(f"ASP.NET {headers['X-AspNet-Version']}")

    # Cookie-based detection
    set_cookie = '\n'.join(headers.get_all('Set-Cookie') or [])
    if 'PHPSESSID' in set_cookie:
        technologies.append('PHP')
    if 'JSESSIONID' in set_cookie:
        technologies.append('Java')
    if 'ASP.NET' in set_cookie:
        technologies.append('ASP.NET')
    if 'laravel_session' in set_cookie:
        technologies.append('Laravel')
    if 'csrftoken' in set_cookie.lower() and 'django' not in [t.lower() for t in technologies]:
        technologies.append('Django (likely)')
    if 'express.sid' in set_cookie or 'connect.sid' in set_cookie:
        technologies.append('Node.js/Express')

    # Body-based detection
    body_lower = body.lower()
    if 'wp-content' in body_lower or 'wp-includes' in body_lower:
        technologies.append('WordPress')
    if '/media/jui/' in body_lower or 'com_content' in body_lower:
        technologies.append('Joomla')
    if 'drupal-settings-json' in body_lower or '/sites/default/files' in body_lower:
        technologies.append('Drupal')
    if 'cdn.shopify.com' in body_lower:
        technologies.append('Shopify')

    # Meta generator tag
    gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\'](.*?)["\']', body, re.I)
    if gen_match:
        gen_val = gen_match.group(1)
        if gen_val not in technologies:
            technologies.append(gen_val)

    # JavaScript frameworks
    if 'react' in body_lower and ('reactdom' in body_lower or 'react-dom' in body_lower or '_react' in body_lower):
        technologies.append('React')
    if 'vue' in body_lower and ('vue.js' in body_lower or 'vue.min' in body_lower or '__vue__' in body_lower):
        technologies.append('Vue.js')
    if 'angular' in body_lower and ('ng-version' in body_lower or 'angular.js' in body_lower):
        technologies.append('Angular')
    if re.search(r'jquery[\w.-]*\.js', body_lower):
        # Try to get version
        jq_match = re.search(r'jquery[/-](\d+(?:\.\d+)+)', body_lower)
        technologies.append(f'jQuery {jq_match.group(1)}' if jq_match else 'jQuery')
    if re.search(r'bootstrap(\.bundle)?(\.min)?\.(css|js)', body_lower):
        technologies.append('Bootstrap')

    unique = {}
    for name in technologies:
        unique.setdefault(name.strip().lower(), name.strip()[:200])
    return list(unique.values())


def _header_issues(headers, use_https: bool) -> list[dict]:
    csp = headers.get('Content-Security-Policy', '')
    issues = []
    if not csp:
        issues.append({'key': 'missing-csp'})
    if not headers.get('X-Frame-Options') and 'frame-ancestors' not in csp:
        issues.append({'key': 'missing-frame-protection'})
    if not headers.get('X-Content-Type-Options'):
        issues.append({'key': 'missing-nosniff'})
    if use_https and not headers.get('Strict-Transport-Security'):
        issues.append({'key': 'missing-hsts'})
    for cookie in headers.get_all('Set-Cookie') or []:
        name = cookie.split('=', 1)[0].strip()[:80]
        attributes = {part.split('=')[0].strip().lower() for part in cookie.split(';')[1:]}
        if use_https and 'secure' not in attributes:
            issues.append({'key': 'cookie-without-secure', 'detail': name})
        if 'httponly' not in attributes:
            issues.append({'key': 'cookie-without-httponly', 'detail': name})
    return issues


def _open_site(host: str, ip: str, use_https: bool):
    """Fetch the front page, following redirects that stay on this site.

    Returns None if nothing answers, else a dict with the last response and,
    in ``leaves_to``, the address a redirect to another site pointed to.
    """
    scheme = 'https' if use_https else 'http'
    url = f'{scheme}://{host}/'
    for _ in range(4):
        path = urlsplit(url).path or '/'
        if urlsplit(url).query:
            path += '?' + urlsplit(url).query
        try:
            status, headers, body = _pinned_http_get(host, ip, path, use_https=use_https)
        except (OSError, http.client.HTTPException, ValueError):
            return None
        site = {'url': url, 'status': status, 'headers': headers, 'body': body, 'leaves_to': ''}
        location = headers.get('Location')
        if status not in (301, 302, 303, 307, 308) or not location:
            return site
        target = urljoin(url, location)
        try:
            parts = urlsplit(target)
            same_site = (parts.scheme, parts.hostname, parts.port or None) == (scheme, host, None)
        except ValueError:
            same_site = False
        if not same_site or not re.fullmatch(r'[\x21-\x7e]+', target):
            site['leaves_to'] = target[:500]
            return site
        url = target
    return site


def detect_technologies(target: str) -> list[dict]:
    """Look at the site over HTTPS and HTTP: technologies, headers, certificate."""
    host, ip = _validate_target(target)
    results = []
    sites = {scheme: _open_site(host, ip, scheme == 'https') for scheme in ('https', 'http')}
    for scheme, site in sites.items():
        if site is None:
            continue
        use_https = scheme == 'https'
        result = {
            'hostname': host, 'ip': ip, 'url': site['url'], 'http_status': site['status'],
            'technologies': _fingerprint(site['headers'], site['body']),
            'issues': [], 'response': _response_text(site['status'], site['headers']),
        }
        if site['leaves_to']:
            result['redirects_to'] = site['leaves_to']
        else:
            result['issues'] = _header_issues(site['headers'], use_https)
        if use_https:
            problem = _certificate_problem(host, ip)
            if problem:
                result['issues'].append({'key': 'untrusted-certificate', 'detail': problem})
        elif not site['leaves_to'].startswith('https://'):
            result['issues'].insert(0, {'key': 'plain-http'})
        results.append(result)
    if not results:
        return [{'hostname': host, 'ip': ip, 'technologies': [], 'note': 'No web server answered on port 443 or 80.'}]
    return results


def _dns_records(name: str, record_type: str) -> list[str] | None:
    """Answers as text, [] if there are none, None if DNS did not answer."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    try:
        answer = resolver.resolve(name, record_type)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError):
        return None
    if record_type == 'TXT':
        return [b''.join(record.strings).decode('utf-8', errors='replace') for record in answer]
    return [record.to_text().rstrip('.') for record in answer]


def enum_dns(target: str) -> list[dict]:
    """DNS records of the target, and whether its email can be spoofed."""
    target = _host_of(target)
    policy = _ACTIVE_SCOPE.get()
    results = []
    for record_type, family in (('A', socket.AF_INET), ('AAAA', socket.AF_INET6)):
        try:
            addresses = {info[4][0] for info in socket.getaddrinfo(target, None, family)}
        except OSError:
            continue
        for address in sorted(addresses):
            if policy:
                try:
                    policy.check_address(target, address)
                except ScopeViolation:
                    continue
            results.append({'type': record_type, 'hostname': target, 'value': address})
            if record_type == 'A':
                try:
                    results.append({'type': 'PTR', 'hostname': address, 'value': socket.gethostbyaddr(address)[0]})
                except OSError:
                    pass
    if _is_ip(target):
        return results or [{'type': 'INFO', 'hostname': target, 'value': 'No reverse DNS name'}]

    records = {kind: _dns_records(target, kind) for kind in ('CNAME', 'MX', 'NS', 'TXT', 'CAA')}
    for kind, values in records.items():
        results += [{'type': kind, 'hostname': target, 'value': value[:1000]} for value in values or []]

    # Only a domain that takes email needs these, and only a real "no such
    # record" counts. A DNS timeout is not a finding.
    if [value for value in records['MX'] or [] if value not in ('0', '0 .')]:
        dmarc = _dns_records(f'_dmarc.{target}', 'TXT')
        issues = []
        if records['TXT'] is not None and not any(t.lower().startswith('v=spf1') for t in records['TXT']):
            issues.append({'key': 'missing-spf'})
        if dmarc is not None and not any(t.lower().startswith('v=dmarc1') for t in dmarc):
            issues.append({'key': 'missing-dmarc'})
        elif any(re.search(r';\s*p\s*=\s*none', t, re.I) for t in dmarc or []):
            issues.append({'key': 'dmarc-not-enforced'})
        for value in dmarc or []:
            results.append({'type': 'TXT', 'hostname': f'_dmarc.{target}', 'value': value[:1000]})
        if issues:
            results.append({'type': 'CHECK', 'hostname': target, 'value': 'Email spoofing protection', 'issues': issues})
    if not results and None in records.values():
        raise ValueError('The DNS server did not answer, so nothing is known about this name.')
    return results or [{'type': 'INFO', 'hostname': target, 'value': 'No DNS records resolved'}]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


WHOIS_LIMIT = 64 * 1024


def _whois_query(server: str, query: str) -> str:
    """One WHOIS request, bounded in size and time."""
    deadline = time.monotonic() + 15
    response = b''
    with socket.create_connection((server, 43), timeout=10) as conn:
        conn.sendall((query + '\r\n').encode())
        while len(response) < WHOIS_LIMIT and time.monotonic() < deadline:
            chunk = conn.recv(4096)
            if not chunk:
                break
            response += chunk
    return response[:WHOIS_LIMIT].decode('utf-8', errors='replace')


def lookup_whois(target: str) -> list[dict]:
    """Registration data for the domain or address, from its own registry."""
    target = _host_of(target)
    # Registries know example.com, not api.example.com.
    names = [target]
    if not _is_ip(target):
        labels = target.split('.')
        names = ['.'.join(labels[i:]) for i in range(max(len(labels) - 1, 1))]
    try:
        # IANA knows the registry of every top-level domain and address block.
        referral = _whois_query('whois.iana.org', target if _is_ip(target) else target.rsplit('.', 1)[-1])
        match = re.search(r'^(?:refer|whois):\s*([a-z0-9.-]+)\s*$', referral, re.I | re.M)
        if not match:
            return [{'hostname': target, 'note': 'No WHOIS server is published for this target.'}]
        raw_output = ''
        for name in names:
            raw_output = _whois_query(match[1], name)
            if _is_ip(target) or re.search(r'^\s*(domain name|domain|registrar):', raw_output, re.I | re.M):
                break
        else:
            return [{'hostname': target, 'note': 'The registry has no record for this domain.'}]
    except OSError as exc:
        return [{'hostname': target, 'note': f'WHOIS lookup failed: {exc}'}]

    # Parse key fields
    info = {'hostname': target}
    fields = {}
    for line in raw_output.splitlines():
        line = line.strip()
        if ':' in line and not line.startswith('%') and not line.startswith('#'):
            key, _, value = line.partition(':')
            key = key.strip().lower()
            value = value.strip()
            if value and key not in fields:
                fields[key] = value

    # Extract common fields
    for key_name, display_name in [
        ('registrar', 'registrar'),
        ('registrant organization', 'organization'),
        ('orgname', 'organization'),
        ('netname', 'network'),
        ('cidr', 'range'),
        ('inetnum', 'range'),
        ('registrant country', 'country'),
        ('creation date', 'created'),
        ('registry expiry date', 'expires'),
        ('updated date', 'updated'),
        ('name server', 'nameserver'),
        ('registrant name', 'registrant'),
        ('domain name', 'domain'),
        ('dnssec', 'dnssec'),
    ]:
        if key_name in fields:
            info[display_name] = fields[key_name]

    # Also get all name servers
    nameservers = []
    for line in raw_output.splitlines():
        line = line.strip()
        if line.lower().startswith('name server:'):
            ns = line.split(':', 1)[1].strip()
            if ns and ns not in nameservers:
                nameservers.append(ns)
    if nameservers:
        info['nameservers'] = nameservers

    info['raw_length'] = len(raw_output)

    return [info]


# What a real hit looks like. A 200 alone proves nothing on sites that answer
# every address with the same page.
EXPOSURE_SIGNATURES = {
    '/.git/HEAD': ('exposed-git', re.compile(rb'\A(ref: refs/|[0-9a-f]{40}\s*\Z)')),
    '/.env': ('exposed-env', re.compile(rb'^[A-Z][A-Z0-9_]*\s*=', re.M)),
    '/.htpasswd': ('exposed-htpasswd', re.compile(rb'^[^\s:<]+:(\$|\{SHA\})', re.M)),
    '/phpinfo.php': ('exposed-phpinfo', re.compile(rb'<title>[^<]*phpinfo\(\)|PHP Version', re.I)),
    '/info.php': ('exposed-phpinfo', re.compile(rb'<title>[^<]*phpinfo\(\)|PHP Version', re.I)),
    '/server-status': ('exposed-server-status', re.compile(rb'Apache (Server )?Status', re.I)),
}
DIRECTORY_LISTING = re.compile(rb'<title>\s*(Index of /|Directory listing for /)', re.I)


def _exposure(path: str, body: bytes) -> str:
    key, signature = EXPOSURE_SIGNATURES.get(path, ('', None))
    if signature and signature.search(body):
        return key
    return 'directory-listing' if DIRECTORY_LISTING.search(body) else ''


def _looks_the_same(a, b) -> bool:
    """Is this the page the site shows for an address that does not exist?"""
    if a['status'] != b['status']:
        return False
    if a['status'] in (301, 302, 303, 307, 308):
        return a['redirect'].replace(a['path'], '') == b['redirect'].replace(b['path'], '')
    # Error pages often repeat the address, so allow a small difference.
    return abs(a['size'] - b['size']) <= 32 + abs(len(a['path']) - len(b['path'])) * 4


def bruteforce_dirs(target: str) -> list[dict]:
    """Ask for well-known paths, over HTTPS if the site has it."""
    host, ip = _validate_target(target)
    site = _open_site(host, ip, True)
    use_https = site is not None
    if site is None:
        site = _open_site(host, ip, False)
    if site is None:
        return [{'hostname': host, 'ip': ip, 'directories': [], 'note': 'No web server answered on port 443 or 80.'}]
    base = f"{'https' if use_https else 'http'}://{host}"

    def _probe(path):
        try:
            status, headers, body = _pinned_http_get(host, ip, path, use_https=use_https, timeout=6)
        except (OSError, http.client.HTTPException, ValueError):
            return None
        return {'path': path, 'status': status, 'size': len(body), 'redirect': headers.get('Location') or '',
                'headers': headers, 'body': body}

    # Two unknown addresses, because some servers treat dot files differently.
    missing = [probe for probe in map(_probe, (f'/vulnex-{secrets.token_hex(8)}', f'/.vulnex-{secrets.token_hex(8)}/'))
               if probe]
    found, hidden = [], 0
    with ThreadPoolExecutor(max_workers=10) as executor:
        for probe in executor.map(_probe, COMMON_DIRS):
            if not probe or probe['status'] not in (200, 301, 302, 303, 307, 308, 401, 403):
                continue
            exposure = _exposure(probe['path'], probe['body']) if probe['status'] == 200 else ''
            if not exposure and any(_looks_the_same(probe, known) for known in missing):
                hidden += 1
                continue
            entry = {'path': probe['path'], 'url': base + probe['path'], 'status': probe['status'],
                     'size': probe['size'], 'redirect': probe['redirect'][:500] or None}
            if exposure:
                body = probe['body'][:600]
                if exposure in ('exposed-env', 'exposed-htpasswd'):
                    # Prove the exposure without copying the secrets into Vulnex.
                    body = re.sub(rb'([=:])[^\n]*', rb'\1[masked]', body)
                entry['issues'] = [{'key': exposure}]
                entry['response'] = _response_text(probe['status'], probe['headers'], body)
            found.append(entry)
    found.sort(key=lambda x: x['path'])
    result = {'hostname': host, 'ip': ip, 'url': base, 'directories': found}
    if hidden:
        result['note'] = f'{hidden} paths gave the same answer as an address that does not exist and were left out.'
    elif not found:
        result['note'] = 'None of the known paths exist.'
    return [result]


# ── Main dispatcher ──
def passive_recon(target: str, known=()) -> list[dict]:
    from .passive import collect
    return collect(target, policy=_ACTIVE_SCOPE.get(), known=known)


def _known_names(engagement_id, domain):
    from .models import DiscoveredHost
    names = DiscoveredHost.objects.filter(engagement_id=engagement_id).values_list('hostname', flat=True)
    return [name.lower() for name in names if name.lower() == domain or name.lower().endswith('.' + domain)]


SCANNERS = {
    'passive': passive_recon,
    'port_scan': scan_ports,
    'subdomain': scan_subdomains,
    'tech_detect': detect_technologies,
    'dns_enum': enum_dns,
    'whois': lookup_whois,
    'dir_brute': bruteforce_dirs,
}


def run_scan(scan_type: str, target: str, *, engagement_id, options=None) -> list[dict]:
    """The application dispatch boundary always requires a current scope."""
    policy = current_scope(engagement_id)
    target = policy.check(target)
    scanner = SCANNERS.get(scan_type)
    if not scanner:
        raise ValueError(f'Unknown scan type: {scan_type}')
    extra = {'ports': options['ports']} if scan_type == 'port_scan' and (options or {}).get('ports') else {}
    if scan_type in ('passive', 'subdomain'):
        extra['known'] = _known_names(engagement_id, target)
    token = _ACTIVE_SCOPE.set(policy)
    try:
        return scanner(target, **extra)
    finally:
        _ACTIVE_SCOPE.reset(token)

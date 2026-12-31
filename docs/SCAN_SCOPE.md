# Scanner scope

Confirm and lock an engagement's scope before running scans. Confirmation records
internal approval of scope; the external authorization document remains the source
of client authorization. Completed and cancelled engagements cannot run scans.

## Targets and matching

Each scan accepts one hostname or IPv4 address. URL, host:port, wildcard, IPv6 and
CIDR scan targets are rejected because the current engines scan whole hosts.

Scope entries are one per line. Blank lines and lines beginning with `#` are ignored.
Malformed rules block scanning rather than being silently ignored.

| Scope rule | Meaning |
| --- | --- |
| `example.com` | Exact hostname only; does not include subdomains. |
| `*.example.com` | Descendant hostnames; does not include the apex `example.com`. |
| Individual IP or canonical CIDR | Authorizes matching individual IP targets, not batch CIDR scans. |
| HTTP(S) URL | Does not authorize host-wide scans; URL exclusions conservatively exclude the entire hostname. |

Hostnames are normalized for case, trailing dots and internationalized names.
An IP allowlist does not implicitly authorize hostnames resolving into that range.
Add both the apex and wildcard if both are authorized. Out-of-scope rules always
win, including IP/network exclusions checked against resolved addresses. A port-
limited rule cannot grant permission for an engine that scans other ports.

## Execution and limitations

Manual submissions, schedules and pipeline submissions validate scope before
acceptance. Workers re-read scope at execution; paused/reopened or changed scope
can therefore block an already-queued job. Pipeline steps recheck scope and filter
discovered targets before dispatch. Skipped candidates show their reason. A pipeline
carries on when one target fails and ends as "Finished with errors"; it fails only
when every scan failed.

With a Celery broker, scans run in the worker. Without one they run inside the web
request, which suits local use only. Cancelling discards results that arrive later and
starts nothing new. A job no worker finished within an hour is marked failed.

- Scans are refused before the engagement's start date and after its end date.
- Port scans check common TCP ports, or up to 1024 that you choose.
- HTTPS probes connect to the address that was checked and name the site in the TLS
  handshake. A redirect to another host is recorded, never followed.
- Pages that look like the site's answer for an unknown address are left out. The live
  host check says when a wildcard DNS record answers for every name.

- A running scanner uses its current policy snapshot. Changing scope does not
  cancel an already-running probe; subsequent dispatches recheck the current scope.
- Active probes only reach public addresses. For internal tests, the server owner can
  set `SCAN_ALLOW_PRIVATE_TARGETS=True`. A private address must then also be in scope by
  IP or CIDR; a hostname that resolves to one is not enough. Loopback, link-local and
  cloud metadata addresses stay blocked.
- DNS/WHOIS infrastructure requests are not a general network egress firewall.
- Hours, weekdays and other prose in the rules of engagement are not enforced.
- URL/path/port-limited scans, IPv6 targets and batch CIDR scans are unsupported.

## Passive recon

Passive recon asks public services what they already know about a domain. Vulnex sends
nothing to the target, not even a DNS lookup. The services do learn the domain name, so
check that the client allows this. The target must be in scope like for any other scan.

| Source | Key | `PASSIVE_DISABLED_SOURCES` name |
| --- | --- | --- |
| crt.sh | None | `crtsh` |
| Cert Spotter | Optional, `CERTSPOTTER_API_KEY` | `certspotter` |
| HackerTarget | Optional, `HACKERTARGET_API_KEY` | `hackertarget` |
| urlscan.io | Optional, `URLSCAN_API_KEY` | `urlscan` |
| Wayback Machine | None | `wayback` |
| Shodan InternetDB | None | `internetdb` |
| DNSDumpster | `DNSDUMPSTER_API_KEY` | `dnsdumpster` |
| AlienVault OTX | `OTX_API_KEY` | `otx` |
| SecurityTrails | `SECURITYTRAILS_API_KEY` | `securitytrails` |
| Shodan | `SHODAN_API_KEY` | `shodan` |
| VirusTotal | `VIRUSTOTAL_API_KEY` | `virustotal` |

Each service has its own limits and terms. Some free plans exclude commercial work, so
check them before a paid engagement and disable what you may not use.

- Names in scope join the host list as "not checked". Names out of scope are only shown.
- "Check which are live" (the Live Host Check scan) resolves the names already in the host
  list. Vulnex does not guess subdomains from a word list.
- Reported ports, software and CVEs stay separate from what a scan saw. The CVEs are
  guesses from version numbers and never become findings by themselves.
- Archived addresses are listed without their query string, which can hold tokens.
- A source that fails or needs a key is shown as such. A scan where no source answered fails.
- A scan keeps up to 2000 names. The Full Recon and Subdomain Deep Dive pipelines start
  with passive recon and scan up to 100 live hosts.

## From scan result to finding

A finished scan lists what is worth checking, such as an exposed `.git` directory or a
missing DMARC record. "Create finding" makes one draft with the response attached.
Values from exposed `.env` and `.htpasswd` files, and cookies, are masked before they are
stored. The draft still needs confirmation and review. The checks are in `recon/leads.py`.

## Verification and rollout

Run with the project's virtual environment:

```powershell
.\myvenv\Scripts\python.exe -B manage.py test --noinput --settings=vulnex.test_settings
.\myvenv\Scripts\python.exe -B scripts/ui_checks.py
.\myvenv\Scripts\python.exe -B manage.py makemigrations --check --dry-run --settings=vulnex.test_settings
```

Tests use disposable data and a local test server; no real targets are scanned and no outside service is asked.

Restart Django and all Celery workers to load the new execution policy. Restart
Celery Beat if running it as part of the deployment restart. For Docker Compose,
rebuild the application image and recreate the web/worker/beat services. For a
local setup, stop and relaunch the existing server and worker processes using the
same environment and broker configuration. The worker command is
`celery -A vulnex worker -l info`.

For production static files, run `python manage.py collectstatic --noinput` using
the production environment, then hard-refresh the browser. Development `runserver`
with DEBUG enabled normally serves static source files without collectstatic.

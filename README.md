# Vulnex

A penetration-testing workspace built around one question: **how far is this finding proven?**

Every finding carries a proof trail with four steps: evidence attached, review approved,
fix reported, fix verified by a retest. The trail is enforced, not decorative. Changing
the evidence withdraws the approval, and retest attempts can be added but never edited.

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://github.com/jawad-salem/Vulnex/actions/workflows/test.yml/badge.svg)](https://github.com/jawad-salem/Vulnex/actions/workflows/test.yml)

![A finding whose reported fix failed its retest](docs/screenshots/07-finding-detail.png)

## The proof trail

| Step | Done when | What Vulnex enforces |
| --- | --- | --- |
| **Evidence** | At least one item is attached | Adding, changing or deleting evidence returns an approved or submitted finding to draft. |
| **Review** | A reviewer approved this exact content | Editing the content or severity withdraws approval. Clients only see approved findings. |
| **Fix** | The finding is marked remediated | A failed retest reopens it. |
| **Verify** | A retest confirms the fix | Every attempt keeps its date, tester, outcome and notes. The application offers no way to edit one. |

The same four steps appear on every finding row, and are totalled for each engagement.

Severity is held to the same standard. If a scanner says "high" without supplying CVSS
metrics, Vulnex keeps "high" and shows the finding as not scored. It does not invent a
vector to fill the gap.

## What it does

- **Organize engagements:** clients, members, scope, external authorization references,
  internal scope confirmation, and methodology checklists.
- **Capture findings:** CVSS v3.1, affected assets, Markdown narratives, evidence,
  discussion, peer review, remediation deadlines, and a permanent retest history.
- **Import scanner output:** Nuclei, Nikto, Burp, Nessus, ZAP, Semgrep, and CSV findings
  with deduplication; Nmap XML imports discovered hosts and services.
- **Run scoped recon:** individual scans, pipelines, and schedules with execution-time
  scope validation and exclusions.
- **Document red-team paths:** manually connect entry points, hosts, identities,
  assets, and objectives with techniques and supporting findings.
- **Deliver reports:** generate PDFs, review them internally, then explicitly publish
  individual artifacts for client access.
- **Protect sensitive work:** TOTP and backup codes, login lockout, engagement-level
  permissions, encrypted credential storage, authenticated evidence/report downloads,
  and security-event audit logging.
- **Automate workflows:** REST API, OpenAPI documentation, per-user API keys, and
  MFA-aware JWT authentication.

## Why I built this

I kept ending up in the same gap on engagements: scanner output lived in CSVs, reporting lived in a Word template, methodology coverage lived in a spreadsheet, and credentials lived in `secrets.txt`. The "real" tools were either commercial-tier expensive (PlexTrac, Faraday Pro), or single-purpose (Dradis for reports, DefectDojo for tracking). Vulnex is what I wanted on my own engagements — one workspace where the whole loop lives, with security defaults that don't embarrass a pentester running it.

## Quick start: local demo

```bash
git clone https://github.com/jawad-salem/Vulnex.git
cd Vulnex
cp .env.demo.example .env
docker compose up --build
```

Open <http://localhost:8000> once the web service is ready. The demo configuration
opts into sample engagements, findings, evidence, recon hosts, an attack path,
and a report. It also creates the following accounts:

| Username | Password | Role |
| --- | --- | --- |
| `admin` | `admin1` | Bootstrap superuser |
| `demo-admin` | `demo-password` | Platform admin |
| `demo-pentester` | `demo-password` | Engagement lead / pentester |
| `demo-reviewer` | `demo-password` | Reviewer |
| `demo-client` | `demo-password` | Client |

Admins, pentesters, and reviewers must enroll an authenticator when prompted.
Save the single-use backup codes. Clients may enable MFA voluntarily.

**These are public demo credentials and development settings.** Keep this demo
local. For a clean installation, set `SEED_DEMO=0`, clear
`DJANGO_BOOTSTRAP_PASSWORD`, and replace the example secrets before the first boot.
Create your own administrator with:

```bash
docker compose exec web python manage.py createsuperuser
```

Compose binds to localhost by default. Its configuration is a starting point for
local use; configure HTTPS, database credentials, backups, upload limits, and
proxy trust before deploying it.

## UI tour

Screenshots below were captured from the current application on December 31, 2026
at 1440px width. All records, accounts, hosts, and evidence are synthetic.

### Engagement workspace

An overview of next actions, finding distribution, testing progress, and activity.
Workspace navigation keeps scope, assets, testing, findings, reports, and vault
within reach; red-team engagements also expose attack paths.

![Engagement overview](docs/screenshots/02-engagement.png)

### Findings and review

Queues separate assigned work, findings without evidence, review, and retesting.
Filter further by severity, status, deadline, assignee, and retest outcome.

![Finding list with severity and proof trail](docs/screenshots/06-findings.png)

The interface is dark by default, and a toggle switches to light.

![Finding list in the light theme](docs/screenshots/14-findings-light.png)

<details>
<summary>View dashboard, scope, recon, and testing screenshots</summary>

#### My work

![Dashboard with work queues](docs/screenshots/01-dashboard.png)

#### Scope and rules of engagement

Client authorization stays in the external document process. An internal lead
records its reference and confirms scope; this locks editing and enables eligible
scans. It is not an electronic client signature.

![Scope and internal confirmation](docs/screenshots/03-scope-roe.png)

#### Assets and recon

Map a client's external attack surface without touching it: hosts, networks, reported
services, archived files and outside providers, from certificate logs, DNSDumpster, Shodan,
web archives and other public sources. Then check which hosts are live, scan ports, read
headers and DNS, or import Nmap XML. A result can become a draft finding with its output
attached as evidence. See [scanner scope rules and limits](docs/SCAN_SCOPE.md).

![Discovered assets and recon controls](docs/screenshots/04-recon.png)

#### Testing coverage

Apply methodology checklists and record testing status. Seed data includes OWASP
WSTG checklists; completion counts describe recorded work, not an assurance rating.

![Methodology checklist](docs/screenshots/05-methodology.png)

</details>

<details>
<summary>View evidence, comments, vault, attack paths, reports, and audit screenshots</summary>

#### Evidence and discussion

Attach supporting files and request/response text, mark evidence reviewed, and
leave Markdown comments with internal-only and review-feedback flags.

![Evidence and request-response context](docs/screenshots/08-evidence.png)

![Finding discussion](docs/screenshots/09-comments.png)

#### Credential vault

Secrets use Fernet encryption with a dedicated vault key. Reveals are explicit
and audited; client-role members cannot access the vault.

![Credential vault with secrets masked](docs/screenshots/10-credentials.png)

#### Red-team attack paths

Draw the observed path and link supporting findings, with optional MITRE ATT&CK
identifiers. Graph connectivity does not mean an objective was achieved.

![Red-team attack path editor](docs/screenshots/11-kill-chain.png)

#### Reports

Generate full, technical or executive PDFs from approved findings, with their
evidence, file hashes, retest history and a remediation plan. A working draft with
unapproved findings is marked on every page and cannot be published. Reports remain internal until a lead/admin
reviews and publishes the individual artifact. Withdrawal blocks future client
access; it cannot recall downloaded files.

![Reports and publication controls](docs/screenshots/12-reports.png)

#### Audit trail

Review recorded authentication, MFA, evidence, credential, and reporting events;
export them as CSV. This is application-level logging, not tamper-proof storage.

![Security-event audit log](docs/screenshots/13-audit-log.png)

</details>

## Local development

Use Python 3.12 or 3.14, the versions exercised in CI. Docker uses Python 3.12.

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell instead:
# .\.venv\Scripts\Activate.ps1

pip install -r requirements.txt -c requirements.lock
cp .env.demo.example .env
# Set local secrets and choose demo or clean-install settings.
python manage.py migrate
python manage.py seed_templates
python manage.py seed_methodologies
python manage.py createsuperuser
python manage.py runserver
```

Optionally run `python manage.py seed_demo` to add sample records and demo accounts.
`SEED_DEMO` controls the Docker entrypoint; native setups seed only when you run the
command. Native development uses SQLite unless `DATABASE_URL` is set. Without a
Celery broker, tasks run eagerly; use Redis and Celery workers for background jobs.

### Configuration

| Variable | Purpose |
| --- | --- |
| `DJANGO_SECRET_KEY` | Required; use a unique generated secret. |
| `DJANGO_DEBUG` | Defaults to false; the demo example enables it. |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated hostnames; defaults to localhost/127.0.0.1. |
| `DJANGO_USE_HTTPS` | Enables secure cookies, redirects, and HSTS; configure your trusted proxy correctly. |
| `DATABASE_URL` | Database connection; Compose supplies PostgreSQL. |
| `VAULT_MASTER_KEY` | Dedicated Fernet key, required outside debug mode. Preserve it with encrypted-data backups. |
| `SITE_URL` | Public base URL used in invitation links. |
| `CELERY_BROKER_URL` | Redis broker for asynchronous scans and schedules. |
| `CACHE_URL` | Redis address for rate limits shared by all web workers; Compose sets it. |
| `TRUSTED_PROXY_COUNT` | Reverse proxies in front of Vulnex; defaults to 0, which ignores `X-Forwarded-For`. |
| `SCAN_ALLOW_PRIVATE_TARGETS` | Lets scans reach private addresses listed in scope, for internal tests; defaults to false. |
| `DNSDUMPSTER_API_KEY`, `SHODAN_API_KEY` and others | Keys for passive recon sources. See [passive recon](docs/SCAN_SCOPE.md#passive-recon). |
| `PASSIVE_DISABLED_SOURCES` | Passive recon services never to contact. |
| `SEED_DEMO` | Docker demo seeding; use `0` for a clean install. |
| `DJANGO_BOOTSTRAP_PASSWORD` | Docker administrator bootstrap; leave blank to create an account manually. |

See [.env.demo.example](.env.demo.example) for the remaining settings, including email.

### Verification and screenshots

```bash
python manage.py test --settings=vulnex.test_settings
python manage.py makemigrations --check --dry-run --settings=vulnex.test_settings
```

Optional real-browser checks and screenshot refresh:

```bash
pip install -r requirements-dev.txt
# Linux/macOS: install the Chromium browser first.
# python -m playwright install chromium
# Windows: the scripts use installed Microsoft Edge.
python scripts/ui_checks.py
python scripts/capture_readme.py
# To use an existing Chromium: CHROMIUM_PATH=/path/to/chromium python scripts/ui_checks.py
```

These scripts use disposable data and storage, not your project database.
The screenshot script refreshes `docs/screenshots/`; it never runs real scans.

## API and architecture

Django templates and vanilla JavaScript provide the UI. Domain apps cover accounts,
engagements, findings, recon, methodology, reports, and credentials. Docker combines
Gunicorn, PostgreSQL, Redis, and Celery. There is no SPA build step.

Nuclei, Nikto, Burp, Nessus, ZAP, Semgrep, SARIF and CSV files can be imported in the
browser, or [from CI with one request](docs/API.md#import-scanner-output-from-ci).

API endpoints live under `/api/v1/`; interactive documentation is at `/api/docs/`
and the schema at `/api/schema/`, with access controls. Scripts can use revocable
API keys; the database stores a key hash and identification prefix. JWT login
requires `otp_code` when MFA is enrolled. Password changes invalidate JWTs.

- [API reference](docs/API.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Frontend structure](docs/FRONTEND.md)
- [Security review and remaining limits](docs/SECURITY_REVIEW.md)

## Limits and next steps

- One deployment has no organization-level tenant boundary above engagement membership.
- Built-in scans accept individual hostnames/IPv4 addresses. URL/path/port-limited,
  IPv6, and batch CIDR scans are unsupported. Scans stop outside the engagement dates,
  but hours, weekdays and other RoE prose are not enforced.
- The built-in scans cover a first look. Use Nmap, Nuclei or Burp for depth and import the results.
- PDF text uses the standard fonts, so Arabic, Chinese and other non-Latin scripts do not render.
- Attack paths document a narrative; they do not provide AD enumeration, C2, or live operations.
- The retest history is append-only in the application, not tamper-proof storage: a database
  administrator can still change it, and deleting a finding deletes its history.
- Approval is withdrawn when content changes, but earlier approved versions are not kept.
  Version lineage remains future work.
- Findings imported before migration `vulns.0013` may have lost the severity their source
  stated. The original value was not stored, so re-import or re-rate them.
- External issue sync, notifications, DOCX export, and richer methodology/evidence
  linkage remain planned. See [logic review](docs/LOGIC_REVIEW.md) and
  [refactoring status](docs/REFACTORING.md).

## Updating an installation

Back up the database, vault key, and media directories before upgrading. Install
updated requirements, apply migrations, collect production static files, and restart
web/Celery processes. Run `python manage.py check --deploy` against your deployment
configuration. Development `runserver` with debug enabled normally serves source
static files without `collectstatic`.

The directory scan was removed. Its old results still open, and its schedules are paused.

**This version changes who can do what:**

- Only administrators can change an email address. Before, anyone could set theirs to an
  invited address and take over the invitation. Check the addresses that exist now.
- API keys stop working while their owner must enroll MFA and has not.
- Staff invited to one engagement must use MFA, whatever their global role.
- Clients no longer see an attack path until a lead shares it. Existing paths start unshared.
- Reviewers can no longer upload evidence.
- Reports leave out unapproved findings unless you ask for a working draft.
- Scans are refused outside the engagement's start and end dates.

Migration `vulns.0014` copies each existing retest into the new history as its first entry.

Migration `reports.0003` moves reports from `media/reports/` to protected storage.
Stop writers during that migration and retain both media volume mounts. It refuses
conflicting destination files and is intentionally irreversible to avoid exposing
private reports on rollback.

## Contributing

Issues and pull requests are welcome. Report security issues privately rather than
posting exploit details in a public issue.

## License

[MIT](LICENSE). The bundled Atkinson Hyperlegible fonts are licensed under the
[SIL Open Font License](static/fonts/OFL.txt).

# Security review

## 2026-12-31 follow-up

A second source review of accounts, scanning, imports and reports. Each fix has a
regression test. No external target was scanned and no deployed service was tested.

| Priority | Finding | Fix |
| --- | --- | --- |
| High | Users could change their own email address. Setting it to an invited address let anyone claim that invitation, including a lead role. | Only administrators change addresses. Invitations match one active account, ignore case, are single use and expire. |
| High | MFA was required by global role only. Someone with the client role who was invited as a lead worked without it. | Engagement roles count too, in the browser, JWT and API keys. |
| Medium | The host lookup API and unfinished attack paths were readable by clients. | Clients are refused; a path stays internal until a lead shares it. |
| Medium | Search used the global role, not the role on each engagement. | Search follows the same visibility rules as the lists. |
| Medium | Private address checks missed ranges such as 100.64.0.0/10, where some clouds keep metadata. | Only globally routable unicast addresses are allowed. |
| Medium | Reports could state unapproved findings as fact, and a published red-team report could show paths kept from the client. | Approved findings and shared paths only. Working drafts are marked and cannot be published. |
| Medium | A looped attack path made report generation run forever. A gzip Nmap file could unpack without limit. | Both are bounded. |
| Low | Reviewers could upload evidence. Deleting a finding left no audit entry, and deleted evidence stayed on disk. | Permission checked, deletions recorded, files removed with their record. |
| Low | `X-Forwarded-For` could not be trusted safely behind a proxy. | `TRUSTED_PROXY_COUNT`; ignored by default. |
| Hardening | API keys had no expiry or read-only choice. | Keys expire after 90 days by default and can be read-only. |
| Hardening | A changed evidence file could not be noticed. | SHA-256 is stored on upload, checked on display, and printed in the report. A changed file is not shown there. Hashes of older files were taken during the upgrade. |

The hash shows an accidental or casual change. Someone who can write to both the
database and the files can still replace both.

## 2026-10-29

Source review covered web/API authentication, role and engagement boundaries,
client linkage, evidence/report access, Markdown/PDF rendering, scanner dispatch,
imports, exports, and deployment settings. This is a targeted review with regression
tests, not a certification that the application has no vulnerabilities. No live
scans or tests against external targets were performed.

## Patched findings

| Priority | Finding | Fix |
| --- | --- | --- |
| High | Default Django admin login bypassed the shared MFA flow; middleware checked enrollment alone. | Route admin login through the shared flow and reject enrolled browser sessions without actual OTP verification. |
| High | JWT login checked MFA enrollment without requiring proof. | Verify TOTP/backup code before issuing tokens, including users with optional MFA. Reject legacy tokens; bind new tokens to the verified device and current password. Apply the same checks on refresh. |
| High | Global pentesters could GET/POST unrelated client edit pages; linking a new engagement to a known client could grant lead visibility. | Scope edit lookup to visible clients; restrict existing client selection in UI/API to led clients or currently unassigned client records. Hide unrelated suggestions. |
| Medium | OTP verification loaded devices without row locks; pending password challenges had no expiry or password-change binding. | Transactional device locking, committed failure counters, five-minute signed challenge and password-state validation. Setup confirmation also locks its device. |
| Medium | Finding/audit CSV exports emitted attacker-controlled formulas. | Neutralize formula-leading text (including whitespace/full-width prefixes), retain standard CSV quoting; JSON preserves original content. Use safe export filename headers. |
| Medium | Scanner imports read entire uploads without a size bound. | Validate a 10 MB limit before XML/JSON parsing. |
| Medium | Credential API could reference another engagement's host. | Validate host ownership on create/update. |
| Hardening | Responses containing vault secrets, API keys, JWTs or MFA enrollment data lacked explicit cache prevention. | Add private/no-store response headers. |
| Dependency | Bleach 6.3.0 matched three OSV advisories, including the enabled email-linkification path. | Upgrade to 6.4.0 and disable automatic email linking; explicit Markdown mailto links remain supported. |

All 57 pinned runtime dependencies were queried against OSV after the upgrade;
no matching advisories were returned at review time. This is a known-advisory
check, not proof that dependencies are vulnerability-free.

## Validation and compatibility

Regression tests cover missing/invalid/replayed OTP, successful TOTP and single-use
backup codes, failed-attempt persistence, stale/password-changed challenges, legacy
JWT rejection, access/refresh invalidation, client isolation/linkage, credential
host ownership, CSV safety, upload bounds and cache headers. Existing tests also
exercise report/evidence permissions, sanitized Markdown and scanner scope.

Install `pip install -r requirements.txt -c requirements.lock` in the application
environment and restart web/Celery processes. No new database migration is required
by these security patches. Existing JWT callers must sign in again and supply
`otp_code` when enrolled. Separately issued API keys retain their existing lifecycle;
revoke them explicitly if compromised. Previous UI refinements are included in this
release; refresh production static files with `collectstatic --noinput`.

## Remaining operational limits

- SQLite tests do not prove concurrent PostgreSQL row-lock behavior. Verify that
  deployment uses transactional row-lock support for concurrent OTP requests.
- Refresh tokens rotate but are not individually blacklisted. Password changes
  invalidate access and refresh tokens; API keys must be revoked separately.
- Configure reverse-proxy upload limits/timeouts. Set `CACHE_URL` when several web
  workers run, so that they share rate limits. Form size limits do not prevent large bodies reaching the server.
- Immutable approved revisions remain tracked in LOGIC_REVIEW.md.
- Spreadsheet sanitization changes dangerous CSV cells into text; spreadsheet
  re-saving may reinterpret them. Use JSON for lossless programmatic exports.
- HTTPS/proxy trust, backups, secret rotation and production infrastructure were
  reviewed as configuration, not tested against a deployed service.

## References

- [django-otp verification and transaction guidance](https://django-otp-official.readthedocs.io/en/stable/auth.html)
- [OWASP CSV injection guidance and limitations](https://owasp.org/www-community/attacks/CSV_Injection)
- [Bleach URI advisory](https://github.com/mozilla/bleach/security/advisories/GHSA-8rfp-98v4-mmr6)
- [Bleach email-linkification advisory](https://github.com/mozilla/bleach/security/advisories/GHSA-g75f-g53v-794x)
- [Bleach formaction advisory](https://github.com/mozilla/bleach/security/advisories/GHSA-gj48-438w-jh9v)

# Frontend structure

Vulnex uses Django templates and small vanilla JavaScript modules. There is no
frontend build step. Shared styles are loaded in a defined order, then each page
loads its own layout styles through `extra_css`.

## Page composition

- `templates/base.html` is the application shell. Sidebar, topbar,
  stylesheet loading, and engagement navigation live under `templates/includes/`.
- `templates/engagements/detail.html` composes the header, overview, scope,
  activity and team partials. The overview gives the work queue the main column
  and puts finding totals, the engagement brief and activity in a side column.
- `templates/dashboard/home.html` composes a compact summary, triage and
  engagement tables, with workload and activity in a side column.
- `templates/vulns/detail.html` composes overview, evidence, comments and activity
  panels. Finding prose is a continuous document; review/retest controls remain
  in the side column.
- `templates/vulns/form.html` composes basics, location, content, CVSS and metadata
  sections. Layout grids use classes rather than inline column definitions.

Partials own a meaningful section of a page. They are not separate applications:
the parent view supplies their context. Custom template tag libraries must be
loaded in the partial that uses them.

## Design rules

- **Tokens:** every colour, font and radius comes from `main.css`. Components never use
  raw colours, so both themes stay complete. `:root[data-theme='dark']` overrides only
  the values that change.
- **Severity owns colour:** red, orange, yellow and blue mean severity or a missed
  deadline. The accent is cyan; everything else is a neutral steel. Dark is the default.
- **Two signals per finding:** the score tile (`includes/score.html`) and the proof trail
  (`includes/trail.html` in rows, `includes/trail_full.html` on detail and engagement
  pages). Use these includes instead of new badges. Annotate list queries with
  `evidence_total` to avoid one query per row.
- **State is never colour alone:** trail steps also differ by fill, outline and text for
  screen readers.
- **Type:** Atkinson Hyperlegible Next for text and its Mono for scores, trail steps,
  hosts, vectors and requests. Both separate 0 from O and 1 from l and I, which matters when copying a host
  or hash. They are self-hosted, so the CSP needs no font exception.
- **Copy:** sentence case, no decorative labels, and the action a button names is the
  action it performs.

## Stylesheet ownership

`templates/includes/styles.html` defines the shared cascade; order matters.

| File | Responsibility |
| --- | --- |
| `main.css` | Fonts, light and dark tokens, reset and small utilities |
| `shell.css` | Sidebar, topbar and application frame |
| `controls.css` | Typography, buttons, forms, badges and basic tables |
| `workflow.css` | Tabs, figures, scope and notes |
| `data.css` | Grids, filters and empty/detail states |
| `content.css` | Prose, Markdown, pagination, breadcrumbs and error pages |
| `responsive.css` | Existing shared responsive rules |
| `imports.css` | Scanner and CSV import pages |
| `console.css` | Shared tables, signals, feeds and domain components |
| `trail.css` | Score tile and proof trail |
| `workspace.css` | Page titles, figures, section and rail primitives, focus |
| `engagement-detail.css` | Engagement overview composition |
| `dashboard.css` | Portfolio dashboard composition |
| `finding-form.css` | Responsive long-form finding editor |
| `findings.css` | Finding narrative, side controls, evidence and discussion |

Keep page-specific layout rules in that page's stylesheet. Reuse a shared
component only when its behavior and meaning are actually shared. Use spacing,
headings and separators before adding another card. Keep CSS variables for theme
colors and use named classes for responsive grids.

## Interaction modules

- `shell.js`: theme toggle, mobile sidebar, focus handling, confirmation prompts, form loading,
  autosubmit controls, shortcuts, and the current workspace section.
- `tabs.js`: opt-in `[data-tabs]` containers with hash navigation, arrow/Home/End
  keyboard controls, roving focus and ARIA tab/panel relationships.
- `finding-detail.js`: evidence preview and upload interactions, inline PoC editor.
- `finding-form.js`: template/host autofill and CVSS calculation/parsing.
- `markdown_preview.js`: Markdown preview requests.

Pass server-generated URLs through data attributes rather than embedding Django
tags in JavaScript. Load scripts through the static template tag. Existing CSP
nonces remain where needed; do not add inline event handlers.

## Verification

Application tests:

```powershell
.\myvenv\Scripts\python.exe manage.py test --settings=vulnex.test_settings
```

Browser checks (optional development dependency):

```powershell
.\myvenv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\myvenv\Scripts\python.exe scripts/ui_checks.py
```

On Windows the script uses installed Microsoft Edge in headless mode. On other
platforms install Playwright Chromium with `python -m playwright install chromium`.
The script uses a temporary test database and file directories; it does not seed
or modify the application's database. Screenshots go to ignored `artifacts/ui/`.

The checks cover dashboard, engagement, finding detail/editor/list, reports,
recon and methodology at widths 1920, 1440, 390 and 320 pixels. They exercise tab
keyboard navigation, hash links, mobile menu focus, invite-panel expansion,
CVSS calculation, Markdown preview, client navigation and empty states. They
also fail on page overflow, browser console errors, or text below WCAG AA
contrast in either theme. Set `UI_CHECK` to one test name to run it alone. This is focused interaction
coverage, not a complete accessibility audit or a pixel-diff baseline.


## Navigation and queues

- Inside an engagement, its sections appear in the sidebar under the engagement name.
  There is no second navigation bar.
- My work defaults to assigned findings and provides paginated open, review and retest
  queues that respect engagement roles. Dashboard reads live in `dashboard/selectors.py`;
  client counts exclude unpublished findings.
- Finding lists are ordered by severity, then score. On phones each row stacks.
- The editor has section links, a persistent save bar and an unsaved-change warning.
  Drafts are not saved automatically.

## RoE and red-team workflow

RoE signing stays in the external document process. `authorization_reference`
records the document/version reference. The lead explicitly confirms scope and
locks edits; this is not a client signature. Confirmation requires targets, rules,
a reference and acknowledgement. Reopening requires a reason. Repeated requests
are idempotent; an audit event retains the scope, rules, reference and reason.
Existing locked engagements stay locked after migration; their reference remains
blank until a lead reopens and updates the record.

Attack paths are a primary red-team tab and overview task. Editors can rename
paths, refine narratives and link nodes to discovered assets in the engagement.
The detail page reports missing entry points, objectives and disconnected nodes;
connectivity does not assert testing success. New cycle-forming connections are
rejected, and legacy cycles no longer hang the renderer. The textual connection
list follows dependency order and includes accessible finding links. Clients do
not receive unpublished linked finding titles/IDs in the page or graph JSON.
Path publication/versioning and per-objective execution outcomes remain future work.

Apply the new migrations before running the updated application:
`python manage.py migrate`. Production static files also require `collectstatic`.
Validation uses the disposable test database; project data is not migrated by tests.

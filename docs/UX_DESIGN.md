# VeriOps UX design and acceptance

## Design principles
- Make the primary workflow obvious: authenticate (enterprise), choose/import repository, select exact revision, scan, review evidence, and request approved verification.
- Preserve all authorization decisions on the backend. The visible UI reflects permissions, not a security boundary.
- Show real loaded counts and actual status; distinguish loading, empty, stale, blocked and completed states. Never invent progress or production readiness.
- Use progressive disclosure for advanced workspace, policy, AI and evidence settings. Keep action labels stable for existing automation and browser tests.
- Use consistent surface, typography, spacing, focus, contrast, form, table and status styles across existing screens.

## Interaction map
| Area | UX behavior |
|---|---|
| Local overview | Repository context, guided three-step onboarding, actual audit timeline, scan and verification controls |
| Navigation | Task groups for workspace, analysis, remediation and operations; mobile expandable menu; selected page indicator and heading focus |
| Connector | Existing provider/ref/clone choices, labeled fields, operation feedback, focus restoration on close; no persisted Git secret |
| Repository status | Filter by repository ID, existing actual readiness and progress |
| Findings, compliance, guardrail | Readable evidence cards, visible focus, existing triage and policy controls |
| History | Search and status filters on loaded records, clear filters, scrollable keyboard-focusable table |
| QA Lab | Grouped operation choices, clear selected revision, required inputs, running feedback; optional local settings collapsed initially |
| Enterprise login | Mobile-first sign-in card, explicit show/hide token, SSO if configured, no role chooser |
| Enterprise projects | Existing admin-only import, exact commit selector, approval state and queued-run feedback |
| Enterprise evidence / audit trail | Filter runs, inspect and export evidence, explicit stale-data warning |
| Access management | Existing role-scoped credential actions and one-time token display |
| Dialogs and triage | Native modal focus management, Escape close, keyboard command palette, accessible state messages |

## Acceptance
The Playwright suite tests real local Git fixtures and local API. Enterprise browser QA uses a dedicated PostgreSQL database and generated credentials. Added responsive navigation checks at 390 px and 1280 px, mobile overflow checks, keyboard focus on navigation and connector dismissal, history filter reset, explicit QA form labels, token visibility and viewer permissions. Tests do not contact production. Existing tests for scan, evidence and authentication remain required. These are targeted regressions, not full WCAG conformance, a screen-reader audit, or independent usability validation.

Before a production promotion, complete browser and device review (desktop/mobile, keyboard, screen reader and zoom), evaluate error/empty/loading states against representative projects, test live SSO and authorized integrations in staging, and pass engineering/security/release acceptance. Do not use a UX redesign to bypass security gates.

## Large evidence and browser acceptance continuation
- Render at most 25 loaded rows/cards per page for local inventory, audit history, findings and policy leads, and enterprise runs, events, credentials and review leads. Filtering searches loaded records; the enterprise API still returns at most 200 recent runs/events. This is client-side pagination, not a server-side search or full-history implementation.
- Structured evidence is serialized on expansion, with a 100,000-character preview limit and unchanged full JSON download. The full response remains in browser memory. Scan/QA scope and security gates are unchanged.
- Added explicit evidence refresh failure states and recovery; no old selected result is exported as the new selection.
- Browser regression uses 200 synthetic run rows and 5,000 synthetic findings intercepted at the UI boundary. It checks DOM page size, search, next page, complete export, stale recovery, revocation, viewport reflow (320/390/768/1024/1280), and selected control contrast. The CI artifact includes screenshots and measured interaction timings from this synthetic workload; budgets are generous regression bounds, not production SLAs.
- PKCE round-trip test intercepts both the synthetic identity provider and API, verifies SHA-256 challenge, callback cleanup and mismatched-state rejection. No external IdP or provider network is contacted. Existing real PostgreSQL browser/API and Git connector tests remain required.
- Still require independent manual screen-reader, zoom, cross-browser and real-user usability review, actual staging IdP/Git provider acceptance, and successful image security gates. No full WCAG certification is implied.

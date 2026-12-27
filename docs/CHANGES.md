# NAQB — What was added

This document summarises the work done on top of the original NAQB base (a scoped scan-runner that
covered recon + scanning and stopped at raw scanner results). The additions turn it into a fuller
penetration-testing platform: more tools, a findings/triage layer, reporting, an automated recon
pipeline, a benchmark, security hardening, and end-to-end run tooling.

Every change follows the project's existing patterns: access rules live in the database (RLS), the
worker enforces scope and container hardening, and parsers are pure and unit-tested.

**Tests grew from 52 to 118** (all passing); the web app and worker build/type-check clean.

---

## 1. Extended tool set (+14 tools)

Added, each with a pinned image, an argument builder, a pure parser, realistic-fixture tests, a
migration entry in the allow-list, and a UI icon/blurb:

- **Recon/discovery:** httpx, dnsx, naabu
- **Web:** ffuf, whatweb, dalfox, arjun
- **TLS/services:** testssl.sh, ssh-audit, snmp-check (onesixtyone)
- **DAST:** OWASP ZAP (baseline)
- **Intrusive (Team-Lead gated):** sqlmap, hydra, netexec

Supporting changes:
- New result kinds: `technology`, `parameter`, `certificate`, `credential`, `screenshot`.
- Nmap gained an NSE-script option (`default` / `scripts-safe` / `scripts-vuln`).
- `disruptive` flag on intrusive tools; the **worker refuses** to run them without a Team-Lead
  `allowDisruptive` approval and audits the rejection. UI marks them with a siren and an approval tick.
- Custom image Dockerfiles under `docker/` for tools without an official image.
- Lab wordlists in `infra/wordlists/` (snmp-communities, users, passwords).

Files: `packages/shared/src/parsers/*`, `packages/shared/src/tools.ts`, `packages/shared/src/types.ts`,
`supabase/migrations/0005_extended_toolset.sql`, `apps/web/src/components/ui.tsx`,
`apps/web/src/pages/Project.tsx`, `apps/worker/src/index.js`, `docker/*`, `infra/wordlists/*`.

## 2. Findings layer

Turns raw results into triaged, rated, owned findings ("scanner suggests, person confirms").

- Schema `supabase/migrations/0006_findings.sql`: `findings`, `finding_results` (links back to the raw
  results), `finding_evidence`, `finding_comments`; a `finding_status` lifecycle
  (`new → triaged → confirmed / false_positive → remediated / accepted_risk`); RLS, column-level
  grants, realtime, and an `updated_at` trigger.
- **CVSS v3.1 calculator** (`packages/shared/src/cvss.ts`), a pure implementation of the official spec,
  unit-tested against reference vectors.
- UI: a **Findings** tab, "Promote to finding" from a result, status/severity/CVSS/CWE/OWASP editing
  (severity auto-derived from the CVSS vector), plus evidence and comments.

## 3. Reporting

- `packages/shared/src/report.ts`: `buildReportModel` + `renderReportMarkdown` (pure, tested) — summary,
  severity ordering, Markdown.
- `apps/web/src/lib/report.ts`: a self-contained, print-ready HTML report.
- UI: **Save as PDF** (print), **HTML** and **Markdown** downloads from the Findings tab. The report has
  an Executive Summary, scope, and findings by severity with evidence.

## 4. Recon pipeline

One click chains the tools on a seed target:
`subfinder → dnsx → naabu → nmap → httpx → nuclei / nikto / gobuster`.

- Pure derivation in `packages/shared/src/pipeline.ts` (`RECON_PIPELINE`, `deriveStageTargets`,
  `classifySeed`), unit-tested — each stage derives its targets from earlier stages' results.
- Schema `supabase/migrations/0007_pipelines.sql`: `scan_pipelines`, `pipeline_id`/`stage` on
  `scan_jobs`, a `claim_next_pipeline()` RPC, RLS/grants/realtime.
- Worker: `advancePipeline` seeds stage 0 and advances stage-by-stage; **every derived target is
  scope-checked like a manual scan** (out-of-scope resolved IPs are rejected and audited).
- UI: a **Run recon pipeline** button and a live pipeline-progress list.

## 5. Benchmark (`tools/benchmark/`)

Measures detection quality against the lab. `benchmark.mjs` reads a project's results and reports
**coverage** against a curated Juice-Shop ground-truth set (`expected-juice-shop.json`) plus the
unmatched vulnerability findings to triage (a precision indicator). See `tools/benchmark/README.md`.

## 6. Security hardening

- **Credential masking:** the `credential` kind and any `password`/`secret`/`token` field are hidden in
  the UI behind an explicit "Reveal secrets" toggle.
- **DNS-aware scope:** for a connecting tool, the worker resolves the hostname and rejects the scan if
  any resolved IP is outside scope (`ipsNotInScope`, audited as `scan_rejected_dns_out_of_scope`) — so a
  name in scope that points at an out-of-scope/hijacked IP is caught.
- **xss-probe containerised:** moved from a host process to a hardened container with a writable root
  (Chrome's crashpad needs it) but all capabilities dropped, no-new-privileges, resource caps, `--rm`
  and the lab-only network (`writableRoot` flag in `tools.ts`, `docker/xss-probe/Dockerfile`, a
  `runContainer` change). Restores network + filesystem isolation.
- **Expanded RLS tests** (`supabase/tests/rls.test.mjs`): three-account coverage for findings, evidence,
  comments and pipelines — creator/author can't be forged, non-members see nothing, delete is Team-Lead
  only, the pipeline queue RPC is service-role only.

## 7. End-to-end run tooling (`scripts/`)

- `scripts/preflight.mjs` (`npm run preflight`): read-only checks of env, Docker, the lab network, every
  tool image, the wordlists, and the database/migrations.
- `scripts/smoke.mjs` (`npm run smoke`): creates/reuses a demo project scoped to the lab, runs one real
  scan (or `--pipeline` for the full recon chain), waits for the worker, and verifies results came back.

## Still outside the code (operator actions)

- **Rotate the leaked keys** (`SUPABASE_SECRET_KEY`, `ZAP_API_KEY`) that were committed in `.env` files.
- Build/pull every tool image before first use (see the README setup steps).

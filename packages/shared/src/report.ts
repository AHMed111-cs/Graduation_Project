import { SEVERITIES, type Severity } from './types.js'

/**
 * Report model builder + Markdown renderer. Pure and deterministic so it can be unit-tested and
 * reused by the web app (which adds the styled HTML/PDF layer on top). It only shapes data that is
 * already in the Findings tables — it never invents severities or marks anything "confirmed".
 */

export interface ReportScopeEntry { kind: string; value: string }
export interface ReportProject {
  name: string
  client?: string | null
  start_date?: string | null
  end_date?: string | null
  scope?: ReportScopeEntry[]
}
export interface ReportEvidence { kind: string; label?: string | null; content: string }
export interface ReportFinding {
  title: string
  severity: string
  status: string
  cvss_score?: number | null
  cvss_vector?: string | null
  cwe?: string | null
  owasp?: string | null
  description?: string | null
  remediation?: string | null
  targets?: string[]
  evidence?: ReportEvidence[]
}
export interface ReportModel {
  generatedAt: string
  project: ReportProject
  findings: ReportFinding[]
  summary: {
    total: number
    open: number
    bySeverity: Record<Severity, number>
    byStatus: Record<string, number>
  }
}

const SEV_RANK: Record<string, number> = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]))
const CLOSED = new Set(['false_positive', 'remediated', 'accepted_risk'])

/** Severity order: critical → high → medium → low → info → unknown; then CVSS desc, then title. */
export function compareFindings(a: ReportFinding, b: ReportFinding): number {
  const ra = SEV_RANK[a.severity] ?? 99
  const rb = SEV_RANK[b.severity] ?? 99
  if (ra !== rb) return ra - rb
  const ca = a.cvss_score ?? -1
  const cb = b.cvss_score ?? -1
  if (ca !== cb) return cb - ca
  return a.title.localeCompare(b.title)
}

export function buildReportModel(project: ReportProject, findings: ReportFinding[], generatedAt = new Date().toISOString()): ReportModel {
  const sorted = [...findings].sort(compareFindings)
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>
  const byStatus: Record<string, number> = {}
  let open = 0
  for (const f of findings) {
    if (f.severity in bySeverity) bySeverity[f.severity as Severity]++
    byStatus[f.status] = (byStatus[f.status] ?? 0) + 1
    if (!CLOSED.has(f.status)) open++
  }
  return { generatedAt, project, findings: sorted, summary: { total: findings.length, open, bySeverity, byStatus } }
}

/* ───────────── Markdown ───────────── */
function esc(s: unknown): string {
  return String(s ?? '').replace(/\r/g, '')
}
const SEV_LABEL: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', unknown: 'Unknown' }

export function renderReportMarkdown(model: ReportModel): string {
  const { project: p, summary: s } = model
  const out: string[] = []
  out.push(`# Penetration Test Report — ${esc(p.name)}`)
  out.push('')
  const meta: string[] = []
  if (p.client) meta.push(`**Client:** ${esc(p.client)}`)
  if (p.start_date || p.end_date) meta.push(`**Engagement:** ${esc(p.start_date ?? '…')} → ${esc(p.end_date ?? '…')}`)
  meta.push(`**Generated:** ${model.generatedAt.slice(0, 10)}`)
  out.push(meta.join('  \n'))
  out.push('')

  out.push('## Executive summary')
  out.push('')
  out.push(`A total of **${s.total}** finding(s) were recorded, of which **${s.open}** remain open.`)
  out.push('')
  out.push('| Severity | Count |')
  out.push('|---|---|')
  for (const sev of SEVERITIES) if (s.bySeverity[sev]) out.push(`| ${SEV_LABEL[sev]} | ${s.bySeverity[sev]} |`)
  out.push('')

  if (p.scope && p.scope.length) {
    out.push('## Scope')
    out.push('')
    for (const e of p.scope) out.push(`- \`${esc(e.value)}\` (${esc(e.kind)})`)
    out.push('')
  }

  out.push('## Findings')
  out.push('')
  if (model.findings.length === 0) {
    out.push('_No findings recorded._')
  } else {
    model.findings.forEach((f, i) => {
      out.push(`### ${i + 1}. ${esc(f.title)}`)
      out.push('')
      const tags = [`**Severity:** ${SEV_LABEL[f.severity] ?? f.severity}`, `**Status:** ${esc(f.status)}`]
      if (f.cvss_score != null) tags.push(`**CVSS:** ${f.cvss_score}${f.cvss_vector ? ` (\`${esc(f.cvss_vector)}\`)` : ''}`)
      if (f.cwe) tags.push(`**CWE:** ${esc(f.cwe)}`)
      if (f.owasp) tags.push(`**OWASP:** ${esc(f.owasp)}`)
      out.push(tags.join('  \n'))
      out.push('')
      if (f.targets && f.targets.length) { out.push(`**Affected:** ${f.targets.map((t) => `\`${esc(t)}\``).join(', ')}`); out.push('') }
      if (f.description) { out.push('**Description**'); out.push(''); out.push(esc(f.description)); out.push('') }
      if (f.remediation) { out.push('**Remediation**'); out.push(''); out.push(esc(f.remediation)); out.push('') }
      if (f.evidence && f.evidence.length) {
        out.push('**Evidence**')
        out.push('')
        for (const ev of f.evidence) {
          out.push(`_${esc(ev.kind)}${ev.label ? ` — ${esc(ev.label)}` : ''}_`)
          out.push('')
          out.push('```')
          out.push(esc(ev.content))
          out.push('```')
          out.push('')
        }
      }
    })
  }
  out.push('---')
  out.push('_Generated by NAQB. Findings reflect tester assessment at the time of writing._')
  return out.join('\n')
}

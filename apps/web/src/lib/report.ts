import { buildReportModel, renderReportMarkdown, type ReportFinding, type ReportModel } from '@naqb/shared'
import { supabase } from './supabase'

/** Gather everything a report needs from the Findings tables and build the shared report model. */
export async function fetchReportModel(projectId: string): Promise<ReportModel> {
  const [proj, scope, findings, evidence, links] = await Promise.all([
    supabase.from('projects').select('name,client,start_date,end_date').eq('id', projectId).single(),
    supabase.from('scope_entries').select('kind,value').eq('project_id', projectId),
    supabase.from('findings').select('*').eq('project_id', projectId),
    supabase.from('finding_evidence').select('finding_id,kind,label,content').eq('project_id', projectId).order('created_at'),
    supabase.from('finding_results').select('finding_id, results(host,port)').eq('project_id', projectId),
  ])
  for (const r of [proj, scope, findings, evidence, links]) if (r.error) throw r.error

  const evByFinding = new Map<string, { kind: string; label: string | null; content: string }[]>()
  for (const e of evidence.data ?? []) {
    const arr = evByFinding.get(e.finding_id) ?? []
    arr.push({ kind: e.kind, label: e.label, content: e.content })
    evByFinding.set(e.finding_id, arr)
  }
  const targetsByFinding = new Map<string, Set<string>>()
  for (const l of (links.data ?? []) as any[]) {
    const res = Array.isArray(l.results) ? l.results[0] : l.results
    if (!res) continue
    const t = `${res.host}${res.port ? ':' + res.port : ''}`
    const set = targetsByFinding.get(l.finding_id) ?? new Set<string>()
    set.add(t)
    targetsByFinding.set(l.finding_id, set)
  }

  const mapped: ReportFinding[] = (findings.data ?? []).map((f: any) => ({
    title: f.title, severity: f.severity, status: f.status, cvss_score: f.cvss_score, cvss_vector: f.cvss_vector,
    cwe: f.cwe, owasp: f.owasp, description: f.description, remediation: f.remediation,
    targets: [...(targetsByFinding.get(f.id) ?? [])],
    evidence: evByFinding.get(f.id) ?? [],
  }))

  return buildReportModel(proj.data as any, mapped)
}

const h = (s: unknown) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]!))
const SEV_HEX: Record<string, string> = { critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#2563eb', info: '#6b7280', unknown: '#6b7280' }
const SEV_LABEL: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', unknown: 'Unknown' }

/** A self-contained, print-ready HTML report (opens in any browser; print → Save as PDF). */
export function reportHtml(model: ReportModel): string {
  const { project: p, summary: s } = model
  const sevRows = (['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const)
    .filter((sev) => s.bySeverity[sev])
    .map((sev) => `<tr><td><span class="dot" style="background:${SEV_HEX[sev]}"></span>${SEV_LABEL[sev]}</td><td class="num">${s.bySeverity[sev]}</td></tr>`).join('')

  const findingBlocks = model.findings.length === 0
    ? '<p class="muted">No findings recorded.</p>'
    : model.findings.map((f, i) => `
      <section class="finding">
        <h3><span class="sev" style="background:${SEV_HEX[f.severity] ?? '#6b7280'}">${SEV_LABEL[f.severity] ?? h(f.severity)}</span> ${i + 1}. ${h(f.title)}</h3>
        <div class="meta">
          <span><b>Status:</b> ${h(f.status)}</span>
          ${f.cvss_score != null ? `<span><b>CVSS:</b> ${f.cvss_score}${f.cvss_vector ? ` <code>${h(f.cvss_vector)}</code>` : ''}</span>` : ''}
          ${f.cwe ? `<span><b>CWE:</b> ${h(f.cwe)}</span>` : ''}
          ${f.owasp ? `<span><b>OWASP:</b> ${h(f.owasp)}</span>` : ''}
          ${f.targets && f.targets.length ? `<span><b>Affected:</b> ${f.targets.map((t) => `<code>${h(t)}</code>`).join(', ')}</span>` : ''}
        </div>
        ${f.description ? `<h4>Description</h4><p>${h(f.description).replace(/\n/g, '<br>')}</p>` : ''}
        ${f.remediation ? `<h4>Remediation</h4><p>${h(f.remediation).replace(/\n/g, '<br>')}</p>` : ''}
        ${f.evidence && f.evidence.length ? `<h4>Evidence</h4>${f.evidence.map((e) => `<div class="ev"><div class="ev-h">${h(e.kind)}${e.label ? ' — ' + h(e.label) : ''}</div><pre>${h(e.content)}</pre></div>`).join('')}` : ''}
      </section>`).join('')

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>NAQB Report — ${h(p.name)}</title>
<style>
  :root { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; }
  * { box-sizing: border-box; }
  body { margin: 0; color: #1a1a1a; background: #f5f5f5; }
  .page { max-width: 820px; margin: 24px auto; background: #fff; padding: 48px 56px; box-shadow: 0 1px 4px rgba(0,0,0,.1); }
  h1 { font-size: 26px; margin: 0 0 4px; } h2 { font-size: 18px; margin: 32px 0 12px; border-bottom: 2px solid #eee; padding-bottom: 6px; }
  h3 { font-size: 15px; margin: 22px 0 8px; } h4 { font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: #666; margin: 14px 0 4px; }
  .sub { color: #555; font-size: 13px; line-height: 1.7; }
  table { border-collapse: collapse; width: 280px; font-size: 13px; } td { border: 1px solid #e5e5e5; padding: 5px 10px; } .num { text-align: right; font-variant-numeric: tabular-nums; }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 8px; vertical-align: middle; }
  .sev { display: inline-block; color: #fff; font-size: 10px; font-weight: 700; text-transform: uppercase; padding: 2px 7px; border-radius: 4px; margin-right: 6px; vertical-align: middle; }
  .finding { page-break-inside: avoid; border-left: 3px solid #eee; padding-left: 16px; margin: 18px 0; }
  .meta { font-size: 12px; color: #444; display: flex; flex-wrap: wrap; gap: 4px 16px; margin-bottom: 6px; }
  p { font-size: 13px; line-height: 1.6; margin: 4px 0; } code { background: #f0f0f0; padding: 1px 5px; border-radius: 3px; font-size: 12px; }
  .ev { margin: 6px 0; } .ev-h { font-size: 11px; color: #666; font-style: italic; } pre { background: #f6f8fa; border: 1px solid #e5e5e5; border-radius: 4px; padding: 8px 10px; font-size: 11px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
  .muted { color: #888; } footer { margin-top: 32px; padding-top: 12px; border-top: 1px solid #eee; font-size: 11px; color: #999; }
  @media print { body { background: #fff; } .page { box-shadow: none; margin: 0; max-width: none; padding: 0 12mm; } }
</style></head>
<body><div class="page">
  <h1>Penetration Test Report</h1>
  <div class="sub"><b>${h(p.name)}</b><br>
    ${p.client ? `Client: ${h(p.client)}<br>` : ''}
    ${p.start_date || p.end_date ? `Engagement: ${h(p.start_date ?? '…')} → ${h(p.end_date ?? '…')}<br>` : ''}
    Generated: ${model.generatedAt.slice(0, 10)}
  </div>
  <h2>Executive summary</h2>
  <p>A total of <b>${s.total}</b> finding(s) were recorded, of which <b>${s.open}</b> remain open.</p>
  <table><tr><td><b>Severity</b></td><td class="num"><b>Count</b></td></tr>${sevRows || '<tr><td class="muted" colspan="2">None</td></tr>'}</table>
  ${p.scope && p.scope.length ? `<h2>Scope</h2><p>${p.scope.map((e) => `<code>${h(e.value)}</code> <span class="muted">(${h(e.kind)})</span>`).join('<br>')}</p>` : ''}
  <h2>Findings</h2>
  ${findingBlocks}
  <footer>Generated by NAQB. Findings reflect tester assessment at the time of writing; scanner results are not auto-confirmed.</footer>
</div></body></html>`
}

export { renderReportMarkdown }

export function downloadText(filename: string, mime: string, content: string) {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** Open the HTML report in a new tab and trigger the print dialog (Save as PDF). */
export function printReport(html: string) {
  const w = window.open('', '_blank')
  if (!w) return false
  w.document.write(html)
  w.document.close()
  w.focus()
  setTimeout(() => w.print(), 400)
  return true
}

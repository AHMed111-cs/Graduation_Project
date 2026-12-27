#!/usr/bin/env node
// NAQB benchmark: measure how much of a known ground-truth set the platform's results cover, and
// flag unmatched vulnerability findings for manual triage (a precision indicator).
//
// It reads the parsed `results` of ONE project straight from Supabase (service role, like the
// worker) — so run it after scanning the lab (ideally via the recon pipeline on 10.10.0.5, plus
// ftp-scan on 10.10.0.6 and enum4linux/netexec on 10.10.0.7). It writes a Markdown + JSON report.
//
// Usage:
//   node tools/benchmark/benchmark.mjs --project <PROJECT_UUID> [--expected <file>] [--out <dir>]
// Env (same as the worker): SUPABASE_URL, SUPABASE_SECRET_KEY.
import { createClient } from '@supabase/supabase-js'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : def
}

const projectId = arg('project')
if (!projectId) { console.error('Missing --project <PROJECT_UUID>'); process.exit(1) }
const expectedPath = arg('expected', join(HERE, 'expected-juice-shop.json'))
const outDir = arg('out', join(HERE, 'out'))

const url = process.env.SUPABASE_URL
const key = process.env.SUPABASE_SECRET_KEY
if (!url || !key) { console.error('Set SUPABASE_URL and SUPABASE_SECRET_KEY (server secret key).'); process.exit(1) }

const db = createClient(url, key, { auth: { persistSession: false } })

/** Does one result row satisfy a signal's match spec? */
function matches(row, m) {
  if (m.kind && row.kind !== m.kind) return false
  if (m.port != null && Number(row.port) !== Number(m.port)) return false
  if (m.tool && row.tool !== m.tool) return false
  if (m.toolRegex && !new RegExp(m.toolRegex, 'i').test(row.tool ?? '')) return false
  const hay = `${row.value ?? ''} ${row.title ?? ''}`
  if (m.valueRegex && !new RegExp(m.valueRegex, 'i').test(hay)) return false
  return true
}

async function main() {
  const expected = JSON.parse(readFileSync(expectedPath, 'utf8'))
  const { data: rows, error } = await db
    .from('results')
    .select('tool,kind,host,port,value,title,severity')
    .eq('project_id', projectId)
    .limit(10000)
  if (error) { console.error('Query failed:', error.message); process.exit(1) }
  const results = rows ?? []

  const signalReport = expected.signals.map((s) => {
    const hits = results.filter((r) => matches(r, s.match))
    return { id: s.id, label: s.label, matched: hits.length > 0, hitCount: hits.length, sample: hits[0]?.title ?? null }
  })
  const covered = signalReport.filter((s) => s.matched).length
  const coverage = expected.signals.length ? covered / expected.signals.length : 0

  // Vulnerability findings that matched no expected signal → candidates for manual triage (possible FP).
  const vulns = results.filter((r) => r.kind === 'vulnerability')
  const anyMatch = (r) => expected.signals.some((s) => matches(r, s.match))
  const unmatchedVulns = vulns.filter((r) => !anyMatch(r))

  const summary = {
    project: projectId,
    generatedAt: new Date().toISOString(),
    totals: { results: results.length, vulnerabilities: vulns.length },
    coverage: { covered, total: expected.signals.length, ratio: Number(coverage.toFixed(3)) },
    signals: signalReport,
    unmatchedVulnerabilities: unmatchedVulns.map((r) => ({ tool: r.tool, host: r.host, port: r.port, title: r.title, severity: r.severity })),
  }

  mkdirSync(outDir, { recursive: true })
  writeFileSync(join(outDir, 'benchmark.json'), JSON.stringify(summary, null, 2))

  const pct = (x) => `${(x * 100).toFixed(1)}%`
  const md = []
  md.push(`# NAQB benchmark — ${expected.target}`)
  md.push('')
  md.push(`Generated ${summary.generatedAt.slice(0, 19).replace('T', ' ')} · project \`${projectId}\``)
  md.push('')
  md.push(`**Coverage:** ${covered}/${expected.signals.length} expected signals (${pct(coverage)})  `)
  md.push(`**Results parsed:** ${results.length} · **vulnerability-class:** ${vulns.length}`)
  md.push('')
  md.push('## Expected signals')
  md.push('')
  md.push('| Signal | Detected | Hits |')
  md.push('|---|---|---|')
  for (const s of signalReport) md.push(`| ${s.label} | ${s.matched ? '✅' : '❌'} | ${s.hitCount} |`)
  md.push('')
  md.push('## Unmatched vulnerability findings (triage for false positives)')
  md.push('')
  if (unmatchedVulns.length === 0) md.push('_None — every vulnerability-class result mapped to an expected signal._')
  else {
    md.push('| Tool | Target | Severity | Title |')
    md.push('|---|---|---|---|')
    for (const r of unmatchedVulns.slice(0, 100)) md.push(`| ${r.tool} | ${r.host}${r.port ? ':' + r.port : ''} | ${r.severity ?? ''} | ${String(r.title).replace(/\|/g, '/').slice(0, 90)} |`)
  }
  md.push('')
  md.push('_Coverage is a recall proxy against a curated ground-truth set. Unmatched vulnerabilities are not necessarily false positives — they are the set a tester should confirm. This is exactly the result→finding triage the Findings tab is for._')
  writeFileSync(join(outDir, 'benchmark.md'), md.join('\n'))

  console.log(`Coverage: ${covered}/${expected.signals.length} (${pct(coverage)}) · ${results.length} results, ${vulns.length} vulns, ${unmatchedVulns.length} to triage`)
  console.log(`Wrote ${join(outDir, 'benchmark.md')} and benchmark.json`)
}

main().catch((e) => { console.error(e); process.exit(1) })

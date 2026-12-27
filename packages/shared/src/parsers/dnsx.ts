import { ParseError, type ParsedResult } from '../types.js'
import { parseJsonLines } from './util.js'

/**
 * dnsx (-json): one JSON object per name. Fields we use:
 * { host, a:[ip...], aaaa:[ip...], cname:[...], status_code }.
 * Emits one 'host' observation per resolved IP (so a domain in scope that resolves to an
 * out-of-scope IP becomes visible), plus a 'subdomain' observation for the name itself.
 * No severity: resolution is an observation, not a finding.
 * `exitCode` lets a clean run that resolved nothing (empty stdout, exit 0) succeed with no results.
 */
export function parseDnsx(output: string, exitCode?: number): ParsedResult[] {
  const rows = parseJsonLines(output, 'dnsx', exitCode)
  const results: ParsedResult[] = []
  rows.forEach((r, i) => {
    const name = typeof r.host === 'string' ? r.host.toLowerCase() : null
    if (!name) throw new ParseError(`dnsx: line ${i + 1} has no "host"`)
    const a = Array.isArray(r.a) ? r.a : []
    const aaaa = Array.isArray(r.aaaa) ? r.aaaa : []
    const cname = Array.isArray(r.cname) ? r.cname : []
    results.push({
      kind: 'subdomain', host: name, value: name, title: `Resolved: ${name}`,
      data: { a, aaaa, cname, status: r.status_code ?? null },
    })
    for (const ip of [...a, ...aaaa]) {
      results.push({
        kind: 'host', host: String(ip), value: String(ip),
        title: `${name} → ${ip}`, data: { resolved_from: name, cname },
      })
    }
  })
  return results
}

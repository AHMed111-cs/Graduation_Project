import { ParseError, type ParsedResult } from '../types.js'
import { parseJson } from './util.js'

// ZAP riskcode → our severity scale. riskcode is a string "0".."3".
const RISK: Record<string, string> = { '3': 'high', '2': 'medium', '1': 'low', '0': 'info' }

function strip(html: unknown): string {
  return String(html ?? '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
}

/**
 * OWASP ZAP baseline report (zap-baseline.py -J): { site: [ { '@name', alerts: [ {
 *   alert, pluginid, riskcode, confidence, desc, solution, cweid, wascid, instances:[{uri,method}] } ] } ] }.
 * One alert can fire on many URLs; we keep one result per (alert, uri) so they don't collapse.
 * ZAP is a real DAST scanner but still only reports *potential* issues — never labelled "confirmed".
 */
export function parseZap(output: string): ParsedResult[] {
  const doc = parseJson(output, 'zap-baseline')
  const sites = Array.isArray(doc?.site) ? doc.site : doc?.site ? [doc.site] : null
  if (!sites) throw new ParseError('zap-baseline: report has no "site" array')
  const results: ParsedResult[] = []
  for (const site of sites) {
    let host = String(site['@name'] ?? site.name ?? '')
    try { host = new URL(host).hostname } catch { /* keep raw */ }
    const alerts = Array.isArray(site.alerts) ? site.alerts : []
    for (const a of alerts) {
      const sev = RISK[String(a.riskcode)] ?? 'info'
      const instances = Array.isArray(a.instances) && a.instances.length ? a.instances : [{ uri: site['@name'], method: null }]
      for (const inst of instances) {
        let port: number | undefined
        try { const u = new URL(String(inst.uri)); if (u.port) port = Number(u.port) } catch { /* ignore */ }
        results.push({
          kind: 'vulnerability', host, port,
          value: `zap-${a.pluginid ?? a.alert} @ ${inst.uri ?? ''}`.trim(),
          title: String(a.alert ?? a.name ?? 'ZAP alert').slice(0, 160), severity: sev as any,
          data: {
            pluginid: a.pluginid ?? null, cweid: a.cweid ?? null, wascid: a.wascid ?? null,
            confidence: a.confidence ?? null, method: inst.method ?? null, uri: inst.uri ?? null,
            solution: strip(a.solution).slice(0, 400) || null, description: strip(a.desc).slice(0, 400) || null,
          },
        })
      }
    }
  }
  return results
}

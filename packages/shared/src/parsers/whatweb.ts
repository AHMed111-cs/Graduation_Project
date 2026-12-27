import { ParseError, type ParsedResult } from '../types.js'
import { parseJsonLines } from './util.js'

/** whatweb --log-json emits a (pretty-printed) JSON array of target objects; older/one-target runs
 *  may look like a single object or JSON-lines. Accept all three. */
function whatwebRows(output: string, exitCode?: number): Record<string, any>[] {
  const t = output.trim()
  if (!t) {
    if (exitCode === 0) return []
    throw new ParseError('whatweb: output is empty')
  }
  try {
    const doc = JSON.parse(t)
    const arr = Array.isArray(doc) ? doc : [doc]
    return arr.filter((x) => x && typeof x === 'object' && !Array.isArray(x))
  } catch {
    return parseJsonLines(output, 'whatweb', exitCode) // JSON-lines fallback (e.g. the test fixture)
  }
}

/**
 * whatweb (--log-json=-): one JSON object per target:
 * { target, http_status, plugins: { Apache:{version:["2.4.7"]}, Title:{string:["..."]}, ... } }.
 * Each plugin is a fingerprinted 'technology' observation (no severity). The Title / HTTPServer
 * plugins are kept in the service-level data rather than emitted as separate technologies.
 * `exitCode` lets a clean run with no output (exit 0) succeed with no results.
 */
const SKIP = new Set(['Title', 'IP', 'Country', 'HTTPServer', 'Strict-Transport-Security', 'UncommonHeaders', 'X-Frame-Options'])

export function parseWhatweb(output: string, exitCode?: number): ParsedResult[] {
  const rows = whatwebRows(output, exitCode)
  const results: ParsedResult[] = []
  rows.forEach((r, i) => {
    const target = typeof r.target === 'string' ? r.target : null
    if (!target) throw new ParseError(`whatweb: entry ${i + 1} has no "target"`)
    let host = target
    let port: number | undefined
    try { const u = new URL(target); host = u.hostname; if (u.port) port = Number(u.port) } catch { /* keep */ }
    const plugins = r.plugins && typeof r.plugins === 'object' ? r.plugins : {}
    for (const [name, meta] of Object.entries<any>(plugins)) {
      if (SKIP.has(name)) continue
      const versions = Array.isArray(meta?.version) ? meta.version : []
      const label = versions.length ? `${name} ${versions.join('/')}` : name
      results.push({
        kind: 'technology', host, port, value: `${label} @ ${target}`,
        title: `Technology: ${label}`,
        data: { technology: name, versions, status: r.http_status ?? null, url: target },
      })
    }
  })
  return results
}

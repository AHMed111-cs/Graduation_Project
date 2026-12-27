import { ParseError, type ParsedResult } from '../types.js'
import { parseJsonLines } from './util.js'

/**
 * httpx (-json): one JSON object per probed URL. Fields we use:
 * { url, input, host, port, scheme, status_code, title, webserver, tech:[...], content_length }.
 * A live web endpoint is an observation (url + service), and each fingerprinted product is a
 * 'technology' observation — never a finding, so no severity.
 * `exitCode` lets a clean run that probed nothing (empty stdout, exit 0) succeed with no results.
 */
export function parseHttpx(output: string, exitCode?: number): ParsedResult[] {
  const rows = parseJsonLines(output, 'httpx', exitCode)
  const results: ParsedResult[] = []
  rows.forEach((r, i) => {
    const url = typeof r.url === 'string' ? r.url : null
    const host = String(r.host ?? r.input ?? '').toLowerCase()
    if (!url || !host) throw new ParseError(`httpx: line ${i + 1} has no url/host`)
    const port = r.port !== undefined ? Number(r.port) : undefined
    results.push({
      kind: 'url', host, port, value: url,
      title: `${r.status_code ?? '?'} ${r.title ? String(r.title).slice(0, 80) : url}`,
      data: {
        status: r.status_code ?? null, scheme: r.scheme ?? null, webserver: r.webserver ?? null,
        content_length: r.content_length ?? null, title: r.title ?? null, cdn: r.cdn_name ?? null,
      },
    })
    const tech: unknown = r.tech ?? r.technologies
    if (Array.isArray(tech)) {
      for (const t of tech) {
        if (!t) continue
        results.push({
          kind: 'technology', host, port, value: `${String(t)} @ ${url}`,
          title: `Technology: ${String(t)}`, data: { technology: String(t), url },
        })
      }
    }
  })
  return results
}

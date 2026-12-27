import { ParseError, type ParsedResult } from '../types.js'
import { parseJson } from './util.js'

/**
 * arjun (-oJ /dev/stdout): a JSON object keyed by scanned URL, each value an array of discovered
 * parameter names: { "http://host/api": ["id","debug","redirect"] }.
 * A hidden parameter is an attack-surface observation, not a finding on its own: no severity.
 */
export function parseArjun(output: string, target: string): ParsedResult[] {
  const doc = parseJson(output, 'arjun')
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new ParseError('arjun: output is not the expected JSON object')
  const results: ParsedResult[] = []
  for (const [url, params] of Object.entries<any>(doc)) {
    if (!Array.isArray(params)) continue
    let host = target
    let port: number | undefined
    try { const u = new URL(url); host = u.hostname; if (u.port) port = Number(u.port) } catch { /* keep */ }
    for (const p of params) {
      results.push({
        kind: 'parameter', host, port, value: `${p} @ ${url}`,
        title: `Hidden parameter: ${p}`, data: { parameter: String(p), url },
      })
    }
  }
  return results
}

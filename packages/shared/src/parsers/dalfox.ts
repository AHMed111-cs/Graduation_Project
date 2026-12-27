import { ParseError, type ParsedResult } from '../types.js'
import { parseJson, toSeverity } from './util.js'

/**
 * dalfox (--format json): a JSON array of findings:
 * [ { type:"V"|"R"|"G", inject_type, poc, method, param, severity:"High", cwe:"CWE-79",
 *     message_str, data } ]. type "V" is a verified reflected/stored XSS trigger.
 * dalfox complements the native xss-probe (which is DOM-based): this one catches reflected XSS
 * in the HTTP response. Still a tool finding, never labelled "confirmed".
 * Empty array = a clean run with no XSS found.
 */
export function parseDalfox(output: string, target: string): ParsedResult[] {
  const doc = parseJson(output, 'dalfox')
  // v2.x: a top-level array (or {pocs:[...]}). v3.x: {findings:[...], meta:{...}}.
  const items = Array.isArray(doc) ? doc
    : Array.isArray(doc?.findings) ? doc.findings
    : Array.isArray(doc?.pocs) ? doc.pocs
    : null
  if (!items) throw new ParseError('dalfox: output is not the expected JSON (array, {findings}, or {pocs})')
  let host = target
  try { host = new URL(target.includes('://') ? target : 'http://' + target).hostname } catch { /* keep */ }
  return items
    .filter((f: any) => f && f.type !== 'G') // 'G' = grep/info line, not an XSS finding
    .map((f: any) => {
      // Field names differ between dalfox v2 and v3; accept either.
      const poc = String(f.poc ?? f.url ?? f.payload ?? f.data ?? '')
      const param = f.param ?? f.parameter ?? null
      const method = f.method ?? 'GET'
      const injectType = f.inject_type ?? f.category ?? (typeof f.type === 'string' && f.type.length > 1 ? f.type : null)
      let port: number | undefined
      try { const u = new URL(poc); if (u.port) port = Number(u.port) } catch { /* ignore */ }
      return {
        kind: 'vulnerability' as const, host, port,
        value: `dalfox-${param ?? 'xss'} ${method} @ ${poc}`.trim().slice(0, 300),
        title: `Reflected XSS${param ? ` in '${param}'` : ''}${injectType ? ` (${injectType})` : ''}`.slice(0, 160),
        severity: toSeverity(f.severity ?? 'high'),
        data: { param, method, inject_type: injectType, cwe: f.cwe ?? 'CWE-79', poc, message: f.message_str ?? f.message ?? f.evidence ?? null },
      }
    })
}

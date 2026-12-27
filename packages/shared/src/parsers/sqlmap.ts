import { ParseError, type ParsedResult } from '../types.js'
import { requireText } from './util.js'

/**
 * sqlmap (text, run with --batch). We parse only sqlmap's own summary block, which it prints when
 * it has found an injection point:
 *   Parameter: id (GET)
 *       Type: boolean-based blind
 *       Title: ...
 *   ---
 * Each injectable parameter becomes one 'vulnerability' (SQL injection, CWE-89). The payload and
 * DBMS are kept in `data` as evidence for the tester to verify — nothing here is auto-"confirmed".
 * A clean run where sqlmap found nothing injectable is an empty, successful result.
 */
export function parseSqlmap(output: string, target: string): ParsedResult[] {
  requireText(output, 'sqlmap')
  let host = target
  let port: number | undefined
  try { const u = new URL(target.includes('://') ? target : 'http://' + target); host = u.hostname; if (u.port) port = Number(u.port) } catch { /* keep */ }

  // sqlmap exits cleanly with nothing to report in several ways: nothing injectable, or it never
  // found a parameter/form to test at all (common on a single-page app whose root has no GET params).
  const notInjectable = /all tested parameters do not appear to be injectable/i.test(output)
  const nothingToTest = /no usable links found|no parameter\(s\) found for testing|all tested parameters do not appear to be injectable|not have any GET parameters/i.test(output)
  const results: ParsedResult[] = []

  // Split into "Parameter: ... <indented lines>" blocks.
  const paramRe = /Parameter:\s*([^\n(]+)\s*(\([^)]*\))?\s*\n([\s\S]*?)(?=\nParameter:|\n---|\n\[|$)/g
  let m: RegExpExecArray | null
  while ((m = paramRe.exec(output)) !== null) {
    const param = m[1].trim()
    const where = (m[2] ?? '').replace(/[()]/g, '').trim() || null
    const body = m[3]
    const type = /Type:\s*(.+)/.exec(body)?.[1]?.trim() ?? null
    const title = /Title:\s*(.+)/.exec(body)?.[1]?.trim() ?? null
    const payload = /Payload:\s*(.+)/.exec(body)?.[1]?.trim() ?? null
    results.push({
      kind: 'vulnerability', host, port, value: `sqli-${param}-${where ?? ''}`.trim(),
      title: `SQL injection in '${param}'${where ? ` (${where})` : ''}${type ? `: ${type}` : ''}`.slice(0, 160),
      severity: 'high' as any,
      data: { parameter: param, place: where, type, technique_title: title, payload, cwe: 'CWE-89' },
    })
  }

  const dbms = /back-end DBMS:\s*(.+)/i.exec(output)?.[1]?.trim()
  if (dbms && results.length) results.forEach((r) => (r.data.dbms = dbms))

  if (results.length === 0 && !notInjectable && !nothingToTest && !/testing connection to the target URL|starting crawler/i.test(output)) {
    throw new ParseError('sqlmap: could not find an injection summary or a clean "not injectable" result (output cut off?)')
  }
  return results
}

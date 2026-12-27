import { ParseError, type ParsedResult } from '../types.js'
import { parseJson, toSeverity } from './util.js'

// testssl.sh severity strings → our scale. OK/INFO/WARN are observations, not findings.
const SEV_MAP: Record<string, string> = {
  CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low',
}
// Findings we always surface even at LOW, and protocol/cert facts we record as observations.
const OBSERVATION_IDS = /^(cert_|cipherlist_|protocol_|service|TLS|SSLv|engine_problem)/i

/**
 * testssl.sh (-oj /dev/stdout): a JSON array of entries { id, ip, port, severity, finding, cve?, cwe? }.
 * `ip` is "host/1.2.3.4"; `severity` is OK/INFO/LOW/MEDIUM/HIGH/CRITICAL/WARN.
 * A LOW+ severity on anything other than a pure protocol/cert fact becomes a 'vulnerability';
 * certificate and protocol facts are recorded as 'certificate' observations (no severity).
 */
export function parseTestssl(output: string, target: string): ParsedResult[] {
  const doc = parseJson(output, 'testssl')
  const entries = Array.isArray(doc) ? doc : Array.isArray(doc?.scanResult) ? doc.scanResult : null
  if (!entries) throw new ParseError('testssl: output is not the expected JSON array')
  let host = target
  try { host = new URL(target.includes('://') ? target : 'https://' + target).hostname } catch { /* keep */ }
  const results: ParsedResult[] = []
  for (const e of entries) {
    if (!e || typeof e.id !== 'string') continue
    const port = e.port ? Number(e.port) : 443
    const sevRaw = String(e.severity ?? '').toUpperCase()
    const mapped = SEV_MAP[sevRaw]
    const isCertFact = OBSERVATION_IDS.test(e.id)
    if (mapped && !isCertFact) {
      results.push({
        kind: 'vulnerability', host, port, value: `testssl-${e.id}`,
        title: String(e.finding ?? e.id).slice(0, 160), severity: toSeverity(mapped),
        data: { id: e.id, cve: e.cve ?? null, cwe: e.cwe ?? null, finding: e.finding ?? null },
      })
    } else if (isCertFact && sevRaw !== 'OK' && sevRaw !== 'INFO') {
      // A cert/protocol fact that testssl flagged (e.g. expired cert, SSLv3 offered) is worth recording.
      results.push({
        kind: 'certificate', host, port, value: `${e.id}`,
        title: String(e.finding ?? e.id).slice(0, 160),
        data: { id: e.id, severity: sevRaw, finding: e.finding ?? null },
      })
    }
  }
  if (results.length === 0) throw new ParseError('testssl: parsed JSON but found no usable entries (output cut off?)')
  return results
}

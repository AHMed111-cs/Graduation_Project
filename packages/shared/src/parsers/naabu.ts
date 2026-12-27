import { ParseError, type ParsedResult } from '../types.js'
import { parseJsonLines } from './util.js'

/**
 * naabu (-json): one JSON object per open port: { host, ip, port, protocol }.
 * Fast port discovery — the usual first step before handing open ports to Nmap for service/version.
 * An open port is an observation, not a finding: no severity.
 * `exitCode` lets a clean run that found nothing (empty stdout, exit 0) succeed with no results.
 */
export function parseNaabu(output: string, exitCode?: number): ParsedResult[] {
  const rows = parseJsonLines(output, 'naabu', exitCode)
  return rows.map((r, i) => {
    const port = Number(r.port)
    const host = String(r.ip ?? r.host ?? '')
    if (!host || !Number.isFinite(port)) throw new ParseError(`naabu: line ${i + 1} lacks host/port`)
    const proto = String(r.protocol ?? 'tcp')
    return {
      kind: 'port' as const, host, port, value: `${port}/${proto}`,
      title: `Open port ${port}/${proto}${r.host && r.host !== host ? ` (${r.host})` : ''}`,
      data: { protocol: proto, hostname: r.host ?? null },
    }
  })
}

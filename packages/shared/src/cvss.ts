import type { Severity } from './types.js'

/**
 * CVSS v3.1 Base Score — pure, offline implementation of the official specification
 * (https://www.first.org/cvss/v3.1/specification-document). Used to score a Finding from the
 * standard vector string a tester pastes in, e.g.
 *   CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  → 9.8 (critical)
 * Only Base metrics are scored; Temporal/Environmental are ignored if present.
 */

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }
const AC: Record<string, number> = { L: 0.77, H: 0.44 }
const UI: Record<string, number> = { N: 0.85, R: 0.62 }
const CIA: Record<string, number> = { N: 0, L: 0.22, H: 0.56 }
// Privileges Required depends on Scope.
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 }
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 }

const BASE_KEYS = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'] as const
type BaseKey = (typeof BASE_KEYS)[number]
export type CvssMetrics = Record<BaseKey, string>

export interface CvssResult {
  score: number
  severity: Severity // 'info' is used for the CVSS "None" band (0.0)
  severityLabel: 'None' | 'Low' | 'Medium' | 'High' | 'Critical'
  vector: string
  metrics: CvssMetrics
}

/** CVSS v3.1 "Roundup": smallest number to 1 decimal place that is >= the input. */
function roundup(x: number): number {
  const i = Math.round(x * 100000)
  if (i % 10000 === 0) return i / 100000
  return (Math.floor(i / 10000) + 1) / 10
}

export function severityForScore(score: number): { severity: Severity; label: CvssResult['severityLabel'] } {
  if (score <= 0) return { severity: 'info', label: 'None' }
  if (score < 4) return { severity: 'low', label: 'Low' }
  if (score < 7) return { severity: 'medium', label: 'Medium' }
  if (score < 9) return { severity: 'high', label: 'High' }
  return { severity: 'critical', label: 'Critical' }
}

/** Parse a CVSS v3.0/3.1 vector into its Base metrics, or null if any Base metric is missing/invalid. */
export function parseVector(vector: string): CvssMetrics | null {
  if (typeof vector !== 'string') return null
  const parts = vector.trim().split('/')
  const map: Record<string, string> = {}
  for (const p of parts) {
    const [k, v] = p.split(':')
    if (k && v) map[k.toUpperCase()] = v.toUpperCase()
  }
  // Must be a CVSS v3.x vector.
  if (map.CVSS && !/^3\.[01]$/.test(map.CVSS)) return null
  const out = {} as CvssMetrics
  for (const k of BASE_KEYS) {
    const v = map[k]
    if (!v) return null
    const valid =
      (k === 'AV' && v in AV) || (k === 'AC' && v in AC) || (k === 'UI' && v in UI) ||
      (k === 'S' && (v === 'U' || v === 'C')) || ((k === 'C' || k === 'I' || k === 'A') && v in CIA) ||
      (k === 'PR' && v in PR_UNCHANGED)
    if (!valid) return null
    out[k] = v
  }
  return out
}

/** Score a CVSS v3.1 vector string. Returns null for an invalid/incomplete Base vector. */
export function scoreCvss31(vector: string): CvssResult | null {
  const m = parseVector(vector)
  if (!m) return null
  const scopeChanged = m.S === 'C'
  const pr = (scopeChanged ? PR_CHANGED : PR_UNCHANGED)[m.PR]

  const iscBase = 1 - (1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A])
  const impact = scopeChanged
    ? 7.52 * (iscBase - 0.029) - 3.25 * Math.pow(iscBase - 0.02, 15)
    : 6.42 * iscBase
  const exploitability = 8.22 * AV[m.AV] * AC[m.AC] * pr * UI[m.UI]

  let score: number
  if (impact <= 0) score = 0
  else score = roundup(Math.min((scopeChanged ? 1.08 : 1) * (impact + exploitability), 10))

  const { severity, label } = severityForScore(score)
  const canonical = `CVSS:3.1/AV:${m.AV}/AC:${m.AC}/PR:${m.PR}/UI:${m.UI}/S:${m.S}/C:${m.C}/I:${m.I}/A:${m.A}`
  return { score, severity, severityLabel: label, vector: canonical, metrics: m }
}

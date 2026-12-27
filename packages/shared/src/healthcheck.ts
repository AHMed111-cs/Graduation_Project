import type { ScopeEntry } from './types.js'
import { TOOLS } from './tools.js'
import type { ToolId } from './types.js'

/**
 * Tool health check: one job per tool, each aimed at the lab target that actually runs the service
 * that tool tests, so a healthy tool both RUNS (image present, container starts, output parses) and
 * FINDS something. Lab layout (lab/docker-compose.yml): Juice Shop 10.10.0.5:3000, vsftpd 10.10.0.6,
 * Samba 10.10.0.7. Every check still goes through the worker's normal scope + intrusive-tool gates.
 */
export interface HealthCheck {
  tool: ToolId
  /** A lab target, or 'scope-domain' = the first domain in the project's scope (passive internet tools). */
  target: string
  module?: string
  /** 'results': healthy only if the run produced at least one result. 'completes': running cleanly is enough
   *  (the lab has no service for this tool to find anything on). */
  expect: 'results' | 'completes'
  note?: string
}

const WEB = 'http://10.10.0.5:3000'

export const HEALTH_CHECKS: HealthCheck[] = [
  { tool: 'nmap', target: '10.10.0.5', expect: 'results' },
  { tool: 'naabu', target: '10.10.0.5', expect: 'results' },
  { tool: 'httpx', target: WEB, expect: 'results' },
  { tool: 'whatweb', target: WEB, expect: 'results' },
  { tool: 'gobuster', target: WEB, expect: 'completes', note: 'Juice Shop answers 200 for every path, so an empty result is normal.' },
  { tool: 'ffuf', target: WEB, expect: 'completes', note: 'Juice Shop answers 200 for every path, so an empty result is normal.' },
  { tool: 'nuclei', target: WEB, module: 'basic', expect: 'completes' },
  { tool: 'xss-probe', target: `${WEB}/#/search?q=test`, expect: 'results', note: 'DOM XSS in the search parameter.' },
  { tool: 'dalfox', target: WEB, expect: 'completes' },
  { tool: 'arjun', target: WEB, expect: 'completes' },
  { tool: 'zap-baseline', target: WEB, expect: 'results' },
  { tool: 'sqlmap', target: `${WEB}/rest/products/search?q=test`, expect: 'completes', note: 'Product search takes the q parameter.' },
  { tool: 'testssl', target: WEB, expect: 'completes', note: 'The lab has no HTTPS service.' },
  { tool: 'subfinder', target: 'scope-domain', expect: 'completes' },
  { tool: 'dnsx', target: 'scope-domain', expect: 'results' },
]

export interface PlannedHealthJob { tool: ToolId; target: string; options: Record<string, unknown> }
export interface SkippedHealthCheck { tool: ToolId; reason: string }

/** Turn HEALTH_CHECKS into concrete jobs for one project. `runId` tags every job so the run can be found again. */
export function planHealthCheck(scope: ScopeEntry[], runId: string): { jobs: PlannedHealthJob[]; skipped: SkippedHealthCheck[] } {
  const domain = scope.find((s) => s.kind === 'domain')?.value
  const jobs: PlannedHealthJob[] = []
  const skipped: SkippedHealthCheck[] = []
  for (const c of HEALTH_CHECKS) {
    const target = c.target === 'scope-domain' ? domain : c.target
    if (!target) { skipped.push({ tool: c.tool, reason: 'Add a domain to the project scope to test this tool.' }); continue }
    const options: Record<string, unknown> = { healthCheck: runId }
    if (c.module) options.module = c.module
    if (TOOLS[c.tool].disruptive) options.allowDisruptive = true
    jobs.push({ tool: c.tool, target, options })
  }
  return { jobs, skipped }
}

export type HealthVerdict = 'pending' | 'pass' | 'empty' | 'fail'

/** Judge one health-check job from its status and how many results it produced. */
export function healthVerdict(check: HealthCheck | undefined, status: string, resultCount: number): HealthVerdict {
  if (status === 'queued' || status === 'running') return 'pending'
  if (status !== 'completed') return 'fail'
  if (check?.expect === 'results' && resultCount === 0) return 'empty'
  return 'pass'
}

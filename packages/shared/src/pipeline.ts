import type { ToolId } from './types.js'

/**
 * Recon pipeline: chains the tools so one click walks a target from "a domain/IP" to parsed
 * findings. Each stage derives its targets from the results produced by the earlier stages, so
 * (for example) the subdomains Subfinder finds get resolved by dnsx, the IPs that resolves get
 * port/service-scanned, the live web endpoints httpx finds get handed to Nuclei/Gobuster.
 *
 * The *derivation* is pure and lives here so it can be unit-tested; the worker runs it between
 * stages, and every derived target still goes through the SAME scope check as a manual scan
 * (out-of-scope targets — e.g. a resolved IP outside the scope — are rejected and audited).
 */

/** The minimal shape of a result row the derivation needs. */
export interface PipelineResult { kind: string; host: string; port: number | null; value: string }

export type SeedType = 'domain' | 'ip' | 'cidr' | 'url' | 'host'

export interface PipelineCtx {
  seed: string
  seedType: SeedType
  seedHost: string // host part of the seed (domain/ip/host); for a URL, its hostname
  results: PipelineResult[] // everything produced by earlier stages
}

export interface PipelineStage {
  tool: ToolId
  /** What this stage consumes, for the UI. */
  consumes: string
  select(ctx: PipelineCtx): string[]
}

export interface PipelineDef {
  id: string
  label: string
  stages: PipelineStage[]
}

const WEB_PORTS = new Set([80, 443, 3000, 8000, 8080, 8443, 8888])
const uniq = (xs: string[]) => [...new Set(xs.filter(Boolean))]

export function classifySeed(input: string): { type: SeedType; host: string } | null {
  const t = input.trim()
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(t)) return { type: 'cidr', host: t }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) {
    try { const u = new URL(t); return { type: 'url', host: u.hostname } } catch { return null }
  }
  const host = t.split('/')[0].replace(/:\d+$/, '')
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return { type: 'ip', host }
  if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(host)) return { type: 'domain', host }
  if (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i.test(host)) return { type: 'host', host }
  return null
}

// Result pickers over the accumulated results.
const hostsFound = (ctx: PipelineCtx) => ctx.results.filter((r) => r.kind === 'host').map((r) => r.host)
const subsFound = (ctx: PipelineCtx) => ctx.results.filter((r) => r.kind === 'subdomain').map((r) => r.value)
const webEndpoints = (ctx: PipelineCtx) =>
  ctx.results.filter((r) => r.kind === 'url' && /^https?:\/\//i.test(r.value)).map((r) => r.value)
const openWebHostPorts = (ctx: PipelineCtx) =>
  ctx.results.filter((r) => r.kind === 'port' && r.port != null && WEB_PORTS.has(r.port)).map((r) => `${r.host}:${r.port}`)

export const RECON_PIPELINE: PipelineDef = {
  id: 'recon',
  label: 'Recon → scan',
  stages: [
    // 0 — passive subdomains (only makes sense for a domain seed)
    { tool: 'subfinder', consumes: 'the seed domain', select: (c) => (c.seedType === 'domain' ? [c.seedHost] : []) },
    // 1 — resolve the seed domain and every discovered subdomain to IPs
    { tool: 'dnsx', consumes: 'seed + discovered subdomains', select: (c) => (c.seedType === 'domain' ? uniq([c.seedHost, ...subsFound(c)]) : []) },
    // 2 — fast port discovery on the seed host (if an IP/host) and every resolved IP
    { tool: 'naabu', consumes: 'seed host + resolved IPs', select: (c) => uniq([...(c.seedType === 'ip' || c.seedType === 'host' ? [c.seedHost] : []), ...hostsFound(c)]) },
    // 3 — service/version on the same hosts
    { tool: 'nmap', consumes: 'seed host + resolved IPs', select: (c) => uniq([...(c.seedType === 'ip' || c.seedType === 'host' ? [c.seedHost] : []), ...hostsFound(c)]) },
    // 4 — probe for live web: the seed, resolved IPs/subs, and any open web port found
    { tool: 'httpx', consumes: 'hosts + open web ports', select: (c) => uniq([c.seed, ...hostsFound(c), ...subsFound(c), ...openWebHostPorts(c)]) },
    // 5..6 — hand every live web endpoint to the web scanners
    { tool: 'nuclei', consumes: 'live web endpoints', select: webEndpoints },
    { tool: 'gobuster', consumes: 'live web endpoints', select: webEndpoints },
  ],
}

export const PIPELINES: Record<string, PipelineDef> = { recon: RECON_PIPELINE }

/** Targets for one stage, given the seed and all results so far. Pure; deduped; never empty strings. */
export function deriveStageTargets(def: PipelineDef, stageIndex: number, ctx: PipelineCtx): string[] {
  const stage = def.stages[stageIndex]
  if (!stage) return []
  return uniq(stage.select(ctx))
}

export function makeCtx(seed: string, results: PipelineResult[]): PipelineCtx | null {
  const c = classifySeed(seed)
  if (!c) return null
  return { seed, seedType: c.type, seedHost: c.host, results }
}

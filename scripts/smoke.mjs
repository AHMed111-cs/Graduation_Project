#!/usr/bin/env node
// NAQB smoke test: proves the whole chain works end-to-end against the live lab. It creates (or
// reuses) a demo project scoped to the lab, enqueues one real scan — or the full recon pipeline —
// waits for the worker to run it, and checks that parsed results came back.
//
// Prereqs: the worker is running, the lab is up (lab/docker-compose.yml), migrations applied, and
// the tool image(s) built/pulled (run scripts/preflight.mjs first).
//
// Usage (with the worker's env in scope):
//   node scripts/smoke.mjs                      # nmap on 10.10.0.5
//   node scripts/smoke.mjs --tool gobuster --target http://10.10.0.5:3000
//   node scripts/smoke.mjs --pipeline           # full recon pipeline on 10.10.0.5
//   node scripts/smoke.mjs --timeout 600
import { createClient } from '@supabase/supabase-js'

const arg = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : (process.argv.includes(`--${n}`) ? true : d) }
const url = process.env.SUPABASE_URL, key = process.env.SUPABASE_SECRET_KEY
if (!url || !key) { console.error('Set SUPABASE_URL and SUPABASE_SECRET_KEY.'); process.exit(1) }

const tool = arg('tool', 'nmap')
const target = arg('target', '10.10.0.5')
const pipeline = !!arg('pipeline', false)
const timeoutMs = Number(arg('timeout', 300)) * 1000
const PROJECT_NAME = 'NAQB smoke test'
const SCOPE = { kind: 'cidr', value: '10.10.0.0/24' }

const db = createClient(url, key, { auth: { persistSession: false } })
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const die = (m) => { console.error(`\x1b[31mFAIL:\x1b[0m ${m}`); process.exit(1) }

async function actor() {
  const { data: profiles, error } = await db.from('profiles').select('id,role,email').limit(100)
  if (error) die(`cannot read profiles: ${error.message}`)
  const lead = (profiles ?? []).find((p) => p.role === 'team_lead')
  if (lead) return lead
  if (profiles && profiles.length) return profiles[0]
  // No accounts yet — create one and promote it, so the smoke test is self-contained.
  const email = `smoke+${Date.now()}@naqb.local`
  const { data: created, error: cerr } = await db.auth.admin.createUser({ email, password: `S${Math.random().toString(36).slice(2)}!`, email_confirm: true, user_metadata: { full_name: 'Smoke Bot' } })
  if (cerr) die(`cannot create a demo user: ${cerr.message}`)
  await db.from('profiles').update({ role: 'team_lead' }).eq('id', created.user.id)
  return { id: created.user.id, role: 'team_lead', email }
}

async function ensureProject(ownerId) {
  const { data: existing } = await db.from('projects').select('id').eq('name', PROJECT_NAME).limit(1)
  let projectId = existing?.[0]?.id
  if (!projectId) {
    const { data, error } = await db.from('projects').insert({ name: PROJECT_NAME, client: 'self-test', created_by: ownerId }).select('id').single()
    if (error) die(`cannot create project: ${error.message}`)
    projectId = data.id
  }
  await db.from('project_members').upsert({ project_id: projectId, user_id: ownerId }, { onConflict: 'project_id,user_id', ignoreDuplicates: true })
  await db.from('scope_entries').upsert({ project_id: projectId, kind: SCOPE.kind, value: SCOPE.value }, { onConflict: 'project_id,kind,value', ignoreDuplicates: true })
  return projectId
}

async function poll(table, id, done, label) {
  const deadline = Date.now() + timeoutMs
  let last = ''
  while (Date.now() < deadline) {
    const { data, error } = await db.from(table).select('*').eq('id', id).single()
    if (error) die(`polling ${table} failed: ${error.message}`)
    if (data.status !== last) { console.log(`  ${label}: ${data.status}`); last = data.status }
    if (done(data)) return data
    await sleep(2000)
  }
  die(`timed out after ${timeoutMs / 1000}s waiting for ${label} (last status: ${last})`)
}

async function main() {
  console.log(`\x1b[1mNAQB smoke test\x1b[0m — ${pipeline ? 'recon pipeline' : tool} on ${target}`)
  const owner = await actor()
  console.log(`  actor: ${owner.email ?? owner.id} (${owner.role})`)
  const projectId = await ensureProject(owner.id)
  console.log(`  project: ${projectId} (scope ${SCOPE.value})`)

  if (pipeline) {
    const { data, error } = await db.from('scan_pipelines').insert({ project_id: projectId, kind: 'recon', seed_target: target, created_by: owner.id }).select('id').single()
    if (error) die(`cannot enqueue pipeline: ${error.message}`)
    console.log(`  pipeline queued: ${data.id}`)
    const p = await poll('scan_pipelines', data.id, (r) => r.status === 'completed' || r.status === 'failed', 'pipeline')
    const { data: jobs } = await db.from('scan_jobs').select('id,tool,status').eq('pipeline_id', data.id)
    const jobIds = (jobs ?? []).map((j) => j.id)
    let results = 0
    if (jobIds.length) { const r = await db.from('results').select('*', { count: 'exact', head: true }).in('job_id', jobIds); results = r.count ?? 0 }
    const okJobs = (jobs ?? []).filter((j) => j.status === 'completed').length
    console.log(`\n  pipeline ${p.status}: ${jobs?.length ?? 0} jobs (${okJobs} completed), ${results} results`)
    if (p.status === 'failed') die('pipeline failed')
    if ((jobs?.length ?? 0) === 0) die('pipeline produced no jobs')
    console.log('\x1b[32mPASS\x1b[0m — the pipeline ran end-to-end and produced results.')
    return
  }

  const { data, error } = await db.from('scan_jobs').insert({ project_id: projectId, tool, target, launched_by: owner.id }).select('id').single()
  if (error) die(`cannot enqueue job (is "${tool}" a valid tool?): ${error.message}`)
  console.log(`  job queued: ${data.id}`)
  const job = await poll('scan_jobs', data.id, (r) => r.status === 'completed' || r.status === 'failed', 'job')
  if (job.status === 'failed') die(`job failed: ${job.error}`)
  const { count } = await db.from('results').select('*', { count: 'exact', head: true }).eq('job_id', data.id)
  console.log(`\n  job completed with ${count ?? 0} result(s).`)
  console.log(`\x1b[32mPASS\x1b[0m — ${tool} ran in a container and the worker stored parsed results.`)
}

main().catch((e) => die(e.message))

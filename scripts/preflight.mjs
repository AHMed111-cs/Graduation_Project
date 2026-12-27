#!/usr/bin/env node
// NAQB preflight: checks that a first run has everything it needs BEFORE you start the worker —
// env vars, Docker + the lab network, every tool image, the wordlists, and that the database is
// reachable with the migrations applied. Read-only; it changes nothing.
//
// Usage (with the worker's env in scope):  node scripts/preflight.mjs
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createClient } from '@supabase/supabase-js'
import { TOOLS, TOOL_IDS } from '../packages/shared/dist/index.js'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
let fails = 0, warns = 0
const ok = (m) => console.log(`  \x1b[32m✓\x1b[0m ${m}`)
const bad = (m) => { console.log(`  \x1b[31m✗\x1b[0m ${m}`); fails++ }
const warn = (m) => { console.log(`  \x1b[33m!\x1b[0m ${m}`); warns++ }
const head = (m) => console.log(`\n\x1b[1m${m}\x1b[0m`)

function docker(args) {
  try { return { ok: true, out: execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }) } }
  catch (e) { return { ok: false, out: (e.stderr || e.stdout || e.message || '').toString() } }
}

const labNet = process.env.NAQB_LAB_NETWORK ?? 'naqb-lab'
const inetNet = process.env.NAQB_INTERNET_NETWORK ?? 'bridge'
const wordlistDir = process.env.NAQB_WORDLIST_DIR || join(ROOT, 'infra', 'wordlists')

head('1. Environment')
const url = process.env.SUPABASE_URL
const key = process.env.SUPABASE_SECRET_KEY
url ? ok('SUPABASE_URL set') : bad('SUPABASE_URL is not set')
key ? ok('SUPABASE_SECRET_KEY set') : bad('SUPABASE_SECRET_KEY is not set')

head('2. Docker & networks')
const dv = docker(['version', '--format', '{{.Server.Version}}'])
if (dv.ok) ok(`Docker daemon reachable (server ${dv.out.trim()})`)
else bad('Docker daemon not reachable — is Docker Desktop running?')
if (dv.ok) {
  for (const [n, label] of [[labNet, 'lab (internal) network'], [inetNet, 'internet network for passive tools']]) {
    const r = docker(['network', 'inspect', n])
    if (r.ok) ok(`network "${n}" exists (${label})`)
    else if (n === labNet) bad(`network "${n}" missing — create an internal bridge: docker network create --internal ${n}`)
    else warn(`network "${n}" missing (${label})`)
  }
}

head('3. Tool images')
if (dv.ok) {
  const images = [...new Set(TOOL_IDS.map((id) => TOOLS[id].image).filter(Boolean))]
  let missing = 0
  for (const img of images) {
    const r = docker(['image', 'inspect', img])
    if (r.ok) ok(img)
    else { const custom = img.startsWith('naqb/'); (custom ? warn : bad)(`${img} not present — ${custom ? 'build it (see docker/ and README)' : 'docker pull ' + img}`); missing++ }
  }
  if (missing === 0) ok(`all ${images.length} tool images present`)
} else warn('skipped (Docker not reachable)')

head('4. Wordlists')
for (const f of ['common.txt', 'snmp-communities.txt', 'users.txt', 'passwords.txt']) {
  existsSync(join(wordlistDir, f)) ? ok(`${f}`) : warn(`${f} missing in ${wordlistDir} (needed by gobuster/ffuf/snmp/hydra)`)
}

head('5. Database')
if (url && key) {
  const db = createClient(url, key, { auth: { persistSession: false } })
  try {
    const base = await db.from('profiles').select('id', { count: 'exact', head: true })
    if (base.error) throw base.error
    ok('connected; core schema present')
    for (const t of ['findings', 'scan_pipelines', 'finding_evidence']) {
      const r = await db.from(t).select('*', { count: 'exact', head: true })
      r.error ? bad(`table "${t}" not found — run the migrations (supabase db push)`) : ok(`table "${t}" present`)
    }
  } catch (e) { bad(`cannot query database: ${e.message}`) }
} else warn('skipped (env not set)')

console.log(`\n${fails === 0 ? '\x1b[32mPreflight passed' : '\x1b[31mPreflight found ' + fails + ' problem(s)'}\x1b[0m${warns ? ` (${warns} warning(s))` : ''}.`)
process.exit(fails === 0 ? 0 : 1)

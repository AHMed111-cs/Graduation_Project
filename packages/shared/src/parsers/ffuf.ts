import { ParseError, type ParsedResult } from '../types.js'
import { parseJson } from './util.js'

/**
 * ffuf (-of json -o -): { results: [ { input:{FUZZ:"admin"}, status, length, words, lines,
 * url, host, redirectlocation, 'content-type' } ], config, time }.
 * A discovered path/endpoint is an observation (directory or url), never a finding.
 */
export function parseFfuf(output: string, target: string): ParsedResult[] {
  const doc = parseJson(output, 'ffuf')
  if (!doc || !Array.isArray(doc.results)) throw new ParseError('ffuf: output has no "results" array')
  let host = target
  try { host = new URL(target.includes('://') ? target : 'http://' + target).hostname } catch { /* keep */ }
  return doc.results.map((r: any) => {
    const url = String(r.url ?? '')
    let path = url
    let port: number | undefined
    try { const u = new URL(url); path = u.pathname + u.search; if (u.port) port = Number(u.port) } catch { /* keep raw */ }
    const word = r.input && typeof r.input === 'object' ? Object.values(r.input)[0] : undefined
    const isDir = typeof path === 'string' && path.endsWith('/')
    const kind: ParsedResult['kind'] = isDir ? 'directory' : 'url'
    return {
      kind, host, port, value: path || url,
      title: `${r.status ?? '?'} ${path || url} [${r.length ?? '?'}b]`,
      data: { status: r.status ?? null, length: r.length ?? null, words: r.words ?? null, lines: r.lines ?? null, word: word ?? null, redirect: r.redirectlocation || null, url },
    }
  })
}

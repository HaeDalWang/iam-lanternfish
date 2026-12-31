#!/usr/bin/env node
// 공개된 AWS 권한 상승 경로(tools/pathfinding/paths.json)를 이 도구가 얼마나 찾는지 센다: npm run coverage
// 경로마다 필요한 권한만 가진 사용자가 있는 가상 계정(demo/acme.mjs의 acme-paths)으로 돌린다. 네트워크를 쓰지 않는다.
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { paths } from '../demo/acme.mjs'
import { run } from '../demo/run.mjs'

/** 경로 ID마다 관리자가 되는 길로 나왔는가: 'yes' | 'cond'(조건이 맞을 때만) | 'no'. hops는 그 주체에서 바로 이어지는 연결이다. */
export function coverage(profile = 'acme-paths') {
  const out = mkdtempSync(join(tmpdir(), 'iam-lanternfish-paths-'))
  const map = JSON.parse(readFileSync(join(run(out, {}, profile).dir, 'map.json'), 'utf8'))
  rmSync(out, { recursive: true })
  return paths.map(({ id }) => {
    const p = map.principals.find((x) => x.name === id)
    const isSure = ['raise', 'escalate'].some((w) => p.powers.includes(w)) || p.path?.every((h) => !h.conditional)
    return { id, how: isSure ? 'yes' : p.path || p.powers.includes('admin-cond') ? 'cond' : 'no', findings: map.findings.filter((f) => f.principal === p.arn).map((f) => f.rule), hops: map.hops.filter((h) => h.from === p.arn) }
  })
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const all = coverage()
  const ids = (how) => all.filter((r) => r.how === how).map((r) => r.id)
  const [yes, cond, no] = ['yes', 'cond', 'no'].map(ids)
  console.log(`Found ${yes.length + cond.length} of ${all.length} published paths to admin\n
  Without conditions (${yes.length}): ${yes.join(', ')}\n
  Only when conditions match (${cond.length}): ${cond.join(', ')}\n
  Missed (${no.length}): ${no.join(', ') || '-'}`)
  if (no.length) process.exitCode = 1
}

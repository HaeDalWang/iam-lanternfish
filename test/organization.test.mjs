// 조직 정책(SCP·RCP). 가상 조직: 루트 → workloads OU → payments OU → acme-team, 루트 → acme-listed(허용 목록), 관리 계정 acme-manager
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fakeAws, run, start } from '../demo/run.mjs'

const ACCOUNTS = { team: '131313131313', listed: '141414141414', manager: '101010101010' }
// 한글과 공백이 든 폴더에서도 돌아야 한다
const temp = () => mkdtempSync(join(tmpdir(), 'lantern 조직 '))
const scan = (env = {}, { out = temp(), org = 'acme-manager', profiles = 'acme-team,acme-listed,acme-manager' } = {}) => run(out, env, profiles, { org })
const read = (findings, account, name, rule) => findings.find((f) => f.principal.endsWith(`::${ACCOUNTS[account]}:role/${name}`) && f.rule === rule)
const ids = (findings) => findings.map((f) => f.id).sort()

const on = scan(), off = scan({}, { org: '' }), offTeam = scan({}, { org: '', profiles: 'acme-team' })
const found = (...args) => read(on.findings, ...args), blocked = (...args) => read(on.blocked, ...args)

test('OU를 거쳐 내려온 Deny가 막은 위험은 사라지지 않고 따로 나온다', () => {
  assert.ok(read(off.findings, 'team', 'reads-secrets', 'power-secrets'))
  assert.ok(!found('team', 'reads-secrets', 'power-secrets'))
  assert.ok(blocked('team', 'reads-secrets', 'power-secrets'))
  for (const rule of ['path-admin', 'power-passrole']) assert.ok(!found('team', 'passes', rule) && blocked('team', 'passes', rule), rule)
})
test('허용 목록 방식의 SCP는 적지 않은 서비스를 막고, 적은 서비스는 막지 않는다', () => {
  assert.ok(!found('listed', 'reads-secrets', 'power-secrets') && blocked('listed', 'reads-secrets', 'power-secrets'))
  assert.ok(found('listed', 'reads-files', 'power-data') && !blocked('listed', 'reads-files', 'power-data'))
  // 관리자였던 Role은 남은 권한만큼만 위험하다
  assert.ok(!found('listed', 'admin', 'power-admin') && blocked('listed', 'admin', 'power-admin') && found('listed', 'admin', 'power-data'))
})
test('요청에 따라 막기도 하는 조건부 SCP는 막았다고 하지 않고, 막힐 수 있다고 적는다', () => {
  assert.equal(found('team', 'reads-tables', 'power-data').mayBeBlocked, true)
  assert.ok(!blocked('team', 'reads-tables', 'power-data'))
  assert.equal(found('listed', 'reads-files', 'power-data').mayBeBlocked, undefined)
})
test('특정 Role만 빼 주는 조건은 그 Role에만 적용한다', () => {
  assert.ok(found('team', 'reads-secrets-exempt', 'power-secrets'))
  assert.equal(found('team', 'reads-secrets-exempt', 'power-secrets').mayBeBlocked, undefined)
})
test('예외를 변수로 적은 조건은 계산하지 않고, 막힐 수 있다고만 적는다', () => {
  assert.equal(found('team', 'reads-logs', 'power-data').mayBeBlocked, true)
})
test('일부만 막힌 위험에는 무엇이 막혔는지 남는다', () => {
  const two = found('team', 'reads-two', 'power-data')
  assert.ok(!two.evidence.ko.includes('S3') && two.partlyBlocked[0].evidence.ko.includes('S3'))
  const admin = found('team', 'function-admin', 'power-escalate')
  assert.ok(!found('team', 'function-admin', 'power-admin') && admin.partlyBlocked.some((f) => f.rule === 'power-admin'))
  assert.equal(found('team', 'reads-messages', 'power-data').partlyBlocked, undefined)
  const parameters = found('team', 'reads-parameters', 'power-secrets')
  assert.deepEqual([parameters.actions, parameters.partlyBlocked[0].actions], [['ssm:GetParameter'], ['ssm:GetParameter', 'ssm:GetParameterHistory']])
})
test('바깥 계정이 들어오는 것을 막을 수 있는 RCP가 있으면 그렇다고 적는다', () => {
  assert.equal(found('team', 'partner', 'trust-external').mayBeBlocked, true)
  assert.equal(found('listed', 'partner', 'trust-external').mayBeBlocked, undefined)
})
test('다른 계정으로 넘어가는 길도 호출하는 쪽의 SCP가 막는다', () => {
  assert.ok(found('listed', 'moves-to-team', 'path-admin'))
  assert.ok(!found('listed', 'moves-denied', 'path-admin') && blocked('listed', 'moves-denied', 'path-admin'))
})
test('RCP가 막은 것도 따로 나오고, 조직 밖만 막는 RCP는 조직 안을 막지 않는다', () => {
  assert.ok(!found('team', 'reads-files', 'power-data') && blocked('team', 'reads-files', 'power-data'))
  assert.equal(found('team', 'reads-messages', 'power-data').mayBeBlocked, undefined)
  const noRcp = scan({ DEMO_NO_RCP: '1' })
  assert.ok(read(noRcp.findings, 'team', 'reads-files', 'power-data'))
  assert.ok(read(noRcp.blocked, 'team', 'reads-secrets', 'power-secrets'))
  assert.ok(read(noRcp.findings, 'listed', 'moves-to-team', 'path-admin'))
})
test('관리 계정과 Service-Linked Role에는 적용하지 않는다', () => {
  for (const [name, rule] of [['reads-secrets', 'power-secrets'], ['reads-files', 'power-data'], ['admin', 'power-admin']]) assert.ok(found('manager', name, rule), name)
  assert.equal(on.organization.accounts[ACCOUNTS.manager], 'manager')
  const map = JSON.parse(readFileSync(join(on.dir, 'map.json')))
  assert.deepEqual(map.principals.find((p) => p.serviceLinked).can.map((c) => `${c.service}:${c.actions}`), ['secretsmanager:GetSecretValue'])
})
test('모두 확인했을 때만 SCP 한계 문구가 빠진다', () => {
  const hasLimit = (r) => r.limits.some((l) => l.ko.includes('SCP'))
  assert.deepEqual([hasLimit(on), hasLimit(off)], [false, true])
  assert.deepEqual(on.organization, { ...on.organization, asked: true, hasRcp: true, accounts: { [ACCOUNTS.team]: 'applied', [ACCOUNTS.listed]: 'applied', [ACCOUNTS.manager]: 'manager' } })
  assert.match(off.stdout, /SCP 확인 못 함/)
})
for (const env of [{ DEMO_DENY: 'describe-organization' }, { DEMO_DENY: 'list-roots' }, { DEMO_DENY: 'describe-policy' }, { DEMO_DENY: 'list-policies-for-target' }, { DEMO_DENY: 'list-parents' }])
  test(`조직 정책을 읽지 못하면 반영하지 않고 그렇다고 알린다: ${env.DEMO_DENY}`, () => {
    const r = scan(env, { profiles: 'acme-team' })
    assert.deepEqual(ids(r.findings), ids(offTeam.findings))
    assert.deepEqual(r.blocked, [])
    assert.ok(r.notRead.some((n) => n.what.ko.includes('SCP') && /not authorized/.test(n.reason.ko)))
    assert.equal(r.organization.accounts[ACCOUNTS.team], 'unknown')
  })
test('관리 계정이 아닌 프로필을 주면 읽지 못했다고 알린다', () => {
  const r = scan({}, { org: 'acme-team' })
  assert.deepEqual(ids(r.findings), ids(off.findings))
  assert.ok(r.notRead.some((n) => n.account === 'acme-team'))
})
test('한 계정의 정책만 못 읽으면 그 계정만 반영하지 않고, 조직 밖으로 보지도 않는다', () => {
  const r = scan({ DEMO_ORG_DENY: ACCOUNTS.listed })
  assert.equal(r.organization.accounts[ACCOUNTS.listed], 'unknown')
  assert.ok(read(r.findings, 'listed', 'admin', 'power-admin'))
  assert.ok(read(r.blocked, 'team', 'reads-secrets', 'power-secrets'))
  // team의 RCP는 조직 밖에서 오는 assume을 막는다. listed는 조직 안이므로 막히지 않는다.
  assert.ok(read(r.findings, 'listed', 'moves-to-team', 'path-admin'))
  // 넘어갈 Role이 있는 계정의 정책을 못 읽어도 그 계정으로 가는 길은 남는다
  const target = scan({ DEMO_ORG_DENY: ACCOUNTS.team })
  assert.ok(read(target.findings, 'listed', 'moves-to-team', 'path-admin'))
  assert.deepEqual(target.notRead.filter((n) => n.what.ko.includes('넘어올 수')), [])
  // 위쪽 OU 하나만 못 읽어도 그 아래 계정은 반영하지 않는다
  assert.equal(scan({ DEMO_ORG_DENY: 'ou-acme-workloads' }).organization.accounts[ACCOUNTS.team], 'unknown')
})
test('SCP를 확인했다 못 했다 하는 사이에 신규나 해소로 잘못 나오지 않는다', () => {
  const out = temp()
  scan({}, { out, org: '' })
  const applied = scan({}, { out })
  assert.deepEqual([applied.changes.added, applied.changes.resolved.map((f) => f.id)], [[], []])
  // 한 계정만 못 읽어도 그 계정으로 가는 경로가 신규로 나오지 않는다
  const part = scan({ DEMO_ORG_DENY: ACCOUNTS.team }, { out })
  assert.deepEqual([part.changes.added, part.changes.resolved], [[], []])
  rmSync(part.dir, { recursive: true })
  // 정말로 없어진 위험은 조직 정책을 못 읽은 점검에서도 해소로 나온다
  const gone = { ...read(off.findings, 'manager', 'admin', 'power-admin'), id: 'key-old|arn:aws:iam::101010101010:user/gone|', rule: 'key-old' }
  writeFileSync(join(applied.dir, 'findings.json'), JSON.stringify({ ...JSON.parse(readFileSync(join(applied.dir, 'findings.json'))), findings: [...applied.findings, gone] }))
  const lost = scan({ DEMO_DENY: 'list-roots' }, { out })
  assert.deepEqual([lost.changes.added, lost.changes.resolved.map((f) => f.id)], [[], [gone.id]])
})
test('--org-profile 없이 이름만 잘못 적으면 그렇다고 알린다', () => {
  const { status, stdout } = start(['--profiles', 'acme-manager', '--regions', 'ap-northeast-2', '--out', temp(), '--org-profile', 'typo'], fakeAws())
  assert.equal(status, 0)
  assert.match(stdout, /못 읽음: typo/)
})

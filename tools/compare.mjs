#!/usr/bin/env node
// 이 도구의 권한 계산을 AWS 정책 시뮬레이터와 비교한다. AWS에는 읽기 명령(sts get-caller-identity, iam simulate-principal-policy)만 보낸다.
// 결과에는 건수와 가린 ARN만 남긴다. 계정 번호, 사용자·Role 이름, 리소스 이름, AWS가 준 오류 문장은 찍지 않는다.
import { execFile } from 'node:child_process'
import { readFileSync, readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs, promisify } from 'node:util'
import { iamActionsForService, iamServiceKeys } from '@actsecurity/iam-data'
import { getCollectClient, loadCollectConfigs } from '@actsecurity/iam-lens'
import { details, fields, list, permissions } from '../permissions.mjs'

const HELP = `Compare this tool's permission results with the AWS Policy Simulator.

  1. node iam-lanternfish.mjs --profiles NAME
  2. npm run compare -- --profile NAME [--cases 500] [--seed 1] [--out out]

Needs iam:SimulatePrincipalPolicy. Prints counts and masked ARNs only.`
const { values: opt } = parseArgs({ options: {
  profile: { type: 'string', default: 'default' }, out: { type: 'string', default: 'out' },
  cases: { type: 'string', default: '500' }, seed: { type: 'string', default: '1' }, help: { type: 'boolean', short: 'h', default: false },
} })
if (opt.help) { console.log(HELP); process.exit(0) }
const stop = (message) => { console.error(message); process.exit(1) }
// 저장된 파일을 읽다가 난 오류에는 계정 번호와 Role 이름이 든 경로가 있다. 오류 이름만 알린다.
process.on('uncaughtException', (e) => stop(`Could not read the saved result (${e.code ?? e.name}). Run iam-lanternfish again.`))
const wanted = Number(opt.cases)
if (!Number.isInteger(wanted) || wanted < 1) stop('--cases must be a positive whole number.')
if (!Number.isInteger(Number(opt.seed))) stop('--seed must be a whole number.')

const run = promisify(execFile)
/** 오류 문장에는 ARN이 들어 있으므로 오류 이름만 남긴다 */
const aws = (...args) => run('aws', [...args, '--profile', opt.profile, '--region', 'us-east-1', '--output', 'json'], { maxBuffer: 2 ** 28, env: { ...process.env, AWS_RETRY_MODE: 'adaptive', AWS_MAX_ATTEMPTS: '12' } }) // 시뮬레이터는 호출 제한이 낮아 기본 재시도로는 절반이 버려진다
  .then((r) => { try { return JSON.parse(r.stdout) } catch { throw new Error('UnreadableAnswer') } }, (e) => { throw new Error(e.code === 'ENOENT' ? 'NoAwsCli' : String(e.stderr).match(/An error occurred \((\w+)\)/)?.[1] ?? 'Failed') })

const root = resolve(opt.out)
let runs = []
try { runs = readdirSync(root).sort().filter((d) => /^\d{4}-/.test(d)) } catch { /* 아래에서 알린다 */ }
const { Account: account } = await aws('sts', 'get-caller-identity').catch((e) => stop(`Could not sign in with this profile: ${e.message}`))
const open = (d) => { try { return JSON.parse(readFileSync(join(root, d, 'map.json'), 'utf8')) } catch { return null } }
let map
const latest = runs.findLast((d) => { map = open(d); return map?.accounts.some((a) => a.id === account) })
if (!latest) stop(`No result for this account in ${opt.out}. Run iam-lanternfish with the same profile first.`)
process.chdir(join(root, latest)) // 저장된 IAM 데이터의 경로가 결과 폴더 기준이다
const client = await getCollectClient(await loadCollectConfigs(['iam-collect.json']), 'aws')

// 같은 --seed면 같은 것을 비교한다
let state = Number(opt.seed) >>> 0
function random(n) {
  state = (state + 0x6d2b79f5) >>> 0
  let t = Math.imul(state ^ (state >>> 15), state | 1)
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
  return ((t ^ (t >>> 14)) >>> 0) % n
}
const pick = (from) => from[random(from.length)]

const unread = new Set(map.findings.filter((f) => f.rule === 'policy-unread').map((f) => f.principal))
const people = map.principals.filter((p) => p.account === account && p.type !== 'root' && !p.serviceLinked && !unread.has(p.arn))
if (!people.length) stop('This account has no user or Role to compare.')
// 저장된 데이터가 빠져 있으면 모두 '못 함'으로 계산되어 AWS와 같아 보인다
const stored = new Set((await client.allAccounts()).includes(account) ? await client.getAllPrincipalsInAccount(account) : [])
if (people.some((p) => !stored.has(p.arn))) stop('The saved IAM data is incomplete. Run iam-lanternfish again.')
// KMS 키와 Role은 그쪽 정책(키 정책, 신뢰 정책)도 허용해야 쓸 수 있는데 시뮬레이터는 Role의 리소스 정책을 보지 않는다
const needsOther = (action) => /^(kms:|sts:(AssumeRole|AssumeRoot|SetContext|TagSession|SetSourceIdentity))/.test(action)
const actions = []
for (const s of await iamServiceKeys()) for (const n of await iamActionsForService(s)) if (!needsOther(`${s}:${n}`)) actions.push(`${s}:${n}`)

const NAME = 'lanternfish-check'
const partition = people[0].arn.split(':')[1]
const fill = (template) => template.replace(/\$\{([^}]*)\}/g, (_, k) => ({ Partition: partition, Account: account, Region: 'us-east-1' })[k] ?? NAME)
/** 정책에 적힌 대상에서 실제 있을 법한 ARN 하나를 만든다 */
const concrete = (pattern) => fields(pattern).map((f, i) => (f === '*' ? { 1: partition, 3: 'us-east-1', 4: account }[i] : null) ?? f.replaceAll('*', NAME).replaceAll('?', 'x')).join(':')

/** 이 도구의 답: 'yes' | 'no' | 'conditional' */
function ours(p, action, resource) {
  const conditions = resource === '*' ? (p.anywhere.has(action) ? [undefined] : p.maybe.has(action) ? [p.maybe.get(action)] : p.allows(action)?.filter(Boolean)) : p.allows(action, resource)
  return !conditions?.length ? 'no' : conditions.every(Boolean) ? 'conditional' : 'yes'
}
const known = new Map()
const permsOf = async (arn) => known.get(arn) ?? known.set(arn, await permissions(client, arn).then((p) => ({ ...p, granted: actions.filter((a) => p.allows(a)) }))).get(arn)
const cases = new Map()
for (let tries = 0; cases.size < wanted && tries < wanted * 20; tries++) {
  const { arn } = pick(people)
  const p = await permsOf(arn)
  // 아무 작업이나 고르면 거의 다 '못 함'이다. 절반은 정책에 있는 작업에서 고른다.
  const action = pick(p.granted.length && random(2) ? p.granted : actions)
  const { templates = [] } = (await details(action)) ?? {}
  const written = [...p.scopes(action).flatMap((c) => c.resources), ...p.denies.filter((s) => list(s.Action).includes(action)).flatMap((s) => list(s.Resource ?? s.NotResource))]
    .filter((r) => !/^\*+$/.test(r) && !r.includes('${'))
  const type = templates.length ? pick(templates) : '*'
  const resource = type === '*' ? '*' : written.length && random(2) ? concrete(pick(written)) : fill(type)
  cases.set(`${arn}|${action}|${resource}`, { order: tries, arn, action, resource, type, answer: ours(p, action, resource) })
}

const count = { compared: 0, same: 0, saidNoButAllowed: 0, saidYesButDenied: 0 }
const notCompared = {}
const skip = (reason) => { notCompared[reason] = (notCompared[reason] ?? 0) + 1 }
// 이름 대신 번호. 고른 순서대로 매겨서 다시 돌려도 같다.
const number = new Map([...new Set([...cases.values()].map((c) => c.arn))].map((arn, i) => [arn, i + 1]))
const mask = (arn) => `arn:${partition}:iam::************:${arn.includes(':user/') ? 'user' : 'role'}/#${number.get(arn)}`
const differences = []
async function check({ order, arn, action, resource, type, answer }) {
  if (answer === 'conditional') return skip('conditional')
  const [r] = (await aws('iam', 'simulate-principal-policy', '--policy-source-arn', arn, '--action-names', action, '--resource-arns', resource)).EvaluationResults
  const allowed = r.EvalDecision === 'allowed'
  if (r.OrganizationsDecisionDetail?.AllowedByOrganizations === false) return skip('blockedByScp')
  // 시뮬레이터가 조건 값을 몰라서 거부했을 수 있다. 같다고 세지 않는다.
  if (!allowed && answer === 'no' && [r, ...list(r.ResourceSpecificResults)].some((x) => list(x.MissingContextValues).length)) return skip('unresolvedCondition')
  count.compared++
  if (allowed === (answer === 'yes')) { count.same++; return }
  const kind = allowed ? 'saidNoButAllowed' : 'saidYesButDenied'
  count[kind]++
  differences.push({ order, kind, principal: mask(arn), action, resourceType: type })
}
const queue = [...cases.values()].reverse()
await Promise.all(Array.from({ length: 8 }, async () => { for (let c; (c = queue.pop());) await check(c).catch((e) => skip(e.message)) }))
console.log(JSON.stringify({ resultFrom: map.generatedAt, seed: Number(opt.seed), cases: cases.size, ...count, notCompared,
  differences: differences.sort((a, b) => a.order - b.order).map(({ order, ...d }) => d) }, null, 1))
if (!count.compared) stop('Nothing could be compared. See notCompared.')

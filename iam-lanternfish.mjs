#!/usr/bin/env node
// 여러 AWS 계정의 IAM을 읽어 사람용 map.html, 에이전트용 findings.json·map.json을 만든다.
// AWS 호출은 aws CLI의 읽기 명령뿐이다. 환경변수 값이 응답에 담기는 API(lambda list-functions,
// ecs describe-task-definition)는 부르지 않는다.
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs, promisify } from 'node:util'
import { CONFIG, DATA, SECRETS, blast, files, reads, readsText, takes } from './exposure.mjs'
import { commandsFor } from './commands.mjs'
import { ANY_NAME, ESCALATE, conditionOf, coversAll, details, fields, list, overlap, permissions } from './permissions.mjs'
import { openStore, saveAccount } from './store.mjs'
import { LANGS, TEXT, asIs, joined, say } from './text.mjs'
import { irsaOf, openTrust } from './trust.mjs'
import { getCollectClient, loadCollectConfigs, whoCan } from '@actsecurity/iam-lens'

const OPTIONS = {
  profiles: { type: 'string', default: 'default' },
  regions: { type: 'string', default: 'ap-northeast-2,us-east-1' },
  out: { type: 'string', default: 'out' },
  lang: { type: 'string', default: 'ko' },
  help: { type: 'boolean', short: 'h', default: false },
}
// 옵션을 읽다가 난 오류도 고른 언어로 알려야 해서 먼저 찾아 둔다
const asked = [...process.argv.join(' ').matchAll(/--lang[= ](\w+)/g)].at(-1)?.[1]
const lang = LANGS.includes(asked) ? asked : OPTIONS.lang.default
function stop(message) {
  console.error(message[lang])
  process.exit(1)
}
const seeHelp = (message) => joined([message, say('cli.see-help')], ' ')
function options() {
  try {
    return parseArgs({ options: OPTIONS }).values
  } catch (e) {
    const name = e.message.match(/'([^' ]+)/)?.[1] ?? ''
    const what = { ERR_PARSE_ARGS_UNKNOWN_OPTION: 'unknown-option', ERR_PARSE_ARGS_UNEXPECTED_POSITIONAL: 'positional' }[e.code] ?? 'bad-value'
    stop(seeHelp(say(`cli.${what}`, { name })))
  }
}
const opt = options()
if (opt.help) { console.log(say('cli.help', Object.fromEntries(Object.entries(OPTIONS).map(([k, o]) => [k, o.default])))[lang]); process.exit(0) }
if (!LANGS.includes(opt.lang)) stop(seeHelp(say('cli.bad-value', { name: `--lang ${opt.lang}` })))
const names = (text) => text.split(',').map((s) => s.trim()).filter(Boolean)
const run = promisify(execFile)
const day = 864e5
const NO_CLI = say('cli.no-aws', { url: 'https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html' })
/** 두 언어 문구를 담은 오류 */
const told = (text) => Object.assign(new Error(text.ko), { text })
const aws = async (profile, region, ...args) => {
  const { stdout } = await run('aws', [...args, '--profile', profile, '--region', region, '--output', 'json'], { maxBuffer: 2 ** 30 }).catch((e) => {
    if (e.code === 'ENOENT') throw told(NO_CLI)
    if (/SSO session|SSO Token|token from sso/i.test(e.stderr)) throw told(say('cli.sso-expired', { profile: /^[\w.@-]+$/.test(profile) ? profile : `'${profile}'` }))
    if (/ExpiredToken/.test(e.stderr)) throw told(say('cli.key-expired', { profile }))
    throw e
  })
  return JSON.parse(stdout || 'null')
}
// 오류 출력 없이 죽으면 e.message에 명령 전체가 들어 있다. 액세스 키 ID가 낄 수 있어 쓰지 않는다.
const why = (e) => e.text ?? asIs(String(e.stderr?.trim() || (e.cmd ? `aws: ${e.signal ?? e.code}` : e.message)).trim().split('\n').at(-1).slice(0, 200))

// ---------- 1. 읽기 ----------
const regions = names(opt.regions)
const profiles = names(opt.profiles)
if (!profiles.length || !regions.length) stop(seeHelp(say('cli.empty-list')))
const notRead = []
const compute = []
const accounts = []
const keysOf = new Map() // 계정/사용자 이름 → 액세스 키. 못 읽었으면 없다.
const rootKeys = [] // 액세스 키가 있는 루트 사용자의 ARN
const callers = new Map() // 계정 → 이 도구가 쓴 프로필과 그 프로필의 사용자·Role 이름
const assumed = {} // 역할 ARN → 최근 7일 { service, other, who }
const CAP = 2000
const lost = {} // 계정 → 읽지 못한 것(EC2, Lambda, ECS, assume). 여기서 이어지는 길은 '불가'가 아니라 '모름'이다
const unread = new Map() // 정책 내용을 못 읽은 사용자·Role → 정책 이름
const outRoot = resolve(opt.out)
const dir = join(outRoot, new Date().toISOString().slice(0, 19).replaceAll(':', ''))
mkdirSync(dir, { recursive: true, mode: 0o700 })
// iam-collect는 저장할 때만 경로를 소문자로 바꾼다. 경로에 대문자가 있으면 리눅스에서 계정 목록이 비므로 소문자 상대 경로를 쓴다.
process.chdir(dir)
const storage = { type: 'file', path: 'iam-data' }
const store = openStore(storage)
// 설치 폴더는 읽기 전용일 수 있고 업데이트하면 지워지므로 사용자 캐시 폴더에 둔다
const cacheRoot = process.env.XDG_CACHE_HOME || { darwin: join(homedir(), 'Library', 'Caches'), win32: process.env.LOCALAPPDATA }[process.platform] || join(homedir(), '.cache')
const cache = join(cacheRoot, 'iam-lanternfish')
mkdirSync(cache, { recursive: true })

/** AWS 관리형 정책의 한 버전은 내용이 바뀌지 않으므로 받아 두고 계속 쓴다 */
async function managedPolicy(profile, p) {
  const file = join(cache, `${p.Arn.split(':policy/')[1].replaceAll('/', '_')}.${p.DefaultVersionId}.json`)
  if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'))
  const doc = (await aws(profile, regions[0], 'iam', 'get-policy-version', '--policy-arn', p.Arn, '--version-id', p.DefaultVersionId)).PolicyVersion.Document
  // 두 번 동시에 돌려도 쓰다 만 파일을 읽지 않게, 다 쓴 뒤에 제자리로 옮긴다
  const part = `${file}.${process.pid}`
  writeFileSync(part, JSON.stringify(doc))
  renameSync(part, file)
  return doc
}

/** AWS Config가 이 리소스 유형을 기록하는가. 기록 방식은 모든 유형, 고른 유형만, 일부 제외 셋이다. */
function records(group, type) {
  const strategy = group?.recordingStrategy?.useOnly
  if (strategy === 'EXCLUSION_BY_RESOURCE_TYPES') return !list(group.exclusionByResourceTypes?.resourceTypes).includes(type)
  if (strategy === 'INCLUSION_BY_RESOURCE_TYPES' || !group?.allSupported) return list(group?.resourceTypes).includes(type)
  return true
}

/** 여덟 개씩 동시에 한다 */
const each = (items, work) => {
  const queue = [...items]
  return Promise.all(Array.from({ length: 8 }, async () => { while (queue.length) await work(queue.pop()) }))
}

/**
 * 사용자마다 액세스 키를 읽는다: 사용자 이름 → [{ id, active, created, lastUsed }]. 못 읽은 사용자는 빠진다.
 * 비활성 키의 마지막 사용은 묻지 않는다. lastUsed가 null이면 쓴 기록이 없는 것이고, undefined면 모르는 것이다.
 */
async function accessKeys(profile, users, miss) {
  const iam = (...args) => aws(profile, regions[0], 'iam', ...args)
  const keys = new Map(), failed = {}
  // 한 사용자만 막아 둔 정책도 있으므로 권한이 없다고 나와도 나머지를 계속 묻는다. 읽는 사이에 지워진 것은 실패가 아니다.
  const ask = async (what, user, call) => {
    try { return await call() } catch (e) { if (!/NoSuchEntity/.test(e.stderr)) { failed[what] ??= { users: new Set(), reason: why(e) }; failed[what].users.add(user) } }
  }
  await each(users, async (user) => {
    const all = await ask('keys', user, () => iam('list-access-keys', '--user-name', user, '--query', 'AccessKeyMetadata[].{id:AccessKeyId,status:Status,created:CreateDate}'))
    if (!all) return
    const made = []
    for (const k of all) {
      const isActive = k.status === 'Active'
      const used = isActive ? await ask('key-use', user, () => iam('get-access-key-last-used', '--access-key-id', k.id, '--query', 'AccessKeyLastUsed')) : undefined
      made.push({ id: k.id, active: isActive, created: k.created, lastUsed: used && (used.LastUsedDate ?? null) })
    }
    keys.set(user, made)
  })
  for (const [what, { users, reason }] of Object.entries(failed)) miss(say(`miss.${what}`, { n: users.size }), reason, what)
  return keys
}

/** 한 리전의 EKS Pod Identity 연결 전부. 목록 API는 Role을 주지 않아서 하나씩 물어야 한다. */
async function podIdentities(profile, region) {
  const eks = (...args) => aws(profile, region, 'eks', ...args)
  const { clusters } = await eks('list-clusters')
  const queue = (await Promise.all(clusters.map((cluster) =>
    eks('list-pod-identity-associations', '--cluster-name', cluster, '--query', 'associations[].associationId').then((ids) => list(ids).map((id) => ({ cluster, id })))))).flat()
  const found = []
  await each(queue, async (q) => found.push({ cluster: q.cluster, ...await eks('describe-pod-identity-association', '--cluster-name', q.cluster, '--association-id', q.id,
    '--query', 'association.{ns:namespace,sa:serviceAccount,role:roleArn,target:targetRoleArn}') }))
  return found
}

async function readAccount(signed) {
  const { profile, id, me } = signed
  const miss = (what, reason, ...parts) => { notRead.push({ account: id, what: typeof what === 'string' ? asIs(what) : what, reason }); for (const part of parts) (lost[id] ??= new Set()).add(part) }
  const alias = await aws(profile, regions[0], 'iam', 'list-account-aliases').then((r) => r.AccountAliases[0], () => undefined)
  // AWS 관리형 정책까지 한 번에 받으면 옛 버전이 모두 딸려 와 50MB가 넘는다. 현재 버전만 따로 받는다.
  const [g, managed] = await Promise.all([
    aws(profile, regions[0], 'iam', 'get-account-authorization-details', '--filter', 'User', 'Role', 'Group', 'LocalManagedPolicy'),
    aws(profile, regions[0], 'iam', 'list-policies', '--scope', 'AWS', '--query', 'Policies[].{Arn:Arn,PolicyName:PolicyName,DefaultVersionId:DefaultVersionId}'),
  ])
  signed.hasIam = true // 여기부터는 compute와 notRead에 쌓이므로 다른 프로필로 다시 읽으면 두 번 나온다
  // 읽기에 성공한 프로필만 적는다. 사용자 ARN에는 경로가 낄 수 있고, assume한 Role의 ARN은 끝이 세션 이름이다.
  const isRole = me.includes(':assumed-role/')
  callers.set(id, { profile, name: me.split('/').at(isRole ? 1 : -1), isRole })
  const used = new Set([...g.UserDetailList, ...g.GroupDetailList, ...g.RoleDetailList].flatMap((x) =>
    [...x.AttachedManagedPolicies.map((p) => p.PolicyArn), x.PermissionsBoundary?.PermissionsBoundaryArn]))
  await each(managed.filter((p) => used.has(p.Arn)), async (p) => {
    const Document = await managedPolicy(profile, p).catch(() => null) // 못 받으면 아래에서 '권한 계산 불가'가 된다
    if (Document) g.Policies.push({ ...p, PolicyVersionList: [{ VersionId: p.DefaultVersionId, IsDefaultVersion: true, Document }] })
  })
  const partition = g.RoleDetailList[0]?.Arn.split(':')[1] ?? 'aws'
  const userKeys = accessKeys(profile, g.UserDetailList.map((x) => x.UserName), miss)
  // 루트 사용자의 키는 있는지만 알 수 있다. 비활성 키나 서명 인증서만 있어도 1이다.
  const root = aws(profile, regions[0], 'iam', 'get-account-summary', '--query', 'SummaryMap.AccountAccessKeysPresent')
    .then((n) => { if (n !== 0 && n !== 1) throw new Error('AccountAccessKeysPresent'); return n })
    .catch((e) => miss(say('miss.root-key'), why(e), 'root-key'))
  await Promise.all(regions.map(async (region) => {
    // note: 이름 뒤에 붙는 설명(실행 역할 등). 문구는 text.json의 compute.*
    const add = (type, name, role, note, arn) => compute.push({ id: [type, id, region, name, note].filter(Boolean).join(':'), type, name, note, account: id, region, role, arn: arn && `arn:${partition}:${arn}` })
    await aws(profile, region, 'ec2', 'describe-instances', '--query',
      'Reservations[].Instances[].{id:InstanceId,p:IamInstanceProfile.Arn,n:Tags[?Key==`Name`]|[0].Value,s:State.Name}')
      .then((r) => r.forEach((i) => {
        const role = g.RoleDetailList.find((x) => x.InstanceProfileList.some((p) => p.Arn === i.p))
        if (i.s !== 'terminated') add('EC2', i.n ? `${i.n} (${i.id})` : i.id, role?.Arn, undefined, `ec2:${region}:${id}:instance/${i.id}`)
      }), (e) => miss(`EC2 ${region}`, why(e), 'EC2'))
    for (const event of ['AssumeRole', 'AssumeRoleWithWebIdentity', 'AssumeRoleWithSAML'])
      await aws(profile, region, 'cloudtrail', 'lookup-events', '--lookup-attributes', `AttributeKey=EventName,AttributeValue=${event}`,
        '--start-time', new Date(Date.now() - 7 * day).toISOString(), '--max-items', `${CAP}`, '--query', 'Events[].CloudTrailEvent')
        .then((r) => {
          for (const e of list(r).map(JSON.parse)) {
            const role = e.requestParameters?.roleArn
            if (!role || e.errorCode) continue
            const c = (assumed[role] ??= { service: 0, other: 0, who: {} })
            const u = e.userIdentity
            if (u.type === 'AWSService') { c.service++; continue }
            const who = u.sessionContext?.sessionIssuer?.arn ?? u.arn ?? u.userName ?? u.accountId ?? u.type
            c.other++
            c.who[who] = (c.who[who] ?? 0) + 1
          }
          if (list(r).length >= CAP) miss(say('miss.events', { event, region }), say('miss.events-cap', { n: CAP }), 'events')
        }, (e) => miss(say('miss.events', { event, region }), why(e), 'events'))
    // 이 서비스를 신뢰하는 Role이 없으면 이어질 것도 없으므로 묻지 않는다
    if (g.RoleDetailList.some((x) => list(x.AssumeRolePolicyDocument.Statement).some((st) => list(st.Principal?.Service).includes('pods.eks.amazonaws.com'))))
      await podIdentities(profile, region).then((all) => all.forEach((a) => {
        add('EKS', `${a.ns}/${a.sa} (${a.cluster})`, a.role)
        if (a.target) add('EKS', `${a.ns}/${a.sa} (${a.cluster})`, a.target, 'target')
      }), (e) => miss(`EKS Pod Identity ${region}`, why(e), 'EKS'))
    const recording = await aws(profile, region, 'configservice', 'describe-configuration-recorder-status')
      .then((r) => r.ConfigurationRecordersStatus.some((s) => s.recording), (e) => { miss(say('miss.lambda-ecs', { region }), why(e), 'Lambda', 'ECS') })
    if (recording === undefined) return
    if (!recording) return miss(say('miss.lambda-ecs', { region }), say('miss.config-off'), 'Lambda', 'ECS')
    // 기록하지 않는 유형은 0개로 나온다. 정말 없는 것과 구별되게 알린다. 전에 기록해 둔 것이 있을 수 있어 묻기는 한다.
    await aws(profile, region, 'configservice', 'describe-configuration-recorders').then((r) => {
      for (const [name, type] of [['Lambda', 'AWS::Lambda::Function'], ['ECS', 'AWS::ECS::TaskDefinition']])
        if (!r.ConfigurationRecorders.some((x) => records(x.recordingGroup, type))) miss(`${name} ${region}`, say('miss.config-type', { type }), name)
    }, (e) => miss(say('miss.lambda-ecs', { region }), say('miss.config-scope', { reason: why(e) }), 'Lambda', 'ECS'))
    const query = (expression) => aws(profile, region, 'configservice', 'select-resource-config', '--expression', expression)
      .then((r) => r.Results.map(JSON.parse))
    await query("SELECT resourceName, configuration.role WHERE resourceType = 'AWS::Lambda::Function'")
      .then((r) => r.forEach((f) => add('Lambda', f.resourceName, f.configuration?.role, undefined, `lambda:${region}:${id}:function:${f.resourceName}`)), (e) => miss(`Lambda ${region}`, why(e), 'Lambda'))
    await query("SELECT resourceName, resourceId, configuration.TaskRoleArn, configuration.ExecutionRoleArn WHERE resourceType = 'AWS::ECS::TaskDefinition'")
      .then((r) => r.forEach((t) => {
        const name = (t.resourceId || t.resourceName).split('/').at(-1)
        if (t.configuration?.TaskRoleArn) add('ECS', name, t.configuration.TaskRoleArn)
        if (t.configuration?.ExecutionRoleArn) add('ECS', name, t.configuration.ExecutionRoleArn, 'execution')
      }), (e) => miss(`ECS ${region}`, why(e), 'ECS'))
  }))
  // 읽는 도중 누가 IAM을 바꾸면 Role에는 붙어 있는데 정책 내용은 없을 수 있다. 그대로 계산하면 '권한 없음'이 된다.
  const readable = new Set(g.Policies.filter((p) => p.PolicyVersionList.some((v) => v.IsDefaultVersion)).map((p) => p.Arn))
  const groups = Object.fromEntries(g.GroupDetailList.map((x) => [x.GroupName, x]))
  for (const x of [...g.UserDetailList, ...g.RoleDetailList]) {
    const attached = [x, ...list(x.GroupList).map((n) => groups[n])].flatMap((y) => list(y?.AttachedManagedPolicies).map((p) => p.PolicyArn))
    const lost = [...attached, x.PermissionsBoundary?.PermissionsBoundaryArn].filter((a) => a && !readable.has(a))
    if (lost.length) unread.set(x.Arn, lost.map((a) => a.split('/').at(-1)).join(', '))
  }
  const [found, hasRootKey] = await Promise.all([userKeys, root])
  if (hasRootKey) rootKeys.push(`arn:${partition}:iam::${id}:root`)
  for (const [name, all] of found) keysOf.set(`${id}/${name}`, all)
  await saveAccount(store, id, g)
  accounts.push({ id, alias })
  return g
}
const fail = (profile, e) => { notRead.push({ account: profile, what: say('miss.account'), reason: why(e) }) }
const signedIn = await Promise.all([...new Set(profiles)].map((profile) => aws(profile, regions[0], 'sts', 'get-caller-identity')
  .then(({ Account: id, Arn: me = '' }) => ({ profile, id, me })).catch((e) => fail(profile, e))))
// 같은 계정을 두 번 읽으면 모든 것이 두 번 나온다. 계정마다 먼저 적은 프로필로 읽고, IAM을 못 읽을 때만 다음 프로필을 쓴다.
const skipped = []
const read = await Promise.all(Object.values(Object.groupBy(signedIn, (s) => s?.id ?? '')).map(async (same) => {
  if (!same[0]) return // 로그인하지 못한 프로필
  const failed = []
  for (const s of same) try {
    const g = await readAccount(s)
    for (const f of failed) skipped.push({ profile: f.profile, account: s.id, used: s.profile, reason: why(f.e) })
    const rest = profiles.filter((p) => same.some((x) => x.profile === p) && !failed.some((f) => f.profile === p))
    rest.splice(rest.indexOf(s.profile), 1)
    for (const profile of rest) skipped.push({ profile, account: s.id, used: s.profile })
    return g
  } catch (e) {
    failed.push({ profile: s.profile, e })
    if (s.hasIam) break
  }
  for (const f of failed) fail(f.profile, f.e)
}))
if (!accounts.length) stop(notRead.some((n) => n.reason === NO_CLI) ? NO_CLI : joined(notRead.map((n) => say('cli.not-read', n)), '\n'))

// ---------- 2. 계산 ----------
const configFile = join(dir, 'iam-collect.json')
writeFileSync(configFile, JSON.stringify({ iamCollectVersion: '0.1.244', storage }))
const configs = await loadCollectConfigs([configFile])
const client = await getCollectClient(configs, 'aws')
// 계정이 하나라도 빠지면 계정을 넘는 경로를 못 찾고도 안전하다고 나온다
const stored = await client.allAccounts()
if (accounts.some((a) => !stored.includes(a.id))) stop(say('cli.store-lost', { all: accounts.map((a) => a.id).join(', '), found: stored.join(', ') || '-' }))

const powersOf = (p) => p.admin ? ['admin'] : [
  p.broad && 'broad',
  ESCALATE.some((a) => p.anywhere.has(a)) && 'escalate',
  p.ifCondition && !ESCALATE.some((a) => p.anywhere.has(a)) && 'admin-cond',
  p.anywhere.has('iam:PassRole') && 'passrole',
  SECRETS.some((a) => p.anywhere.has(a)) && 'secrets',
  // 조건이 맞을 때만 읽는 것은 '조건이 맞을 때 관리자'에 이미 들어 있으면 따로 내지 않는다
  reads(p, DATA).some((r) => r.how === 'yes' || !p.ifCondition) && 'data',
  reads(p, CONFIG).some((r) => r.how === 'yes' || !p.ifCondition) && 'config-secrets',
].filter(Boolean)
/** 권한마다 [보통, 컴퓨트에 붙어 있거나 조건 없이 열려 있을 때]의 위험도. 여기 없으면 관리자에 가까운 권한이다. */
const LEVEL = { secrets: ['medium', 'medium'], data: ['medium', 'high'], 'config-secrets': ['low', 'medium'] }

// 화면에 나오는 순서. 이름과 설명은 text.json의 rule.*
const ORDER = [
  'key-root', 'policy-unread',
  'power-admin', 'power-admin-cond', 'power-broad', 'power-secrets', 'power-data', 'power-config-secrets',
  'path-admin', 'power-raise', 'power-escalate', 'power-passrole',
  'trust-anyone', 'trust-external', 'trust-github', 'trust-oidc', 'trust-eks', 'trust-external-cond',
  'many-callers', 'key-old', 'unused',
]
const RULES = Object.fromEntries(ORDER.map((r) => [r, { title: TEXT[`rule.${r}.title`], why: TEXT[`rule.${r}.why`], tag: TEXT[`rule.${r}.tag`] }]))
const own = new Set(accounts.map((a) => a.id))
const KEY_DAYS = 90 // AWS Security Hub의 IAM.3 기준
const tail = (id) => `…${id.slice(-4)}`
const accountOf = (p) => /^\d{12}$/.test(p) ? p : p.split(':')[4]
const principals = []
const perms = new Map()
const raw = new Map() // 사용자·Role ARN → { x: 원본, groups: 속한 그룹, all: 그 계정의 그룹 전체 }
const versions = new Map() // 고객 관리형 정책 ARN → 버전 수
for (const g of read.filter(Boolean)) for (const p of g.Policies) versions.set(p.Arn, p.PolicyVersionList.length)
for (const g of read.filter(Boolean)) for (const x of [...g.UserDetailList, ...g.RoleDetailList]) {
  const p = await permissions(client, x.Arn)
  const node = {
    arn: x.Arn, type: x.RoleName ? 'role' : 'user', name: x.RoleName ?? x.UserName, account: x.Arn.split(':')[4],
    serviceLinked: x.Path.startsWith('/aws-service-role/'), created: x.CreateDate, lastUsed: x.RoleLastUsed?.LastUsedDate,
    policies: [...x.AttachedManagedPolicies.map((a) => ({ name: a.PolicyName })), ...(x.RolePolicyList ?? x.UserPolicyList ?? []).map((a) => ({ name: a.PolicyName, inline: true }))],
    groups: x.GroupList, boundary: x.PermissionsBoundary?.PermissionsBoundaryArn,
    keys: x.RoleName ? undefined : keysOf.get(`${x.Arn.split(':')[4]}/${x.UserName}`),
    trusts: [], powers: powersOf(p), files: files(p), can: p.admin ? [] : p.can, denies: p.denies, recent: assumed[x.Arn],
  }
  for (const st of x.RoleName ? list(x.AssumeRolePolicyDocument.Statement) : []) {
    if (st.Effect !== 'Allow') continue
    for (const [kind, who] of st.Principal === '*' ? [['AWS', '*']] : Object.entries(st.Principal ?? {}))
      for (const w of list(who)) node.trusts.push({ kind, who: w, condition: conditionOf(st) })
  }
  // IRSA는 신뢰 정책에 적힌 서비스 어카운트가 곧 이 Role을 쓰는 컴퓨트다
  for (const irsa of node.trusts.map(irsaOf).filter(Boolean)) for (const name of irsa.names) {
    const id = `EKS:${node.account}:${irsa.region}:${irsa.cluster}:${name}:${node.name}`
    if (!compute.some((c) => c.id === id)) compute.push({ id, type: 'EKS', name, account: node.account, region: irsa.region, role: x.Arn })
  }
  perms.set(x.Arn, p)
  raw.set(x.Arn, { x, groups: g.GroupDetailList.filter((y) => list(x.GroupList).includes(y.GroupName)), all: g.GroupDetailList })
  principals.push(node)
}
// 역할 → 역할: 신뢰 정책과 호출자 권한을 모두 따진다
const hops = []
for (const r of principals.filter((p) => p.trusts.some((t) => t.kind === 'AWS'))) {
  await whoCan(configs, 'aws', { resource: r.arn, resourceAccount: r.account, actions: ['sts:AssumeRole'], workerThreads: 0 })
    .then((w) => list(w.allowed).forEach((a) => principals.some((p) => p.arn === a.principal) && a.principal !== r.arn &&
      hops.push({ how: 'assume', from: a.principal, to: r.arn, conditional: !!a.conditions })), (e) => {
      notRead.push({ account: r.account, what: say('miss.callers', { name: r.name }), reason: why(e) })
      for (const a of accounts) (lost[a.id] ??= new Set()).add('assume')
    })
}

for (const p of principals.filter((p) => !p.serviceLinked && !p.powers.includes('admin')))
  for (const r of principals.filter((r) => r.type === 'role' && r.account === p.account && r !== p))
    for (const { service, conditional } of perms.get(p.arn).passTo(r)) hops.push({ how: 'pass', service, from: p.arn, to: r.arn, conditional })
// 이미 돌고 있는 컴퓨트에 들어가 그 Role을 얻는 길. 같은 Role을 쓰는 컴퓨트가 많으면 가장 쉬운 하나만 남긴다.
for (const p of principals.filter((p) => !p.serviceLinked && !p.powers.includes('admin'))) {
  const best = new Map()
  for (const c of compute.filter((c) => c.account === p.account && c.role && c.role !== p.arn && perms.has(c.role))) {
    const way = takes(perms.get(p.arn), c)
    if (way && !(best.get(c.role)?.conditional <= way.conditional)) best.set(c.role, { how: 'compute', ...way, compute: c.id, from: p.arn, to: c.role })
  }
  hops.push(...best.values())
}
// 읽지 않는 리소스(CodeBuild 프로젝트, SageMaker 노트북 등)는 어떤 Role을 쓰는지 모른다. 그 서비스를 신뢰하는 Role이면 쓸 수도 있다고 본다.
const linked = new Set(hops.map((h) => `${h.from} ${h.to}`))
for (const p of principals.filter((p) => !p.serviceLinked && !p.powers.includes('admin')))
  for (const r of principals.filter((r) => r.type === 'role' && r.account === p.account && r !== p && !linked.has(`${p.arn} ${r.arn}`))) {
    const way = perms.get(p.arn).reuse(r)
    if (way) hops.push({ how: 'reuse', ...way, from: p.arn, to: r.arn, conditional: true })
  }

// ---------- 대상이 좁아도 관리자가 되는 길 ----------
const templatesOf = new Map(await Promise.all(ESCALATE.map(async (a) => [a, (await details(a))?.templates ?? ['*']])))
const defaultDocs = new Map(read.filter(Boolean).flatMap((g) => g.Policies.map((p) => [p.Arn, p.PolicyVersionList.find((v) => v.IsDefaultVersion)?.Document])))
/**
 * 이 정책들이 IAM을 마음대로 바꾸게 해 주는가: false(조건 없이) | true(조건이 맞을 때) | undefined(아님).
 * 구성원이 없는 그룹과 권한 경계는 iam-lens로 계산할 주체가 없어서 정책 내용으로 판단한다.
 */
function grantsIam(documents, arn) {
  const found = ESCALATE.map((action) => permits(documents, action, templatesOf.get(action), arn)).filter((x) => x !== undefined)
  return found.length ? found.every(Boolean) : undefined
}
/** 이 정책들이 targets 가운데 하나를 전부 덮으며 그 작업을 허용하는가: false(조건 없이) | true(조건이 맞을 때) | undefined(아님) */
function permits(documents, action, targets, arn) {
  const statements = documents.flatMap((d) => list(d?.Statement))
  const covers = (r, t, strict) => coversAll(arn.includes(':user/') ? r.replace(/\$\{aws:username\}/gi, arn.split('/').at(-1)) : r, t, arn, strict)
  const covering = (effect) => statements.filter((st) => st.Effect === effect
    && list(st.Action ?? st.NotAction).some((a) => overlap(a.toLowerCase(), action.toLowerCase())) === !!st.Action
    && targets.some((t) => st.NotResource ? !list(st.NotResource).some((r) => covers(r, t, effect === 'Allow')) : list(st.Resource).some((r) => covers(r, t, effect === 'Deny'))))
  const [allowed, denied] = [covering('Allow'), covering('Deny')]
  return !allowed.length || denied.some((st) => !conditionOf(st)) ? undefined : denied.length > 0 || allowed.every(conditionOf)
}
/** 사용자·Role·그룹에 붙은 정책 문서 전부 */
const documentsOf = (owners) => owners.flatMap((x) => [...x.AttachedManagedPolicies.map((a) => defaultDocs.get(a.PolicyArn)), ...list(x.RolePolicyList ?? x.UserPolicyList ?? x.GroupPolicyList).map((p) => p.PolicyDocument)])
const groupGrants = (g) => grantsIam(documentsOf([g]), g.Arn)
/** 권한 경계를 떼거나 바꾸는 방법: [작업, 대상, 확신할 수 없는가] */
const unlocks = (to, boundary) => [
  ...['Delete', 'Put'].map((verb) => [`iam:${verb}${to.type === 'role' ? 'Role' : 'User'}PermissionsBoundary`, to.arn]),
  ...(boundary.includes('::aws:policy/') ? [] : [['iam:CreatePolicyVersion', boundary], ...(versions.get(boundary) > 1 ? [['iam:SetDefaultPolicyVersion', boundary, true]] : [])]),
]
/** p가 to의 정책을 바꿀 수 있는 작업들: [작업, 조건부인가] */
function changesTo(p, to) {
  const { allows } = perms.get(p.arn)
  const { x, groups, all } = raw.get(to.arn)
  const found = []
  const check = (actions, target, unsure) => { for (const a of actions) { const c = allows(a, target); if (c) found.push([a, unsure || c.every(Boolean)]) } }
  const boundary = x.PermissionsBoundary?.PermissionsBoundaryArn
  if (boundary && defaultDocs.has(boundary)) {
    const limit = [defaultDocs.get(boundary)]
    const own = documentsOf([x, ...groups])
    // 자기 정책이 이미 관리자급이면 경계만 떼도 관리자가 된다
    const afterwards = grantsIam(own, to.arn)
    if (afterwards !== undefined) for (const [a, target, unsure] of unlocks(to, boundary)) check([a], target, unsure || afterwards)
    // 권한 경계가 IAM 변경을 막으면 정책을 붙여도 관리자가 되지 않는다. 경계를 뗄 수 있거나, 떼는 권한을 자기 정책에 적어 넣을 수 있으면 막지 못한다.
    const denied = own.map((d) => ({ Statement: list(d?.Statement).filter((st) => st.Effect === 'Deny') }))
    const isCapped = grantsIam(limit, to.arn) === undefined && !unlocks(to, boundary).some(([a, target]) => allows(a, target) || permits([...limit, ...denied], a, [target], to.arn) !== undefined)
    if (isCapped) return found.sort((a, b) => a[1] - b[1])[0]
  }
  check(to.type === 'role' ? ['iam:AttachRolePolicy', 'iam:PutRolePolicy'] : ['iam:AttachUserPolicy', 'iam:PutUserPolicy'], to.arn)
  for (const g of groups) check(['iam:AttachGroupPolicy', 'iam:PutGroupPolicy'], g.Arn)
  for (const a of [x, ...groups].flatMap((y) => y.AttachedManagedPolicies.map((m) => m.PolicyArn)).filter((a) => !a.includes('::aws:policy/'))) {
    check(['iam:CreatePolicyVersion'], a)
    if (versions.get(a) > 1) check(['iam:SetDefaultPolicyVersion'], a, true) // 옛 버전의 권한이 더 강할 때만 뜻이 있다
  }
  if (to.type === 'user') for (const g of all) {
    const changes = ['iam:AttachGroupPolicy', 'iam:PutGroupPolicy'].map((a) => allows(a, g.Arn)).filter(Boolean)
    const grants = [groupGrants(g), ...changes.map((c) => c.every(Boolean))].filter((x) => x !== undefined)
    if (grants.length) check(['iam:AddUserToGroup'], g.Arn, grants.every(Boolean))
  }
  return found.sort((a, b) => a[1] - b[1])[0]
}
/** 새 Role이나 사용자를 만들어 관리자로 쓸 수 있는가: [작업, 조건부인가] */
function createsAdmin(p) {
  const { allows, scopes } = perms.get(p.arn)
  const found = []
  for (const [type, make, ...needs] of [
    ['role', 'iam:CreateRole', ['iam:AttachRolePolicy', 'iam:PutRolePolicy']],
    ['user', 'iam:CreateUser', ['iam:AttachUserPolicy', 'iam:PutUserPolicy'], ['iam:CreateAccessKey', 'iam:CreateLoginProfile']],
  ]) {
    if (!allows(make)) continue
    // 정책에 적힌 이름 규칙을 모두 따르는 새 이름을 지어 보고, 그 이름에 필요한 작업이 다 되는지 본다
    const names = [make, ...needs.flat()].flatMap(scopes).flatMap((c) => c.except ? [] : c.resources).map((r) => fields(r)[5].replace(/\$\{[^}]*\}/g, '*'))
    const joined = names.flatMap((a) => names.map((b) => a.split('*')[0] + '*' + b.split('*').at(-1)))
    for (const name of new Set([`${type}/*`, ...names, ...joined])) {
      const arn = `arn:${p.arn.split(':')[1]}:iam::${p.account}:${name.replaceAll('*', ANY_NAME)}`
      if (!name.startsWith(`${type}/`) || raw.has(arn)) continue
      const each = [[make], ...needs].map((actions) => actions.map((a) => allows(a, arn)).filter(Boolean))
      if (each.every((cs) => cs.length)) found.push([make, each.some((cs) => cs.every((c) => c.every(Boolean)))])
    }
  }
  return found.sort((a, b) => a[1] - b[1])[0]
}
// 대상이 좁은 IAM 변경 권한이 있는 주체만 본다. 대상 제한이 없으면 이미 'IAM 정책 무제한 변경'이다.
const strongest = new Map() // 관리자이거나 관리자가 될 수 있는 주체 → 조건부인가
for (const p of principals) if (['admin', 'escalate'].some((w) => p.powers.includes(w))) strongest.set(p.arn, false)
const edits = [] // { from, to, action, conditional }: from이 to의 정책을 바꿔 권한을 올릴 수 있다
for (const p of principals.filter((p) => !p.serviceLinked && !strongest.has(p.arn) && (raw.get(p.arn).x.PermissionsBoundary || ESCALATE.some((a) => perms.get(p.arn).scopes(a).length)))) {
  const { allows } = perms.get(p.arn)
  for (const to of principals.filter((to) => to.account === p.account && !to.serviceLinked)) {
    const edit = changesTo(p, to)
    if (edit) edits.push({ from: p.arn, to: to.arn, action: edit[0], conditional: edit[1] })
    if (to === p) continue
    // 신뢰 정책을 바꾸거나 새 키·비밀번호를 만들면 그 주체가 된다. 비밀번호는 이미 있는지 모르므로 조건부로 본다.
    const take = (to.type === 'role' ? ['iam:UpdateAssumeRolePolicy'] : ['iam:CreateAccessKey', 'iam:CreateLoginProfile', 'iam:UpdateLoginProfile'])
      .map((action) => ({ action, conditions: allows(action, to.arn) })).filter((t) => t.conditions)
      .map((t) => ({ action: t.action, conditional: t.action.endsWith('LoginProfile') || t.conditions.every(Boolean) })).sort((a, b) => a.conditional - b.conditional)[0]
    if (take) hops.push({ how: 'iam', action: take.action, from: p.arn, to: to.arn, conditional: take.conditional })
  }
}
const hopsFrom = Object.groupBy(hops, (h) => h.from)
/** 이어진 연결을 따라 넘어갈 수 있는 주체 전부 */
function reachable(start, allowConditional) {
  const seen = new Set([start])
  for (const arn of seen) for (const h of list(hopsFrom[arn])) if (allowConditional || !h.conditional) seen.add(h.to)
  return seen
}
const raised = {} // ARN → 근거
const shortName = (arn) => arn.split('/').at(-1)
function raise(p, evidence, isConditional) {
  raised[p.arn] = evidence
  strongest.set(p.arn, isConditional)
  p.powers = [...p.powers.filter((w) => w !== 'admin-cond'), isConditional ? 'admin-cond' : 'raise']
}
/** p가 넘어갈 수 있는 주체들끼리 정책을 바꿔 줄 수 있는 관계 하나. 자기가 직접 바꾸는 것부터. */
function editWithin(p, allowConditional) {
  if (!edits.length) return
  const mine = reachable(p.arn, allowConditional)
  const first = (e) => (e.from === p.arn ? 0 : 2) + (e.to === p.arn ? 0 : 1)
  return edits.filter((e) => mine.has(e.from) && mine.has(e.to) && (allowConditional || !e.conditional)).sort((a, b) => first(a) - first(b))[0]
}
const undecided = () => principals.filter((p) => !strongest.has(p.arn) && !p.serviceLinked)
const editText = (p, e) => say(e.from === p.arn ? 'evidence.edit' : 'evidence.edit-from', { from: shortName(e.from), action: e.action, target: e.to === p.arn ? say('evidence.self') : shortName(e.to) })
for (const p of undecided()) {
  const made = createsAdmin(p)
  const { ifCondition } = perms.get(p.arn)
  for (const allowConditional of [false, true]) {
    const edit = editWithin(p, allowConditional)
    if (allowConditional && ifCondition) raise(p, ifCondition.length ? say('evidence.condition-keys', { keys: ifCondition.join(', ') }) : say('evidence.partly'), true)
    else if (edit?.from === p.arn) raise(p, editText(p, edit), allowConditional)
    else if (made?.[1] === allowConditional) raise(p, say('evidence.creates', { action: made[0] }), allowConditional)
    else continue
    break
  }
}
/** 관리자(또는 관리자가 될 수 있는 주체)까지 가장 짧은 경로 */
function pathToAdmin(start, orConditional = true) {
  for (const allowConditional of orConditional ? [false, true] : [false]) {
    const seen = new Set([start])
    let paths = [[]]
    while (paths.length) {
      const next = []
      for (const path of paths) for (const h of list(hopsFrom[path.at(-1)?.to ?? start])) {
        if (seen.has(h.to) || (h.conditional && !allowConditional)) continue
        seen.add(h.to)
        if (strongest.has(h.to) && (allowConditional || !strongest.get(h.to))) return [...path, h]
        next.push([...path, h])
      }
      paths = next
    }
  }
}

// 넘어간 Role 하나로 다른 하나를 바꾸는 길. 관리자까지 이어진 경로로는 나오지 않는다.
for (const p of undecided()) {
  const [edit, isConditional] = [false, true].map((c) => [editWithin(p, c), c]).find(([e]) => e) ?? []
  // 조건이 맞을 때만 가는 경로가 있다고 조건 없이 되는 길을 가리면 안 된다
  if (edit && !pathToAdmin(p.arn, isConditional)) raise(p, editText(p, edit), isConditional)
}

/** 다른 권한을 얻는 길: 가장 센 것부터 */
function movesOf(p) {
  if (p.powers.includes('admin')) return [{ what: 'blast.is-admin', how: 'yes' }]
  const how = (conditional) => conditional ? 'cond' : 'yes'
  const [sure, all] = [false, true].map((c) => reachable(p.arn, c).size - 1)
  return [
    strongest.has(p.arn) && { what: 'blast.becomes-admin', how: how(strongest.get(p.arn)) },
    p.path && { what: 'blast.path', n: p.path.length, how: how(p.path.some((h) => h.conditional)) },
    sure && { what: 'blast.reach', n: sure, how: 'yes' },
    all > sure && { what: 'blast.reach', n: all - sure, how: 'cond' },
  ].filter(Boolean)
}

const computeName = (c) => {
  const name = c.name === '*' ? say('compute.all-pods') : c.name
  return c.note ? joined([name, ' (', say(`compute.${c.note}`), ')'], '') : typeof name === 'string' ? asIs(name) : name
}
const findings = []
for (const p of principals) {
  if (p.serviceLinked && !unread.has(p.arn)) continue
  // key는 지난 점검과 비교하는 이름이라 언어가 바뀌어도 같아야 한다. 번역하는 근거에는 key를 따로 준다.
  const add = (severity, rule, evidence, key = evidence) => findings.push({ id: `${rule}|${p.arn}|${key ?? ''}`, severity, rule, principal: p.arn, text: RULES[rule].title, evidence: typeof evidence === 'string' ? asIs(evidence) : evidence })
  // 조건이 맞을 때만 관리자인 주체는 조건 없이 가는 길이 있을 때만 경로를 보여 준다
  if (strongest.get(p.arn) !== false) p.path = pathToAdmin(p.arn, !strongest.has(p.arn))
  // 마지막 주체가 조건이 맞을 때만 관리자면 마지막 단계도 조건부다
  if (p.path && strongest.get(p.path.at(-1).to)) p.path = [...p.path.slice(0, -1), { ...p.path.at(-1), conditional: true }]
  const { x, groups } = raw.get(p.arn)
  p.blast = blast(perms.get(p.arn), { moves: movesOf(p), documents: documentsOf([x, ...groups]), boundary: x.PermissionsBoundary && defaultDocs.get(x.PermissionsBoundary.PermissionsBoundaryArn),
    own, lost: lost[p.account] ?? new Set(), hasLostAccount: read.some((g) => !g), isUnread: unread.has(p.arn) })
  const attached = compute.filter((c) => c.role === p.arn)
  const servers = attached.length ? say('evidence.compute', { names: joined(attached.map(computeName), ', ') }) : undefined
  const outside = p.trusts.filter((t) => t.kind === 'AWS' && t.who !== '*' && !own.has(accountOf(t.who)))
  const strong = p.path || strongest.has(p.arn) || p.powers.includes('broad')
  const opened = new Map(p.trusts.map((t) => [t, openTrust(t)]).filter(([, o]) => o))
  const open = opened.size > 0 || outside.some((t) => !t.condition) || p.trusts.some((t) => t.who === '*' && !t.condition)
  if (unread.has(p.arn)) add('high', 'policy-unread', unread.get(p.arn))
  for (const w of p.powers) {
    const read = { data: DATA, 'config-secrets': CONFIG }[w]
    const { onlyIf, text } = read ? readsText(perms.get(p.arn), read) : {}
    const cause = text ?? (['raise', 'admin-cond'].includes(w) ? raised[p.arn] : undefined)
    const [usual, exposed] = LEVEL[w] ?? ['medium', 'high']
    add(!onlyIf && (attached.length || open) ? exposed : usual, `power-${w}`, cause || servers ? joined([cause, servers].filter(Boolean), ' · ') : undefined, '')
  }
  if (p.path) add(attached.length || open ? 'high' : 'medium', 'path-admin', say(p.path.some((h) => h.conditional) ? 'evidence.steps-cond' : 'evidence.steps', { n: p.path.length }), '')
  for (const t of p.trusts) {
    if (t.who === '*') add(t.condition ? 'medium' : 'high', 'trust-anyone', say(t.condition ? 'evidence.conditional' : 'evidence.open'), t.condition ? 'conditional' : 'open')
    else if (outside.includes(t)) add(!t.condition ? (strong ? 'high' : 'medium') : strong ? 'medium' : 'low', t.condition ? 'trust-external-cond' : 'trust-external', t.who)
    else if (opened.has(t)) {
      const { rule, evidence } = opened.get(t)
      // 인터넷의 누구나 쓰는 제공자는 권한과 관계없이 급하다. EKS는 클러스터 안에서만 열린 것이다.
      add(rule !== 'trust-eks' || strong ? 'high' : 'medium', rule, evidence, t.who)
    }
  }
  const callers = new Set(hops.filter((h) => h.how === 'assume' && h.to === p.arn).map((h) => h.from)).size
  if (callers >= 5) add(strong ? 'medium' : 'low', 'many-callers', say('evidence.callers', { n: callers }), '')
  if (p.type === 'role' && Date.now() - new Date(p.created) > 90 * day && !(Date.now() - new Date(p.lastUsed ?? 0) < 90 * day))
    add('low', 'unused', p.lastUsed ? say('evidence.last-used', { date: p.lastUsed.slice(0, 10) }) : say('evidence.never-used'), '')
  for (const k of p.keys ?? []) if (k.active && Date.now() - new Date(k.created) > KEY_DAYS * day)
    add('medium', 'key-old', joined([say('evidence.key-age', { key: tail(k.id), n: Math.floor((Date.now() - new Date(k.created)) / day) }), k.lastUsed ? say('evidence.last-used', { date: k.lastUsed.slice(0, 10) }) : k.lastUsed === null ? say('evidence.never-used') : say('evidence.use-unread')], ' · '), tail(k.id))
}
// 루트 사용자는 정책이 없어 위에서 다루지 않는다. 키가 있을 때만 목록에 넣는다.
for (const arn of rootKeys) {
  principals.push({ arn, type: 'root', name: 'root', account: arn.split(':')[4], policies: [], trusts: [], powers: ['admin'], can: [], denies: [] })
  findings.push({ id: `key-root|${arn}|`, severity: 'high', rule: 'key-root', principal: arn, text: RULES['key-root'].title })
}

// ---------- 3. 쓰기 ----------
const rank = { high: 0, medium: 1, low: 2 }
findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.id.localeCompare(b.id))
const prevDir = readdirSync(outRoot).sort().filter((d) => join(outRoot, d) < dir && existsSync(join(outRoot, d, 'findings.json'))).at(-1)
const prev = prevDir && JSON.parse(readFileSync(join(outRoot, prevDir, 'findings.json')))
// 한국어만 있던 때의 결과도 비교할 수 있게 지금 이름으로 바꾼다
const OLD = { 높음: 'high', 중간: 'medium', 낮음: 'low', '조건 없음': 'open', '조건 있음': 'conditional' }
if (prev) prev.findings = prev.findings.map((f) => ({ ...f, severity: OLD[f.severity] ?? f.severity, id: f.id.replace(/(?<=\|)조건 [없있]음$/, (k) => OLD[k]) }))
// 이번에 읽은 계정끼리만 비교한다. 못 읽은 계정이 '해결됨'으로 보이면 안 된다.
const same = (f) => own.has(f.principal.split(':')[4]) && prev.accounts.some((a) => a.id === f.principal.split(':')[4])
const changes = prev && {
  since: prevDir,
  added: findings.filter((f) => same(f) && !prev.findings.some((o) => o.id === f.id)).map((f) => f.id),
  // 이번에 키를 못 읽었으면 지난 키 위험이 없어졌다고 볼 수 없다
  resolved: prev.findings.filter((o) => same(o) && !(o.rule === 'key-old' && lost[o.principal.split(':')[4]]?.has('keys')) && !(o.rule === 'key-root' && lost[o.principal.split(':')[4]]?.has('root-key')) && !findings.some((f) => f.id === o.id)),
}
// ---------- 조치 명령: 글자로만 만들고 실행하지 않는다 ----------
const commands = {}
for (const p of principals) {
  if (p.type === 'root') { commands[p.arn] = { why: 'root' }; continue }
  const caller = callers.get(p.account)
  const made = commandsFor(raw.get(p.arn).x, { account: p.account, profile: caller.profile, keys: p.keys })
  // 멈춘 뒤에는 위험으로 나오지 않으므로, 되돌리는 명령은 따로 남긴다
  if (made.list?.[0].kind !== 'stopped' && !findings.some((f) => f.principal === p.arn)) continue
  if (made.why) { commands[p.arn] = made; continue }
  const used = compute.filter((c) => c.role === p.arn).map(computeName)
  if (p.recent) used.push(say('command.recent', { n: p.recent.service + p.recent.other }))
  const keyUsed = p.keys?.map((k) => k.lastUsed).filter((d) => Date.now() - new Date(d ?? 0) < 7 * day).sort().at(-1)
  if (keyUsed) used.push(say('command.key-used', { date: keyUsed.slice(0, 10) }))
  else if (!used.length && Date.now() - new Date(p.lastUsed ?? 0) < 7 * day) used.push(say('command.last-used', { date: p.lastUsed.slice(0, 10) }))
  // 쓰는 흔적이 없어도 읽지 못한 것이 있으면 안 쓴다고 볼 수 없다. 사용자의 콘솔 로그인은 읽지 않는다.
  const isUseUnknown = !used.length && (p.type === 'user' || ['EC2', 'Lambda', 'ECS', 'EKS', 'events'].some((part) => lost[p.account]?.has(part)))
  // 지금 이 도구를 돌리는 사용자·Role을 멈추면 스스로 되돌리지 못한다
  const isSelf = caller.name === p.name && caller.isRole === (p.type === 'role')
  commands[p.arn] = { ...made, inUse: used.length ? joined(used, ', ') : undefined, isUseUnknown: isUseUnknown || undefined, isSelf: isSelf || undefined }
}

const limits = ['scp', 'resource-policy', 'unconditional', 'paths', 'reuse', 'irsa', 'oidc', 'trail'].map((k) => say(`limit.${k}`))
const head = { generatedAt: new Date().toISOString(), lang, accounts, regions, notRead, skipped: skipped.length ? skipped : undefined, limits }
const high = findings.filter((f) => f.severity === 'high').length
const write = (name, text) => writeFileSync(join(dir, name), text, { mode: 0o600 })
write('findings.json', JSON.stringify({ ...head, changes, counts: { principals: principals.length, compute: compute.length, high, all: findings.length }, findings, commands }, null, 1))
const map = { ...head, rules: RULES, text: Object.fromEntries(Object.entries(TEXT).filter(([k]) => /^(view|compute|data|blast)\./.test(k))), changes, findings, compute, principals, hops, commands }
write('map.json', JSON.stringify(map))
write('map.html', readFileSync(new URL('./view.html', import.meta.url), 'utf8').replace('/*DATA*/null', () => JSON.stringify(map).replace(/</g, '\\u003c')))
console.log(say('cli.summary', { accounts: accounts.length, principals: principals.length, compute: compute.length, all: findings.length, high })[lang])
for (const s of skipped) console.log(say(s.reason ? 'cli.skipped-failed' : 'cli.skipped', s)[lang])
for (const n of notRead) console.log(say('cli.not-read', n)[lang])
console.log(say('cli.files', { html: join(dir, 'map.html'), json: join(dir, 'findings.json') })[lang])

#!/usr/bin/env node
// 여러 AWS 계정의 IAM을 읽어 사람용 map.html, 에이전트용 findings.json·map.json을 만든다.
// AWS 호출은 aws CLI의 읽기 명령뿐이다. 환경변수 값이 응답에 담기는 API(lambda list-functions,
// ecs describe-task-definition)는 부르지 않는다.
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs'
import { cp } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs, promisify } from 'node:util'
import { ADMIN_RULES, RULES, analyze, computeName } from './analyze.mjs'
import { commandsFor } from './commands.mjs'
import { hasConditions, hasRcp, mayDeny, readOrganization, saveOrganization } from './organization.mjs'
import { list } from './permissions.mjs'
import { openStore, saveAccount } from './store.mjs'
import { summaryOf } from './summary.mjs'
import { LANGS, TEXT, asIs, joined, say } from './text.mjs'
import { getCollectClient, loadCollectConfigs } from '@actsecurity/iam-lens'

const OPTIONS = {
  profiles: { type: 'string', default: 'default' },
  regions: { type: 'string', default: 'ap-northeast-2,us-east-1' },
  'org-profile': { type: 'string', default: '' },
  out: { type: 'string', default: 'out' },
  lang: { type: 'string', default: '' },
  demo: { type: 'boolean', default: false },
  'fail-on': { type: 'string', default: '' },
  help: { type: 'boolean', short: 'h', default: false },
}
// 옵션을 읽다가 난 오류도 고른 언어로 알려야 해서 먼저 찾아 둔다
const asked = [...process.argv.join(' ').matchAll(/--lang[= ](\w+)/g)].at(-1)?.[1]
// 고르지 않았으면 컴퓨터의 언어를 따른다. 윈도우에는 이 환경변수가 없어서 Node가 아는 언어를 쓴다.
const system = process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG || Intl.DateTimeFormat().resolvedOptions().locale
const lang = LANGS.includes(asked) ? asked : /^ko\b|^ko_/i.test(system) ? 'ko' : 'en'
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
/** 종료 코드. 1은 점검을 돌리지 못한 것이다. */
const EXIT = { found: 2, notRead: 3 }
const [, onlyNew, failLevel] = opt['fail-on'].match(/^(new-)?(high|medium|low)$/) ?? []
// 예시 화면. 가상 회사의 계정을 읽는다. 지난 점검으로 잘못 비교되지 않게 결과 폴더도 따로 쓴다.
if (opt.demo) Object.assign(opt, { profiles: 'acme-prod,acme-shared', regions: 'ap-northeast-2', 'org-profile': 'acme-manager', out: opt.out === OPTIONS.out.default ? 'iam-lanternfish-demo' : opt.out })
if (opt.help) { console.log(say('cli.help', Object.fromEntries(Object.entries(OPTIONS).map(([k, o]) => [k, o.default])))[lang]); process.exit(0) }
if (opt.lang && !LANGS.includes(opt.lang)) stop(seeHelp(say('cli.bad-value', { name: `--lang ${opt.lang}` })))
if (opt['fail-on'] && !failLevel) stop(seeHelp(say('cli.bad-value', { name: `--fail-on ${opt['fail-on']}` })))
const names = (text) => text.split(',').map((s) => s.trim()).filter(Boolean)
const run = promisify(execFile)
const day = 864e5
const NO_CLI = say('cli.no-aws', { url: 'https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html' })
/** 두 언어 문구를 담은 오류 */
const told = (text) => Object.assign(new Error(text.ko), { text })
const aws = async (profile, region, ...args) => {
  // 예시 화면은 AWS CLI 대신 가상 계정의 답을 돌려주는 스크립트를 부른다
  const command = opt.demo ? [process.execPath, fileURLToPath(new URL('demo/aws.mjs', import.meta.url))] : ['aws']
  const { stdout } = await run(command[0], [...command.slice(1), ...args, '--profile', profile, '--region', region, '--output', 'json'], { maxBuffer: 2 ** 30 }).catch((e) => {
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
// 가상 계정의 관리형 정책은 줄여 쓴 것이라 실제 점검이 쓰는 캐시에 섞이면 안 된다
const cache = opt.demo ? join(dir, 'cache') : join(cacheRoot, 'iam-lanternfish')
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

// 조직 정책(SCP·RCP)은 관리 계정이나 위임받은 계정에서만 읽을 수 있어 프로필을 따로 받는다
const orgProfile = opt['org-profile'].trim()
const org = orgProfile ? await readOrganization((...args) => aws(orgProfile, regions[0], 'organizations', ...args), each, accounts.map((a) => a.id)).catch((e) => {
  notRead.push({ account: orgProfile, what: say('miss.org'), reason: why(e) })
}) : undefined
for (const [account, e] of org?.failed ?? []) notRead.push({ account, what: say('miss.org'), reason: why(e) })
/** 계정 → 조직 정책을 반영했는가: 'applied' | 'manager'(관리 계정에는 적용되지 않음) | 'unknown' */
const orgStates = Object.fromEntries(accounts.map(({ id }) => [id, org?.members[id] ? 'applied' : org?.manager === id ? 'manager' : 'unknown']))

// ---------- 2. 계산 ----------
/** 저장한 데이터로 위험을 계산한다. 폴더를 나누는 것은 조직 정책이 있을 때와 없을 때를 따로 계산하기 위해서다. */
async function calculate(name) {
  const configFile = join(dir, `${name}.json`)
  writeFileSync(configFile, JSON.stringify({ iamCollectVersion: '0.1.244', storage: { ...storage, path: name.replace('iam-collect', 'iam-data') } }))
  const configs = await loadCollectConfigs([configFile])
  const client = await getCollectClient(configs, 'aws')
  // 계정이 하나라도 빠지면 계정을 넘는 경로를 못 찾고도 안전하다고 나온다
  const stored = await client.allAccounts()
  if (accounts.some((a) => !stored.includes(a.id))) stop(say('cli.store-lost', { all: accounts.map((a) => a.id).join(', '), found: stored.join(', ') || '-' }))
  return analyze({ client, configs, accounts, read, compute, lost, unread, keysOf, assumed, rootKeys, why })
}
/** 조직 정책까지 저장한 사본으로 다시 계산한다 */
async function calculateWith(org, name, options) {
  const path = `iam-data-${name}`
  // Node 22의 cpSync는 윈도우에서 경로에 한글이 있으면 프로세스가 죽는다
  await cp(storage.path, path, { recursive: true })
  await saveOrganization(openStore({ ...storage, path }), org, options)
  return calculate(`iam-collect-${name}`)
}
const withoutOrg = await calculate('iam-collect')
let isOrgApplied = Object.values(orgStates).includes('applied')
// 늘 막는 것만 넣은 결과를 보여 준다. 조건에 따라 막는 정책까지 넣으면 되는 위험이 사라진다.
let result = withoutOrg, strictest
if (isOrgApplied) try {
  result = await calculateWith(org, 'org', { onlyAlways: true })
  strictest = hasConditions(org) ? await calculateWith(org, 'org-all', { onlyAlways: false }) : result // 막는 조건이 모두 맞았을 때
  // 계산하지 못한 연결은 막힌 것처럼 보인다. 하나라도 있으면 조직 정책을 반영하지 않는다.
  const failed = [...result.notRead, ...strictest.notRead].find((n) => !withoutOrg.notRead.some((o) => o.what.ko === n.what.ko && o.account === n.account))
  if (failed) throw told(failed.reason)
} catch (e) {
  notRead.push({ account: orgProfile, what: say('miss.org'), reason: why(e) })
  for (const id of Object.keys(orgStates)) orgStates[id] = 'unknown'
  isOrgApplied = false
  result = withoutOrg
}
const { principals, hops, findings, fixFirst, raw } = result
notRead.push(...result.notRead)
const accountOf = (f) => f.principal.split(':')[4]
const isSameRisk = (f, g) => f.principal === g.principal && (f.rule === g.rule || (ADMIN_RULES.includes(f.rule) && ADMIN_RULES.includes(g.rule)))
const isSameFinding = (f, g) => f.id === g.id && JSON.stringify([f.evidence, f.actions]) === JSON.stringify([g.evidence, g.actions])
/** 조직 정책이 없었으면 위험이었을 것 */
const blocked = isOrgApplied ? withoutOrg.findings.filter((f) => !findings.some((g) => isSameRisk(f, g))) : []
if (isOrgApplied) {
  // 일부만 막혀 남은 위험에는 조직 정책이 없었으면 무엇이었을지 적는다
  for (const f of withoutOrg.findings.filter((f) => !blocked.includes(f) && !findings.some((g) => isSameFinding(f, g)))) {
    const left = findings.find((g) => g.id === f.id) ?? findings.find((g) => isSameRisk(f, g))
    ;(left.partlyBlocked ??= []).push({ rule: f.rule, text: f.text, evidence: f.evidence, actions: f.actions })
  }
  // 막는 조건이 모두 맞아도 그대로 남거나 여전히 조건 없이 관리자가 되면 막히지 않는 것이다
  const stays = (f) => strictest.findings.some((g) => isSameFinding(f, g) || (isSameRisk(f, g) && ['power-admin', 'power-raise', 'power-escalate'].includes(g.rule)))
  const ENTER = { 'trust-anyone': 'sts:assumerole', 'trust-external': 'sts:assumerole', 'trust-external-cond': 'sts:assumerole', 'trust-github': 'sts:assumerolewithwebidentity', 'trust-oidc': 'sts:assumerolewithwebidentity', 'trust-eks': 'sts:assumerolewithwebidentity' }
  for (const f of findings) if (!stays(f) || (ENTER[f.rule] && mayDeny(org, accountOf(f), ENTER[f.rule]))) f.mayBeBlocked = true
}

// ---------- 3. 쓰기 ----------
const rank = { high: 0, medium: 1, low: 2 }
findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.id.localeCompare(b.id))
const resultIn = (d) => JSON.parse(readFileSync(join(outRoot, d, 'findings.json')))
// 같은 폴더에 예시 화면을 만든 적이 있어도 실제 점검은 실제 점검끼리 비교한다
const prevDir = readdirSync(outRoot).sort().findLast((d) => join(outRoot, d) < dir && existsSync(join(outRoot, d, 'findings.json')) && !!resultIn(d).demo === opt.demo)
const prev = prevDir && resultIn(prevDir)
// 한국어만 있던 때의 결과도 비교할 수 있게 지금 이름으로 바꾼다
const OLD = { 높음: 'high', 중간: 'medium', 낮음: 'low', '조건 없음': 'open', '조건 있음': 'conditional' }
if (prev) prev.findings = prev.findings.map((f) => ({ ...f, severity: OLD[f.severity] ?? f.severity, id: f.id.replace(/(?<=\|)조건 [없있]음$/, (k) => OLD[k]) }))
const own = new Set(accounts.map((a) => a.id))
// 이번에 읽은 계정끼리만 비교한다. 못 읽은 계정이 '해결됨'으로 보이면 안 된다.
const same = (f) => own.has(accountOf(f)) && prev.accounts.some((a) => a.id === accountOf(f))
/** 조직 정책을 반영하지 않았을 때의 위험 */
const plainOf = ({ findings, organization }) => [...findings.filter((f) => !organization?.added.includes(f.id)), ...list(organization?.removed)]
// 지난번과 이번에 조직 정책을 반영한 계정이 다르면 둘 다 반영하지 않은 결과로 비교한다. 그러지 않으면 정책 때문에 생기고 없어진 것이 변화로 보인다.
// 계정을 넘는 경로는 다른 계정의 정책에도 달려 있어서, 한 계정만 달라도 모두 그렇게 비교한다.
const isSameBasis = prev?.accounts.every(({ id }) => !own.has(id) || (prev.organization?.accounts[id] ?? 'unknown') === orgStates[id])
const isIn = (all, f) => all.some((o) => o.id === f.id)
// 조직 정책 때문에 다른 이름으로 남은 위험(관리자 → IAM 변경)은 원래 위험이 새로 생겼을 때만 신규다
const isNew = (f) => !isIn(isSameBasis ? prev.findings : plainOf(prev), f)
  && (isIn(withoutOrg.findings, f) || withoutOrg.findings.some((g) => g.principal === f.principal && !isIn(plainOf(prev), g)))
// 조직 정책이 막은 것은 해소가 아니라 따로 보여 준다
const isGone = (o) => !isIn(withoutOrg.findings, o) && !isIn(findings, o)
  // 이번에 키를 못 읽었으면 지난 키 위험이 없어졌다고 볼 수 없다
  && !(o.rule === 'key-old' && lost[accountOf(o)]?.has('keys')) && !(o.rule === 'key-root' && lost[accountOf(o)]?.has('root-key'))
const changes = prev && { since: prevDir, added: findings.filter((f) => same(f) && isNew(f)).map((f) => f.id),
  resolved: (isSameBasis ? prev.findings : plainOf(prev)).filter((o) => same(o) && isGone(o)) }
const organization = { asked: !!orgProfile, accounts: orgStates, hasRcp: isOrgApplied && hasRcp(org),
  // 다음 점검이 조직 정책 없이 비교할 수 있게, 정책 때문에 달라진 것을 남긴다
  added: findings.filter((f) => !isIn(withoutOrg.findings, f)).map((f) => f.id), removed: withoutOrg.findings.filter((f) => !isIn(findings, f)) }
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

const limits = [...(Object.values(orgStates).includes('unknown') ? ['scp'] : []), 'resource-policy', 'unconditional', 'paths', 'reuse', 'irsa', 'oidc', 'trail'].map((k) => say(`limit.${k}`))
const head = { generatedAt: new Date().toISOString(), demo: opt.demo || undefined, lang, accounts, regions, notRead, skipped: skipped.length ? skipped : undefined, organization, limits }
const high = findings.filter((f) => f.severity === 'high').length
const write = (name, text) => writeFileSync(join(dir, name), text, { mode: 0o600 })
write('findings.json', JSON.stringify({ ...head, changes, counts: { principals: principals.length, compute: compute.length, high, all: findings.length, blocked: blocked.length }, findings, blocked, fixFirst, commands }, null, 1))
const map = { ...head, rules: RULES, text: Object.fromEntries(Object.entries(TEXT).filter(([k]) => /^(view|compute|data|blast)\./.test(k))), changes, findings, blocked, fixFirst, compute, principals, hops, commands }
write('map.json', JSON.stringify(map))
write('summary.md', summaryOf(map, lang))
write('map.html', readFileSync(new URL('./view.html', import.meta.url), 'utf8').replace('/*DATA*/null', () => JSON.stringify(map).replace(/</g, '\\u003c')))
console.log(say('cli.summary', { accounts: accounts.length, principals: principals.length, compute: compute.length, all: findings.length, high })[lang])
if (blocked.length) console.log(say('cli.blocked', { n: blocked.length })[lang])
if (!orgProfile) console.log(say('cli.org-off')[lang])
for (const s of skipped) console.log(say(s.reason ? 'cli.skipped-failed' : 'cli.skipped', s)[lang])
for (const n of notRead) console.log(say('cli.not-read', n)[lang])
console.log(say('cli.files', { html: join(dir, 'map.html'), json: join(dir, 'findings.json'), summary: join(dir, 'summary.md') })[lang])
const opener = { darwin: 'open', win32: 'explorer' }[process.platform] ?? 'xdg-open'
console.log(say('cli.open', { command: `${opener} "${join(dir, 'map.html')}"` })[lang])

// ---------- 종료 코드: 자동으로 돌릴 때 이것만 보고 판단한다 ----------
if (failLevel) {
  const isHit = (f) => rank[f.severity] <= rank[failLevel]
  // 지난번에도 있었지만 그때는 이만큼 위험하지 않았던 것도 새 위험이다. 지난번에 없던 계정의 위험도 마찬가지다.
  const before = prev ? [...prev.findings, ...plainOf(prev)] : []
  const hasRisen = (f) => { const old = before.filter((o) => o.id === f.id); return old.length > 0 && !old.some(isHit) }
  const hits = findings.filter((f) => isHit(f) && (!onlyNew || !prev || !same(f) || changes.added.includes(f.id) || hasRisen(f)))
  if (onlyNew && !prev) console.log(say('cli.fail-first')[lang])
  // 못 읽은 것이 있으면 위험이 없다고 할 수 없다. 둘 다면 찾은 위험이 먼저다.
  process.exitCode = hits.length ? EXIT.found : notRead.length ? EXIT.notRead : 0
  console.log(say(hits.length ? 'cli.fail-found' : notRead.length ? 'cli.fail-not-read' : 'cli.fail-none', { n: hits.length || notRead.length, option: `--fail-on ${opt['fail-on']}`, code: process.exitCode })[lang])
}

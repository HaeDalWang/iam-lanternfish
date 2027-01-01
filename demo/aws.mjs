// 가짜 aws CLI. 가상 회사 두 계정의 응답을 돌려준다. 네트워크를 쓰지 않는다.
import { accounts, organization, policyDocs } from './acme.mjs'
import { simulate } from './simulate.mjs'

const args = process.argv.slice(2)
const opt = (name) => args[args.indexOf(name) + 1]
// 이름이 -again으로 끝나는 프로필은 같은 계정을 가리킨다
const name = opt('--profile').replace(/-again$/, '')
const account = accounts(process.env.DEMO_STEP)[name]
const region = opt('--region')
// DEMO_DENY=서비스나 명령: 그 권한이 없는 상황을 만든다. DEMO_DENY_PROFILE=프로필: 그 프로필만 그렇다
const fail = () => { console.error(`An error occurred (AccessDeniedException) when calling the ${args[1]} operation: not authorized`); process.exit(254) }
if ([args[0], args[1]].includes(process.env.DEMO_DENY) && opt('--profile') === (process.env.DEMO_DENY_PROFILE ?? opt('--profile'))) fail()
// DEMO_EXPIRED=프로필: 그 프로필의 SSO 로그인이 만료된 상황을, DEMO_EXPIRED_KEY=프로필: SSO가 아닌 임시 자격 증명이 만료된 상황을 만든다
if (process.env.DEMO_EXPIRED?.split(',').includes(opt('--profile'))) { console.error('Error when retrieving token from sso: Token has expired and refresh failed'); process.exit(255) }
if (process.env.DEMO_EXPIRED_KEY === opt('--profile')) { console.error(`An error occurred (ExpiredToken) when calling the ${args[1]} operation: The security token included in the request is expired`); process.exit(254) }
// DEMO_SILENT=명령: 오류 없이 아무것도 출력하지 않는 상황을 만든다. DEMO_DENY_PROFILE로 한 프로필만 고를 수 있다
if (args[1] === process.env.DEMO_SILENT && opt('--profile') === (process.env.DEMO_DENY_PROFILE ?? opt('--profile'))) process.exit(0)
const associations = Object.entries(account?.eks?.[region] ?? {}).flatMap(([cluster, all]) => all.map((a, i) => ({ target: null, ...a, cluster, id: `a-${cluster}-${i}` })))
const full = { SERVICE_CONTROL_POLICY: 'p-FullAWSAccess', RESOURCE_CONTROL_POLICY: 'p-RCPFullAWSAccess' }
/** 계정이나 OU에 직접 붙은 정책. 허용 목록을 쓰는 곳 말고는 어디나 AWS 기본 정책(FullAWSAccess)이 붙어 있다. */
const attached = (target, type) => {
  const mine = organization.attached[type][target] ?? []
  return (mine.includes('p-onlythese') ? mine : [full[type], ...mine]).map((Id) => ({ Id, Name: Id.slice(2) }))
}
if (args[0] === 'organizations') {
  // 조직 정책은 관리 계정에서만 읽을 수 있다. DEMO_ORG_DENY=계정이나 OU: 거기 붙은 것만 읽을 수 없는 상황을 만든다
  if (name !== 'acme-manager' || (process.env.DEMO_ORG_DENY && args.includes(process.env.DEMO_ORG_DENY))) fail()
  if (args[1] === 'list-parents' && !organization.parents[opt('--child-id')]) { console.error('An error occurred (ChildNotFoundException) when calling the ListParents operation: not found'); process.exit(254) }
}
// DEMO_NO_RCP=1: 조직에서 RCP를 켜지 않은 상황을 만든다
const isTypeOn = (type) => !(process.env.DEMO_NO_RCP && type === 'RESOURCE_CONTROL_POLICY')
const answer = {
  'describe-organization': () => ({ Organization: { Id: organization.id, MasterAccountId: organization.manager } }),
  'list-roots': () => ({ Roots: [{ Id: organization.root, PolicyTypes: Object.keys(full).filter(isTypeOn).map((Type) => ({ Type, Status: 'ENABLED' })) }] }),
  'list-parents': () => ({ Parents: [{ Id: organization.parents[opt('--child-id')] }] }),
  'list-policies-for-target': () => isTypeOn(opt('--filter')) ? { Policies: attached(opt('--target-id'), opt('--filter')) } : fail(),
  'describe-policy': () => ({ Policy: { Content: JSON.stringify(organization.policies[opt('--policy-id')]) } }),
  'get-caller-identity': () => ({ Account: account.id, Arn: process.env.DEMO_CALLER?.replace('ACCOUNT', account.id) ?? `arn:aws:sts::${account.id}:assumed-role/checker/me` }),
  'list-account-aliases': () => ({ AccountAliases: [name] }),
  'get-account-authorization-details': () => account.iam,
  // DEMO_LOST=정책이름: 읽는 도중 그 정책이 사라진 상황을 만든다
  'list-policies': () => policyDocs.filter((p) => p.PolicyName !== process.env.DEMO_LOST).map(({ Arn, PolicyName, DefaultVersionId }) => ({ Arn, PolicyName, DefaultVersionId })),
  'get-policy-version': () => ({ PolicyVersion: { Document: policyDocs.find((p) => p.Arn === opt('--policy-arn')).Document } }),
  // DEMO_SIMULATOR=결정: 시뮬레이터가 늘 그 답을 하는 상황을, scp는 SCP가 막는 상황을 만든다
  'simulate-principal-policy': () => {
    const real = simulate(account.iam, policyDocs, opt('--policy-source-arn'), opt('--action-names'), opt('--resource-arns'))
    const forced = process.env.DEMO_SIMULATOR
    if (forced === 'scp') real.EvaluationResults[0] = { EvalDecision: 'implicitDeny', OrganizationsDecisionDetail: { AllowedByOrganizations: false } }
    else if (forced) real.EvaluationResults[0].EvalDecision = forced
    return real
  },
  // DEMO_KEYS_DENY=사용자: 그 사용자의 키만 볼 수 없는 상황을, DEMO_KEYS_DIE=1: aws가 오류 출력 없이 죽는 상황을 만든다
  'list-access-keys': () => opt('--user-name') === process.env.DEMO_KEYS_DENY ? fail() : (account.keys?.[opt('--user-name')] ?? []).map(({ id, status, created }) => ({ id, status, created })),
  'get-access-key-last-used': () => process.env.DEMO_KEYS_DIE ? process.exit(3) : Object.values(account.keys).flat().find((k) => k.id === opt('--access-key-id')).used,
  'get-account-summary': () => account.rootKey && process.env.DEMO_STEP !== '2' ? 1 : 0,
  'describe-instances': () => account.ec2[region] ?? [],
  'lookup-events': () => (account.trail[region] ?? []).filter((e) => e.eventName === opt('--lookup-attributes').split('AttributeValue=')[1]).map((e) => JSON.stringify(e)),
  'list-clusters': () => ({ clusters: Object.keys(account.eks?.[region] ?? {}) }),
  'list-pod-identity-associations': () => associations.filter((a) => a.cluster === opt('--cluster-name')).map((a) => a.id),
  'describe-pod-identity-association': () => (({ ns, sa, role, target }) => ({ ns, sa, role, target }))(associations.find((a) => a.id === opt('--association-id'))),
  'describe-configuration-recorder-status': () => ({ ConfigurationRecordersStatus: [{ recording: region in account.config }] }),
  // DEMO_RECORDING=recordingGroup(JSON): AWS Config가 기록하는 유형을 바꾼다
  'describe-configuration-recorders': () => ({ ConfigurationRecorders: [{ name: 'default', recordingGroup: JSON.parse(process.env.DEMO_RECORDING ?? '{"allSupported":true,"resourceTypes":[]}') }] }),
  'select-resource-config': () => ({ Results: account.config[region][opt('--expression').includes('Lambda') ? 'lambda' : 'ecs'].map((r) => JSON.stringify(r)) }),
}[args[1]]
if (!answer || !account) { console.error(`demo aws: ${args.slice(0, 2).join(' ')} not supported`); process.exit(1) }
process.stdout.write(JSON.stringify(answer()))

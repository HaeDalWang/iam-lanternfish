// OIDC 신뢰 정책이 남에게 열려 있는지 판정한다.
// 제공자마다 필요한 조건은 AWS 표를 따른다:
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html
import { asIs, say } from './text.mjs'

const list = (v) => (v == null ? [] : Array.isArray(v) ? v : [v])
const hasWildcard = (v) => /[*?]/.test(v)

export const GITHUB = 'token.actions.githubusercontent.com'
const EKS = /^oidc\.eks\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?\/id\/|^oidc-eks\.([a-z0-9-]+)\.api\.(?:aws|amazonwebservices\.com\.cn)\//

/** sub의 첫 칸(조직·그룹·계정)이 끝까지 적혀 있는가. 예: organization:acme:*, project_path:acme/* */
const namesTenant = (v) => !hasWildcard(v) || /^[^:*?]+:[^:/*?]+[:/]/.test(v)
const isExact = (v) => !hasWildcard(v)
/** 네임스페이스를 하나라도 좁히는가. system:serviceaccount:*와 system:serviceaccount:*:app은 모든 네임스페이스다. */
const namesNamespace = (v) => !hasWildcard(v) || /^system:serviceaccount:([^:*?]|[^:]*[^:*?][^:]*:)/.test(v)
// 조직이나 저장소가 드러나는 sub만 믿는다. environment:prod 같은 값은 다른 조직도 똑같이 만들 수 있다.
const namesGithubOwner = (v) => /^(repo|repository|repository_owner|job_workflow_ref|workflow_ref|enterprise):[^:/*?]+([:/]|$)/.test(v) || /^(repository_id|repository_owner_id|enterprise_id):\d+(:|$)/.test(v)
const namesOwnerPath = (v) => /^[^/*?]+\//.test(v)

// 제공자 → 하나라도 제대로 제한하면 되는 조건 [이름, 값이 충분히 좁은가]
const sub = [['sub', namesTenant]]
const aud = [['aud', isExact]]
const PROVIDERS = {
  [GITHUB]: [['sub', namesGithubOwner], ['job_workflow_ref', namesOwnerPath], ['repository', namesOwnerPath],
    ['repository_id', isExact], ['repository_owner_id', isExact], ['enterprise_id', isExact], ['actor', isExact], ['actor_id', isExact]],
  'cognito-identity.amazonaws.com': aud,
  'sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d': [['sts:RoleSessionName', isExact]],
  'agent.buildkite.com': sub,
  'oidc.codefresh.io': sub,
  'studio.datachain.ai/api': sub,
  'oidc-configuration.audit-log.githubusercontent.com': [['sub', isExact]],
  'vstoken.actions.githubusercontent.com': sub,
  'gitlab.com': sub,
  'api.pulumi.com/oidc': aud,
  'sandboxes.cloud': aud,
  'scalr.io': sub,
  'tokens.cloud.shisho.dev': sub,
  'app.terraform.io': sub,
  'proidc.upbound.io': sub,
  'oidc.vercel.com': aud,
}
// IBM Turbonomic은 공유 클러스터의 서비스 어카운트다
for (const id of ['22ejnvnnturfmt6km08idd0nt4hekbn7', '23e3sd27sju1hoou6ohfs68vbno607tr', '23ne21h005qjl3n33d8dui5dlrmv2tmg', '24jrf12m5dj7ljlfb4ta2frhrcoadm26'])
  PROVIDERS[`rh-oidc.s3.us-east-1.amazonaws.com/${id}`] = [['sub', namesNamespace]]
for (const id of ['2f785sojlpb85i7402pk3qogugim5nfb', '2c51blsaqa9gkjt0o9rt11mle8mmropu']) PROVIDERS[`oidc.op1.openshiftapps.com/${id}`] = [['sub', namesNamespace]]

/** 신뢰 정책의 Federated 값에서 제공자 주소만 뗀다. Azure 주소는 /로 끝난다. */
export const providerOf = (who) => (who.split(':oidc-provider/')[1] ?? who).replace(/\/$/, '')

/** 이 조건 키에 적힌 값들. 같은 키가 여러 연산자에 있으면 모두 맞아야 하므로 묶음을 나눠 돌려준다. */
function valuesOf(condition, key, isAlwaysSent) {
  const found = []
  for (const [op, keys] of Object.entries(condition ?? {})) {
    const m = op.match(/^(ForAnyValue:|ForAllValues:)?String(Equals|EqualsIgnoreCase|Like)(IfExists)?$/i)
    // 없어도 통과시키는 연산자는 토큰에 늘 있는 값(sub, aud)에만 제한이 된다
    if (!m || (!isAlwaysSent && (m[3] || /^ForAll/i.test(m[1] ?? '')))) continue
    for (const [k, want] of Object.entries(keys)) if (k.toLowerCase() === key.toLowerCase())
      found.push(list(want).map((value) => ({ value, isLike: /like/i.test(m[2]) })))
  }
  return found
}

/** 누구에게나 열려 있으면 { rule, evidence }, 제대로 제한했거나 모르는 제공자면 undefined */
export function openTrust({ kind, who, condition }) {
  if (kind !== 'Federated') return
  const host = providerOf(who)
  const isEks = EKS.test(host)
  const claims = isEks ? [['sub', namesNamespace]] : Object.hasOwn(PROVIDERS, host) ? PROVIDERS[host] : undefined
  if (!claims) return
  const seen = claims.map(([claim, isNarrow]) => {
    const groups = valuesOf(condition, claim.includes(':') ? claim : `${host}:${claim}`, ['sub', 'aud'].includes(claim))
    // StringEquals에 적은 *는 글자 그대로라 아무 토큰도 맞지 않는다
    return { claim, groups, isLimited: groups.some((vs) => vs.length && vs.every((v) => (!v.isLike && hasWildcard(v.value)) || isNarrow(v.value))) }
  })
  if (seen.some((s) => s.isLimited)) return
  const wide = seen.flatMap((s) => s.groups.flat().map((v) => `${s.claim}: ${v.value}`))
  const provider = host.split('/id/')[0]
  const evidence = wide.length ? asIs(`${provider}, ${wide.join(', ')}`) : say('evidence.no-claim', { provider, claim: claims[0][0] })
  return { rule: isEks ? 'trust-eks' : host === GITHUB ? 'trust-github' : 'trust-oidc', evidence }
}

/** IRSA 신뢰 정책에 적힌 { region, cluster, names: ['네임스페이스/서비스 어카운트'] }. EKS가 아니면 undefined */
export function irsaOf({ kind, who, condition }) {
  if (kind !== 'Federated') return
  const host = providerOf(who)
  const m = host.match(EKS)
  if (!m) return
  const values = valuesOf(condition, `${host}:sub`, true).flat().map((v) => v.value.replace(/^system:serviceaccount:/, '').replace(':', '/'))
  return { region: m[1] ?? m[2], cluster: host.split('/').at(-1), names: values.length ? [...new Set(values)] : ['*'] }
}

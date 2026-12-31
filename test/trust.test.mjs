import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { run } from '../demo/run.mjs'
import { openTrust } from '../trust.mjs'

const EKS = 'oidc.eks.ap-northeast-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE'
const GITHUB = 'token.actions.githubusercontent.com'
const ask = (host, condition) => openTrust({ kind: 'Federated', who: host === 'cognito-identity.amazonaws.com' ? host : `arn:aws:iam::222233334444:oidc-provider/${host}`, condition })?.rule
const like = (host, claim, value) => ({ StringLike: { [claim.includes(':') ? claim : `${host}:${claim}`]: value } })

// [제공자, 조건 이름, 걸리는 와일드카드, 제대로 제한한 값, 규칙]
const PROVIDERS = [
  [EKS, 'sub', 'system:serviceaccount:*', 'system:serviceaccount:payments:api', 'trust-eks'],
  ['oidc-eks.ap-northeast-2.api.aws/id/EXAMPLE', 'sub', 'system:serviceaccount:*:api', 'system:serviceaccount:payments:*', 'trust-eks'],
  [GITHUB, 'sub', 'repo:*', 'repo:acme/web:*', 'trust-github'],
  [GITHUB, 'job_workflow_ref', '*', 'acme/workflows/.github/workflows/deploy.yml@*', 'trust-github'],
  ['gitlab.com', 'sub', 'project_path:*', 'project_path:acme/*:ref_type:branch:ref:main', 'trust-oidc'],
  ['app.terraform.io', 'sub', 'organization:*:project:prod:*', 'organization:acme:project:prod:*', 'trust-oidc'],
  ['agent.buildkite.com', 'sub', 'organization:*', 'organization:acme:pipeline:*', 'trust-oidc'],
  ['oidc.codefresh.io', 'sub', 'account:*', 'account:0123456789abcdef:pipeline:*', 'trust-oidc'],
  ['studio.datachain.ai/api', 'sub', 'credentials:*', 'credentials:acme/*', 'trust-oidc'],
  ['oidc-configuration.audit-log.githubusercontent.com', 'sub', 'https://github.com/*', 'https://github.com/acme', 'trust-oidc'],
  ['vstoken.actions.githubusercontent.com', 'sub', 'repo:*', 'repo:acme/web:*', 'trust-oidc'],
  ['scalr.io', 'sub', 'account:*', 'account:acme:environment:*', 'trust-oidc'],
  ['tokens.cloud.shisho.dev', 'sub', '*', 'job:acme:*', 'trust-oidc'],
  ['proidc.upbound.io', 'sub', 'mcp:*', 'mcp:acme/prod:*', 'trust-oidc'],
  ['cognito-identity.amazonaws.com', 'aud', 'ap-northeast-2:*', 'ap-northeast-2:00000000-0000-0000-0000-000000000000', 'trust-oidc'],
  ['api.pulumi.com/oidc', 'aud', '*', 'acme', 'trust-oidc'],
  ['sandboxes.cloud', 'aud', '*', 'acme', 'trust-oidc'],
  ['oidc.vercel.com', 'aud', 'https://vercel.com/*', 'https://vercel.com/acme', 'trust-oidc'],
  ['sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d', 'sts:RoleSessionName', 'MicrosoftSentinel_*', 'MicrosoftSentinel_00000000', 'trust-oidc'],
  ['rh-oidc.s3.us-east-1.amazonaws.com/22ejnvnnturfmt6km08idd0nt4hekbn7', 'sub', 'system:serviceaccount:*', 'system:serviceaccount:acme:turbonomic', 'trust-oidc'],
]
for (const [host, claim, wide, narrow, rule] of PROVIDERS) test(`${host.split('/id/')[0]} ${claim}: 없으면, 와일드카드면 걸리고 제한하면 걸리지 않는다`, () => {
  assert.equal(ask(host), rule)
  assert.equal(ask(host, { StringEquals: { [`${host}:other`]: 'x' } }), rule)
  assert.equal(ask(host, like(host, claim, wide)), rule)
  assert.equal(ask(host, like(host, claim, [narrow, wide])), rule)
  assert.equal(ask(host, like(host, claim, narrow)), undefined)
})

test('GitHub: 조직을 정하지 않는 값은 걸린다', () => {
  for (const sub of ['repo:acme*', 'repo:*/web:*', 'environment:prod', '*:acme/web']) assert.equal(ask(GITHUB, like(GITHUB, 'sub', sub)), 'trust-github', sub)
  for (const sub of ['repo:acme/*', 'repo:acme@1234/web@5678:ref:refs/heads/main', 'repository_owner:acme:*']) assert.equal(ask(GITHUB, like(GITHUB, 'sub', sub)), undefined, sub)
  assert.equal(ask(GITHUB, { StringEquals: { [`${GITHUB}:sub`]: 'environment:prod' } }), 'trust-github')
  assert.equal(ask(GITHUB, { StringNotEquals: { [`${GITHUB}:sub`]: 'repo:acme/web' } }), 'trust-github')
  assert.equal(ask(GITHUB, { StringLikeIfExists: { [`${GITHUB}:job_workflow_ref`]: 'acme/*' } }), 'trust-github')
  assert.equal(ask(GITHUB, { StringEquals: { [`${GITHUB}:repository_owner_id`]: '1234' } }), undefined)
})

test('제공자 주소가 /로 끝나도 같은 제공자로 본다', () => assert.equal(ask('sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d/'), 'trust-oidc'))

test('표에 없는 제공자는 판정하지 않는다', () => assert.equal(ask('gitlab.example.com'), undefined))

test('신뢰 정책이 열린 Role은 관리자급이면 즉시 확인이고, IRSA와 Pod Identity는 컴퓨트로 이어진다', () => {
  const r = run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), {}, 'acme-lab')
  const { compute } = JSON.parse(readFileSync(join(r.dir, 'map.json'), 'utf8'))
  const find = (name, rule) => r.findings.find((f) => f.principal.endsWith(`/${name}`) && f.rule === rule)
  const names = (role) => compute.filter((c) => c.role.endsWith(`/${role}`)).map((c) => [c.type, c.name, c.note].filter(Boolean).join(' '))
  assert.equal(find('eks-any-pod', 'trust-eks').severity, 'medium')
  assert.equal(find('eks-any-pod-admin', 'trust-eks').severity, 'high')
  assert.equal(find('eks-any-pod-admin', 'power-admin').severity, 'high')
  assert.equal(find('gitlab-any-admin', 'trust-oidc').severity, 'high')
  assert.equal(find('eks-one-team', 'trust-eks'), undefined)
  assert.deepEqual(names('eks-any-pod'), ['EKS *'])
  assert.deepEqual(names('eks-one-team'), ['EKS team-a/*', 'EKS team-b/api'])
  assert.deepEqual(names('pod-identity'), ['EKS web/api (lab)'])
  assert.deepEqual(names('unrelated'), ['EKS web/api (lab) target'])
  assert.equal(new Set(compute.map((c) => c.id)).size, compute.length)
  assert.deepEqual(r.notRead, [])
})

test('EKS 권한이 없으면 그 부분만 조회 실패로 나온다', () => {
  const r = run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), { DEMO_DENY: 'eks' }, 'acme-lab')
  assert.deepEqual(r.notRead.map((n) => n.what.ko), ['EKS Pod Identity ap-northeast-2'])
  // Pod Identity를 신뢰하는 Role이 없는 계정에는 묻지도 않는다
  assert.ok(!run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), { DEMO_DENY: 'eks' }, 'acme-shared').notRead.some((n) => n.what.ko.startsWith('EKS')))
})

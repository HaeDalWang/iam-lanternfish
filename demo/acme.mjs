// 가상 회사 "acme". 계정 번호와 이름은 모두 지어냈다. 관리형 정책 문서만 AWS가 공개한 실제 내용이다.
// 작업이 많은 ReadOnlyAccess, ViewOnlyAccess, SecurityAudit, AmazonECS_FullAccess는 이 도구의 판정과 관련된 작업만 골라 옮겼다(Sid: Excerpt).
import { readFileSync, readdirSync } from 'node:fs'

const PROD = '111122223333', SHARED = '444455556666', LAB = '222233334444', REACH = '333344445555', PATHS = '555566667777', UNTRUSTED = '666677778888', OTHER = '999900001111', PAIRS = '121234345656', PARTNER = '777788889999', MONITORING = '888877776666'
const MANAGER = '101010101010', TEAM = '131313131313', LISTED = '141414141414', LARGE = '151515151515', QUIET = '161616161616'
const REGION = 'ap-northeast-2'
const ago = (days) => new Date(Date.now() - days * 864e5).toISOString()
const dir = new URL('./policies/', import.meta.url)
/** 공개된 권한 상승 경로. 출처는 이 파일 안에 있다. */
export const { paths } = JSON.parse(readFileSync(new URL('../tools/pathfinding/paths.json', import.meta.url), 'utf8'))
export const policyDocs = readdirSync(dir).map((f) => {
  const [, path, version] = f.match(/^(.*)\.(v\d+)\.json$/)
  const name = path.replace(/^(service-role|job-function)_/, '$1/')
  return { Arn: `arn:aws:iam::aws:policy/${name}`, PolicyName: name.split('/').at(-1), DefaultVersionId: version, Document: JSON.parse(readFileSync(new URL(f, dir), 'utf8')) }
})

const doc = (...Statement) => ({ Version: '2012-10-17', Statement })
const allow = (Action, Resource = '*', Condition) => ({ Effect: 'Allow', Action, Resource, ...(Condition && { Condition }) })
const trust = (Principal, Condition, Action = 'sts:AssumeRole') => ({ Effect: 'Allow', Principal, Action, ...(Condition && { Condition }) })
const service = (name) => trust({ Service: `${name}.amazonaws.com` })
const root = (id) => trust({ AWS: `arn:aws:iam::${id}:root` })
const allBut = (Action, ...NotResource) => ({ Effect: 'Allow', Action, NotResource })
const deny = (Action, Resource = '*', Condition) => ({ ...allow(Action, Resource, Condition), Effect: 'Deny' })
const managed = (names) => names.map((n) => ({ PolicyName: n.split('/').at(-1), PolicyArn: `arn:aws:iam::aws:policy/${n}` }))

function account(id, { users = [], groups = [], roles = [], policies = [] }) {
  const own = (names) => names.map((n) => ({ PolicyName: n, PolicyArn: `arn:aws:iam::${id}:policy/${n}` })) // 고객 관리형 정책
  const role = ({ name, path = '/', trusts, use = [], useOwn = [], boundary, inline, last, created = 400 }) => {
    const Arn = `arn:aws:iam::${id}:role${path}${name}`
    return {
      Path: path, RoleName: name, RoleId: `AROA${name}`, Arn, CreateDate: ago(created), AssumeRolePolicyDocument: doc(...trusts),
      InstanceProfileList: trusts.some((t) => t.Principal.Service === 'ec2.amazonaws.com') ? [{ Arn: `arn:aws:iam::${id}:instance-profile/${name}` }] : [],
      RolePolicyList: inline ? [{ PolicyName: `${name}-policy`, PolicyDocument: doc(...inline) }] : [],
      AttachedManagedPolicies: [...managed(use), ...own(useOwn)], Tags: [], ...(boundary && { PermissionsBoundary: { PermissionsBoundaryType: 'Policy', PermissionsBoundaryArn: `arn:aws:iam::${id}:policy/${boundary}` } }), RoleLastUsed: last == null ? {} : { LastUsedDate: ago(last), Region: REGION },
    }
  }
  return {
    UserDetailList: users.map(({ name, group, inline }) => ({
      Path: '/', UserName: name, UserId: `AIDA${name}`, Arn: `arn:aws:iam::${id}:user/${name}`, CreateDate: ago(600), GroupList: group ? [group] : [],
      AttachedManagedPolicies: [], UserPolicyList: inline ? [{ PolicyName: `${name}-policy`, PolicyDocument: doc(...inline) }] : [], Tags: [],
    })),
    GroupDetailList: groups.map(({ name, use = [], useOwn = [], inline }) => ({ Path: '/', GroupName: name, GroupId: `AGPA${name}`, Arn: `arn:aws:iam::${id}:group/${name}`, CreateDate: ago(700), GroupPolicyList: inline ? [{ PolicyName: `${name}-policy`, PolicyDocument: doc(...inline) }] : [], AttachedManagedPolicies: [...managed(use), ...own(useOwn)] })),
    RoleDetailList: roles.map(role),
    // versions의 첫 번째가 지금 쓰는 버전이다
    Policies: policies.map(({ name, versions }) => ({ Arn: `arn:aws:iam::${id}:policy/${name}`, PolicyName: name, Path: '/', DefaultVersionId: `v${versions.length}`,
      PolicyVersionList: versions.map((st, i) => ({ VersionId: `v${versions.length - i}`, IsDefaultVersion: i === 0, Document: doc(...st) })) })),
  }
}

const cdk = (kind, id) => `cdk-hnb659fds-${kind}-role-${id}-${REGION}`
const oidc = (id, host) => ({ Federated: `arn:aws:iam::${id}:oidc-provider/${host}` })
const web = 'sts:AssumeRoleWithWebIdentity'
const CLUSTER = `oidc.eks.${REGION}.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE`
/** IRSA 신뢰 정책. subject가 없으면 서비스 어카운트를 제한하지 않은 것이다. */
const irsa = (id, subject, op = 'StringEquals') => trust(oidc(id, CLUSTER), { StringEquals: { [`${CLUSTER}:aud`]: 'sts.amazonaws.com' }, ...(subject && { [op]: { [`${CLUSTER}:aud`]: 'sts.amazonaws.com', [`${CLUSTER}:sub`]: subject } }) }, web)
const podIdentity = trust({ Service: 'pods.eks.amazonaws.com' }, undefined, ['sts:AssumeRole', 'sts:TagSession'])

/** 액세스 키. used가 없으면 쓴 기록이 없는 것이다. 비밀값 검사에 걸리지 않게 실제 키의 앞 글자(AKIA)를 쓰지 않는다. */
const key = (tail, created, used, status = 'Active') => ({ id: `DEMOACCESSKEY000${tail}`, status, created: ago(created),
  used: used == null ? { ServiceName: 'N/A', Region: 'N/A' } : { LastUsedDate: ago(used), ServiceName: 's3', Region: REGION } })

/** step 1은 지난 점검, 그 뒤는 이번 점검. 둘의 차이가 "신규"와 "해소"로 나온다. */
export function accounts(step) {
  const before = step === '1'
  return {
    'acme-prod': {
      id: PROD,
      keys: { 'minji.ops': [key('7Q2M', 412, 1), key('K8PD', 640, null, 'Inactive')], 'billing-export': [key('3XWR', 20, 2)] },
      iam: account(PROD, {
        users: [
          { name: 'minji.ops', group: 'admins' },
          { name: 'billing-export', inline: [allow(['s3:GetObject', 's3:ListBucket'], ['arn:aws:s3:::acme-billing', 'arn:aws:s3:::acme-billing/*'])] },
        ],
        groups: [{ name: 'admins', use: ['AdministratorAccess'] }],
        roles: [
          { name: cdk('cfn-exec', PROD), trusts: [service('cloudformation')], use: ['AdministratorAccess'], last: 12 },
          { name: cdk('deploy', PROD), trusts: [root(PROD), root(SHARED)], last: 12, inline: [
            allow(['cloudformation:CreateStack', 'cloudformation:UpdateStack', 'cloudformation:DescribeStacks', 'cloudformation:DeleteStack']),
            allow('iam:PassRole', `arn:aws:iam::${PROD}:role/${cdk('cfn-exec', PROD)}`),
          ] },
          ...(before ? [] : [{ name: 'partner-support', trusts: [root(PARTNER)], use: ['PowerUserAccess'], created: 20, last: 3 }]),
          { name: 'web-server', trusts: [service('ec2')], use: ['AmazonSSMManagedInstanceCore', 'CloudWatchAgentServerPolicy'], last: 0, inline: [allow(['s3:GetObject'], 'arn:aws:s3:::acme-web-assets/*')] },
          { name: 'batch-runner', trusts: [service('ec2')], last: 0, inline: [
            allow(['lambda:CreateFunction', 'lambda:InvokeFunction', 'lambda:UpdateFunctionCode']), allow('iam:PassRole'),
            allow(['s3:GetObject', 's3:PutObject', 's3:DeleteObject'], 'arn:aws:s3:::acme-batch/*'),
          ] },
          { name: 'data-migration-lambda', trusts: [service('lambda')], use: ['AdministratorAccess'], last: 210 },
          { name: 'order-api-task', trusts: [service('ecs-tasks')], last: 0, inline: [
            allow(['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:Query'], `arn:aws:dynamodb:${REGION}:${PROD}:table/orders`),
            allow('secretsmanager:GetSecretValue', `arn:aws:secretsmanager:${REGION}:${PROD}:secret:order-api/*`),
          ] },
          { name: 'ecs-task-execution', trusts: [service('ecs-tasks')], use: ['service-role/AmazonECSTaskExecutionRolePolicy'], last: 0 },
          { name: 'order-events-lambda', trusts: [service('lambda')], use: ['service-role/AWSLambdaBasicExecutionRole'], last: 0, inline: [allow('secretsmanager:GetSecretValue')] },
          { name: 'thumbnail-lambda', trusts: [service('lambda')], use: ['service-role/AWSLambdaBasicExecutionRole'], last: 1, inline: [allow(['s3:GetObject', 's3:PutObject'], 'arn:aws:s3:::acme-images/*')] },
          { name: 'github-deploy', last: 1, trusts: [trust(oidc(PROD, 'token.actions.githubusercontent.com'), { StringEquals: { 'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com' } }, web)], inline: [allow(['s3:PutObject', 's3:DeleteObject'], 'arn:aws:s3:::acme-web-assets/*'), allow('cloudfront:CreateInvalidation')] },
          { name: 'terraform-cloud', last: 2, trusts: [trust(oidc(PROD, 'app.terraform.io'), { StringLike: { 'app.terraform.io:sub': 'organization:acme:project:prod:*' } }, web)], use: ['AdministratorAccess'] },
          { name: 'monitoring-integration', last: 0, trusts: [trust({ AWS: `arn:aws:iam::${MONITORING}:root` }, { StringEquals: { 'sts:ExternalId': 'demo-external-id' } })], inline: [allow(['cloudwatch:GetMetricData', 'cloudwatch:ListMetrics', 'ec2:DescribeInstances', 'tag:GetResources'])] },
          { name: 'customer-onboarding', last: 1, trusts: [service('lambda')], inline: [allow(['iam:CreateRole', 'iam:AttachRolePolicy'], `arn:aws:iam::${PROD}:role/tenant-*`)] },
          { name: 'break-glass', last: 60, trusts: [trust({ AWS: `arn:aws:iam::${PROD}:user/minji.ops` })], inline: [allow('*', '*', { Bool: { 'aws:MultiFactorAuthPresent': 'true' } })] },
          { name: 'external-dns', last: 0, trusts: [irsa(PROD, 'system:serviceaccount:kube-system:external-dns')], inline: [allow('route53:ChangeResourceRecordSets', 'arn:aws:route53:::hostedzone/Z0EXAMPLE')] },
          { name: 'log-shipper', last: 0, trusts: [irsa(PROD, 'system:serviceaccount:*', 'StringLike')], inline: [allow('s3:PutObject', 'arn:aws:s3:::acme-logs/*')] },
          { name: 'payments-api', last: 0, trusts: [podIdentity], inline: [allow('dynamodb:GetItem', `arn:aws:dynamodb:${REGION}:${PROD}:table/payments`)] },
          { name: 'legacy-report', trusts: [service('lambda')], last: 480, inline: [allow('s3:GetObject', 'arn:aws:s3:::acme-reports/*')] },
          { name: 'old-backup', trusts: [service('backup')], inline: [allow(['backup:StartBackupJob'])] },
          // 읽기 전용이라고 다 같지 않다: 데이터까지 읽음, 설정만 읽음, GetObject만 막음
          { name: 'support-readonly', trusts: [root(PROD)], use: ['ReadOnlyAccess'], last: 4 },
          { name: 'cost-viewer', trusts: [root(PROD)], use: ['job-function/ViewOnlyAccess'], last: 2 },
          { name: 'audit-no-files', trusts: [root(PROD)], use: ['ReadOnlyAccess'], last: 9, inline: [deny('s3:GetObject')] },
          { name: 'AWSServiceRoleForSupport', path: '/aws-service-role/support.amazonaws.com/', trusts: [service('support')], last: 5 },
        ],
      }),
      ec2: { [REGION]: [
        { id: 'i-0a1b2c3d4e5f60001', n: 'web-1', s: 'running', p: `arn:aws:iam::${PROD}:instance-profile/web-server` },
        { id: 'i-0a1b2c3d4e5f60002', n: 'web-2', s: 'running', p: `arn:aws:iam::${PROD}:instance-profile/web-server` },
        { id: 'i-0a1b2c3d4e5f60003', n: 'batch-1', s: 'running', p: `arn:aws:iam::${PROD}:instance-profile/batch-runner` },
      ] },
      config: { [REGION]: {
        lambda: [['order-events', 'order-events-lambda'], ['thumbnail', 'thumbnail-lambda'], ['migrate-orders-2025', 'data-migration-lambda']].map(([resourceName, r]) => ({ resourceName, configuration: { role: `arn:aws:iam::${PROD}:role/${r}` } })),
        ecs: [{ resourceId: `arn:aws:ecs:${REGION}:${PROD}:task-definition/order-api:42`, configuration: { TaskRoleArn: `arn:aws:iam::${PROD}:role/order-api-task`, ExecutionRoleArn: `arn:aws:iam::${PROD}:role/ecs-task-execution` } }],
      } },
      eks: { [REGION]: { 'acme-cluster': [{ ns: 'payments', sa: 'payments-api', role: `arn:aws:iam::${PROD}:role/payments-api` }] } },
      trail: { [REGION]: [
        ...Array.from({ length: 6 }, () => event('AssumeRole', PROD, 'partner-support', { type: 'AWSAccount', accountId: PARTNER })),
        ...Array.from({ length: 9 }, () => event('AssumeRole', PROD, cdk('deploy', PROD), { type: 'AssumedRole', sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${SHARED}:role/ci-runner` } } })),
        ...Array.from({ length: 40 }, () => event('AssumeRole', PROD, 'order-events-lambda', { type: 'AWSService', invokedBy: 'lambda.amazonaws.com' })),
        ...Array.from({ length: 14 }, () => event('AssumeRoleWithWebIdentity', PROD, 'github-deploy', { type: 'WebIdentityUser', userName: 'repo:acme/web:ref:refs/heads/main' })),
      ] },
    },
    'acme-shared': {
      id: SHARED,
      iam: account(SHARED, {
        roles: [
          { name: 'ci-runner', trusts: [service('ec2')], use: ['AmazonSSMManagedInstanceCore'], last: 0, inline: [allow('sts:AssumeRole', `arn:aws:iam::${PROD}:role/cdk-hnb659fds-*`), allow(['ecr:GetAuthorizationToken', 'ecr:PutImage'])] },
          { name: 'AWSReservedSSO_Admin_0123456789abcdef', path: '/aws-reserved/sso.amazonaws.com/', trusts: [trust({ Federated: `arn:aws:iam::${SHARED}:saml-provider/AWSSSO_DO_NOT_DELETE` }, { StringEquals: { 'SAML:aud': 'https://signin.aws.amazon.com/saml' } }, 'sts:AssumeRoleWithSAML')], use: ['AdministratorAccess'], last: 0 },
          { name: 'log-archive', trusts: [service('lambda')], use: ['service-role/AWSLambdaBasicExecutionRole'], last: 0, inline: [allow(['s3:PutObject'], 'arn:aws:s3:::acme-log-archive/*')] },
          // 빈 Condition은 조건이 없는 것과 같다. '조건부'로 판정하면 안 된다.
          ...(before ? [{ name: 'temp-debug', trusts: [trust({ AWS: `arn:aws:iam::${PARTNER}:root` }, {})], last: 40, inline: [allow('logs:FilterLogEvents')] }] : []),
          { name: 'old-jenkins', trusts: [service('ec2')], last: 390, inline: [allow('ssm:GetParameter')] },
        ],
      }),
      ec2: { [REGION]: [{ id: 'i-0a1b2c3d4e5f60004', n: 'ci-1', s: 'running', p: `arn:aws:iam::${SHARED}:instance-profile/ci-runner` }] },
      config: {}, trail: {},
    },
    'acme-lab': lab(),
    'acme-reach': reachLab(),
    'acme-paths': pathsLab(PATHS),
    'acme-untrusted': pathsLab(UNTRUSTED, { isTrusted: false, passes: '*' }),
    'acme-other': pathsLab(OTHER, { passes: 'other-' }),
    'acme-pairs': pairsLab(),
    ...organizationLab(),
    // 위험이 하나도 없고 모두 읽히는 계정. DEMO_QUIET이 medium이나 high면 그만큼 위험한 Role이 된다.
    'acme-quiet': { id: QUIET, trail: {}, ec2: {}, config: { [REGION]: { lambda: [], ecs: [] } }, iam: account(QUIET, { roles: [
      { name: 'web', trusts: [service('ec2'), ...(process.env.DEMO_QUIET === 'high' ? [trust({ AWS: '*' })] : [])], last: 1, inline: [process.env.DEMO_QUIET ? allow('s3:GetObject') : allow('s3:GetObject', 'arn:aws:s3:::acme-web/*')] },
    ] }) },
    'acme-large': { id: LARGE, config: {}, trail: {}, ec2: {}, iam: account(LARGE, { roles: manyRoles() }) },
  }
}

/** 판정마다 걸리는 예와 걸리지 않는 예. 테스트에서만 읽는다: --profiles acme-lab */
function lab() {
  const own = (type, name) => `arn:aws:iam::${LAB}:${type}/${name}`
  const mfa = { Bool: { 'aws:MultiFactorAuthPresent': 'true' } }
  const only = (name, ...inline) => ({ name, trusts: [service('ec2')], last: 1, inline })
  return {
    id: LAB,
    rootKey: true,
    keys: { 'admin.kim': [key('AAA1', 91), key('AAA2', 89, 3)], 'dev.lee': [key('BBB1', 400, 200, 'Inactive')], 'join-admins': [key('CCC1', 365, 30)] },
    iam: account(LAB, {
      users: [
        { name: 'admin.kim', group: 'admins' },
        { name: 'dev.lee', group: 'developers', inline: [allow('iam:CreatePolicyVersion', own('policy', 'team-policy'))] },
        { name: 'join-admins', inline: [allow('iam:AddUserToGroup', own('group', 'admins'))] },
        { name: 'join-readers', inline: [allow('iam:AddUserToGroup', own('group', 'readers'))] },
        { name: 'join-user-admins', inline: [allow('iam:AddUserToGroup', own('group', 'user-admins'))] },
        { name: 'join-mfa-admins', inline: [allow('iam:AddUserToGroup', own('group', 'mfa-admins'))] },
        // 자기 키만 바꾸는 흔한 자가 관리 정책. 권한이 올라가지 않는다.
        { name: 'self-service', inline: [allow(['iam:CreateAccessKey', 'iam:UpdateLoginProfile'], 'arn:aws:iam::*:user/${aws:username}')] },
        { name: 'self-attach', inline: [allow('iam:AttachUserPolicy', 'arn:aws:iam::*:user/${aws:username}')] },
      ],
      groups: [{ name: 'admins', use: ['AdministratorAccess'] }, { name: 'developers', useOwn: ['team-policy'] }, { name: 'readers', use: ['CloudWatchAgentServerPolicy'] },
        { name: 'user-admins', inline: [allow('iam:AttachUserPolicy', own('user', '*'))] }, { name: 'mfa-admins', inline: [allow('*', '*', mfa)] }],
      policies: [
        { name: 'team-policy', versions: [[allow('ec2:DescribeInstances')]] },
        { name: 'shrunk-policy', versions: [[allow(['iam:SetDefaultPolicyVersion'], own('policy', 'shrunk-policy'))], [allow('*')]] },
        { name: 's3-boundary', versions: [[allow('s3:*'), allow(['iam:PutRolePolicy', 'iam:DeleteRolePermissionsBoundary'], [own('role', 'capped'), own('role', 'drops-boundary')])]] },
        // 경계를 스스로 떼거나 고칠 수 있으면 경계가 막지 못한다
        { name: 'loose-boundary', versions: [[allow('s3:*'), allow('iam:DeleteRolePermissionsBoundary', [own('role', 'unlocks-itself'), own('role', 'unlocks-nothing')]), allow('iam:CreatePolicyVersion', own('policy', 'loose-boundary'))]] },
        { name: 'tight-boundary', versions: [[allow('s3:*'), allow('iam:PutRolePolicy', own('role', 'really-capped'))]] },
        { name: 'one-version', versions: [[allow(['iam:SetDefaultPolicyVersion'], own('policy', 'one-version'))]] },
      ],
      roles: [
        { name: 'lambda-admin', trusts: [service('lambda')], use: ['AdministratorAccess'], last: 1 },
        // 백로그 1번 표의 Role
        only('all-role-arn', allow(['iam:AttachRolePolicy', 'iam:PutRolePolicy'], own('role', '*'))),
        only('edits-self', allow('iam:PutRolePolicy', own('role', 'edits-self'))),
        only('login-profile', allow(['iam:CreateLoginProfile', 'iam:UpdateLoginProfile'])),
        only('group-policy', allow(['iam:AttachGroupPolicy', 'iam:PutGroupPolicy'])),
        only('set-default-version', allow('iam:SetDefaultPolicyVersion')),
        only('pass-all-but-bucket', allBut(['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction'], 'arn:aws:s3:::acme-logs')),
        only('all-secret-arn', allow('secretsmanager:GetSecretValue', 'arn:aws:secretsmanager:*:*:secret:*')),
        only('parameter-history', allow('ssm:GetParameterHistory')),
        // 대상이 좁아도 이어지는 Role
        only('edits-next', allow('iam:AttachRolePolicy', own('role', 'next')), allow('sts:AssumeRole', own('role', 'next'))),
        { name: 'next', trusts: [root(LAB)], last: 1 },
        only('takes-admin-user', allow('iam:CreateAccessKey', own('user', 'admin.kim'))),
        only('retrusts-admin', allow('iam:UpdateAssumeRolePolicy', own('role', 'lambda-admin'))),
        only('makes-role', allow(['iam:CreateRole', 'iam:AttachRolePolicy'], own('role', 'app-*'))),
        { ...only('rolls-back'), useOwn: ['shrunk-policy'] },
        // 조건이 맞을 때 관리자
        only('assumes-mfa-admin', allow('sts:AssumeRole', own('role', 'mfa-target'))),
        { name: 'mfa-target', trusts: [root(LAB)], last: 1, inline: [allow('*', '*', mfa)] },
        only('mfa-admin', allow('*', '*', mfa)),
        only('mfa-deny-admin', allow('*'), deny('*', '*', { BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } })),
        only('region-iam', allow('iam:*', '*', { StringEquals: { 'aws:RequestedRegion': 'us-east-1' } })),
        { ...only('drops-boundary', allow(['iam:PutRolePolicy', 'iam:DeleteRolePermissionsBoundary'], own('role', 'drops-boundary'))), boundary: 's3-boundary' },
        // 신뢰 정책
        { name: 'anyone', trusts: [trust('*')], last: 1 },
        { name: 'anyone-with-key', trusts: [trust('*', { StringEquals: { 'sts:ExternalId': 'demo-external-id' } })], last: 1 },
        { name: 'eks-any-pod', trusts: [irsa(LAB)], last: 1 },
        { name: 'eks-any-pod-admin', trusts: [irsa(LAB, 'system:serviceaccount:*:deployer', 'StringLike')], use: ['AdministratorAccess'], last: 1 },
        { name: 'eks-one-team', trusts: [irsa(LAB, ['system:serviceaccount:team-a:*', 'system:serviceaccount:team-b:api'], 'StringLike')], last: 1 },
        { name: 'gitlab-any-admin', trusts: [trust(oidc(LAB, 'gitlab.com'), { StringEquals: { 'gitlab.com:aud': 'https://gitlab.com' } }, web)], use: ['AdministratorAccess'], last: 1 },
        { name: 'pod-identity', trusts: [podIdentity], last: 1 },
        // 데이터를 전부 읽는 Role
        { ...only('data-on-server', allow('s3:GetObject', 'arn:aws:s3:::*/*')) },
        only('data-if-mfa', allow('s3:GetObject', '*', mfa), allow('sqs:ReceiveMessage')),
        only('data-only-if-mfa', allow('dynamodb:Scan', '*', mfa)),
        only('files-all-denied', allow('s3:Get*'), deny(['s3:GetObject', 's3:GetObjectVersion'])),
        only('one-bucket-denied', allow('s3:GetObject'), deny('s3:GetObject', 'arn:aws:s3:::acme-billing/*')),
        only('files-if-region', allow(['s3:GetObject', 's3:GetObjectVersion']), deny('s3:GetObject', '*', { StringNotEquals: { 'aws:RequestedRegion': REGION } })),
        { ...only('object-arn-denied', deny('s3:GetObject', 'arn:aws:s3:::*/*')), use: ['AmazonS3ReadOnlyAccess'] },
        { ...only('object-arns-denied', deny(['s3:GetObject', 's3:GetObjectVersion'], 'arn:aws:s3:::*')), use: ['AmazonS3ReadOnlyAccess'] },
        only('all-log-groups', allow('logs:FilterLogEvents', 'arn:aws:logs:*:*:log-group:*:*')),
        only('log-insights', allow(['logs:StartQuery', 'logs:GetQueryResults'])),
        only('table-batches', allow('dynamodb:BatchGetItem')),
        only('lambda-versions', allow('lambda:ListVersionsByFunction')),
        only('moves-to-reader', allow('sts:AssumeRole', own('role', 'next-reader'))),
        { name: 'next-reader', trusts: [root(LAB)], use: ['AmazonS3ReadOnlyAccess'], last: 1 },
        { ...only('auditor'), use: ['SecurityAudit'] },
        { ...only('s3-readonly'), use: ['AmazonS3ReadOnlyAccess'] },
        only('settings-on-server', allow('ecs:DescribeTaskDefinition')),
        // 걸리지 않아야 하는 Role
        only('one-bucket', allow(['s3:GetObject', 's3:GetObjectVersion'], 'arn:aws:s3:::acme-billing/*'), allow('dynamodb:Query', `arn:aws:dynamodb:${REGION}:${LAB}:table/orders`)),
        only('one-log-group', allow('logs:FilterLogEvents', `arn:aws:logs:${REGION}:${LAB}:log-group:/app/orders:*`)),
        only('starts-query', allow('logs:StartQuery')),
        only('lists-buckets', allow(['s3:ListAllMyBuckets', 's3:ListBucket', 'lambda:GetPolicy'])),
        { ...only('capped', allow('iam:PutRolePolicy', own('role', 'capped'))), boundary: 's3-boundary' },
        { ...only('unlocks-itself', allow('*')), boundary: 'loose-boundary' },
        { ...only('rewrites-boundary', allow('*')), boundary: 'loose-boundary' },
        { ...only('unlocks-nothing', allow(['s3:*', 'iam:DeleteRolePermissionsBoundary'])), boundary: 'loose-boundary' },
        { ...only('really-capped', allow('iam:PutRolePolicy', own('role', 'really-capped'))), boundary: 'tight-boundary' },
        { ...only('capped-admin', allow('*')), boundary: 'tight-boundary' },
        only('makes-role-denied', allow(['iam:CreateRole', 'iam:AttachRolePolicy']), deny('iam:AttachRolePolicy', own('role', '*'))),
        only('makes-role-elsewhere', allow(['iam:CreateRole', 'iam:AttachRolePolicy'], `arn:aws:iam::${PARTNER}:role/*`)),
        only('edits-one-other', allow(['iam:AttachRolePolicy', 'iam:PutRolePolicy'], own('role', 'unrelated'))),
        only('unrelated', allow('ec2:DescribeInstances')),
        only('one-secret', allow('secretsmanager:GetSecretValue', `arn:aws:secretsmanager:${REGION}:${LAB}:secret:app/*`)),
        only('other-account-roles', allow('iam:PutRolePolicy', `arn:aws:iam::${PARTNER}:role/*`)),
        only('all-but-roles', allBut('iam:AttachRolePolicy', own('role', '*'))),
        only('denied-roles', allow('iam:AttachRolePolicy'), deny('iam:AttachRolePolicy', own('role', '*'))),
        only('remakes-existing', allow(['iam:CreateRole', 'iam:AttachRolePolicy'], own('role', 'unrelated'))),
        { ...only('nothing-to-roll-back'), useOwn: ['one-version'] },
      ],
    }),
    ec2: { [REGION]: ['data-on-server', 'data-only-if-mfa', 'settings-on-server'].map((name, i) => ({ id: `i-0a1b2c3d4e5f6100${i}`, n: name, s: 'running', p: `arn:aws:iam::${LAB}:instance-profile/${name}` })) },
    config: { [REGION]: { lambda: [], ecs: [] } }, trail: {},
    eks: { [REGION]: { lab: [{ ns: 'web', sa: 'api', role: own('role', 'pod-identity'), target: own('role', 'unrelated') }] } },
  }
}

/** 뚫렸을 때 어디까지 되는지의 예. 테스트에서만 읽는다: --profiles acme-reach */
function reachLab() {
  const arn = (service, rest) => `arn:aws:${service}:${REGION}:${REACH}:${rest}`
  const role = (name) => `arn:aws:iam::${REACH}:role/${name}`
  const only = (name, ...inline) => ({ name, trusts: [service('backup')], last: 1, inline })
  const on = (name, type) => ({ name, trusts: [service(type)], use: ['AdministratorAccess'], last: 1 })
  const mfa = { Bool: { 'aws:MultiFactorAuthPresent': 'true' } }
  return {
    id: REACH,
    iam: account(REACH, {
      users: [{ name: 'own-key', inline: [allow('iam:CreateAccessKey', 'arn:aws:iam::*:user/${aws:username}')] }],
      roles: [
        on('server-admin', 'ec2'), on('function-admin', 'lambda'), on('task-admin', 'ecs-tasks'), on('pull-image', 'ecs-tasks'),
        // 돌고 있는 컴퓨트의 Role을 얻는 길
        only('sends-command', allow('ssm:SendCommand')),
        only('opens-session', allow('ssm:StartSession', arn('ec2', 'instance/*'))),
        only('sends-no-document', allow('ssm:SendCommand', arn('ec2', 'instance/*'))),
        only('sends-elsewhere', allow('ssm:SendCommand', [arn('ec2', 'instance/i-0ffffffffffffffff'), 'arn:aws:ssm:*:*:document/*'])),
        only('sends-other-documents', allow('ssm:SendCommand'), deny('ssm:SendCommand', 'arn:aws:ssm:*:*:document/AWS-RunRemoteScript')),
        only('changes-code', allow('lambda:UpdateFunctionCode')),
        only('changes-and-runs-code', allow(['lambda:UpdateFunctionCode', 'lambda:InvokeFunction'], arn('lambda', 'function:billing'))),
        only('changes-other-code', allow(['lambda:UpdateFunctionCode', 'lambda:InvokeFunction'], arn('lambda', 'function:other'))),
        only('enters-task', allow('ecs:ExecuteCommand')),
        only('connects-by-key', allow('ec2-instance-connect:SendSSHPublicKey', arn('ec2', 'instance/*'))),
        only('connects-elsewhere', allow('ec2-instance-connect:SendSSHPublicKey', arn('ec2', 'instance/i-0ffffffffffffffff'))),
        only('changes-user-data', allow('ec2:ModifyInstanceAttribute', arn('ec2', 'instance/*'))),
        only('changes-other-user-data', allow('ec2:ModifyInstanceAttribute', arn('ec2', 'instance/i-0ffffffffffffffff'))),
        only('deploys', allow(['codedeploy:CreateDeployment', 'codedeploy:RegisterApplicationRevision'], arn('codedeploy', '*'))),
        only('redeploys', allow('codedeploy:CreateDeployment')),
        only('deploy-denied', allow(['codedeploy:CreateDeployment', 'codedeploy:RegisterApplicationRevision']), deny('codedeploy:CreateDeployment', 'arn:aws:codedeploy:*:*:deploymentgroup:*')),
        // 읽지 않는 리소스를 쓰거나 서비스에 넘겨서 Role을 얻는 길
        on('build-admin', 'codebuild'), on('stack-admin', 'cloudformation'), on('web-admin', 'tasks.apprunner'),
        only('starts-build', allow('codebuild:StartBuild', arn('codebuild', 'project/app'))),
        only('runs-change-set', allow(['cloudformation:CreateChangeSet', 'cloudformation:ExecuteChangeSet'])),
        only('makes-change-set', allow('cloudformation:CreateChangeSet')),
        // App Runner는 iam:PassedToService 값이 신뢰 정책에 적는 이름과 다르다
        only('passes-web', allow('apprunner:CreateService'), allow('iam:PassRole', role('web-admin'), { StringEquals: { 'iam:PassedToService': 'bullet.amazonaws.com' } })),
        only('passes-web-elsewhere', allow('apprunner:CreateService'), allow('iam:PassRole', role('web-admin'), { StringEquals: { 'iam:PassedToService': 'lambda.amazonaws.com' } })),
        only('passes-if-mfa', allow('glue:CreateJob'), allow('glue:StartJobRun', '*', mfa), allow('iam:PassRole', role('job-admin'))),
        only('job-deny-if-no-mfa', allow(['glue:CreateJob', 'glue:StartJobRun']), deny('glue:StartJobRun', 'arn:aws:glue:*:*:job/*', { BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } }), allow('iam:PassRole', role('job-admin'))),
        only('job-denied', allow(['glue:CreateJob', 'glue:StartJobRun']), deny('glue:StartJobRun', 'arn:aws:glue:*:*:job/*'), allow('iam:PassRole', role('job-admin'))),
        on('job-admin', 'glue'),
        only('creates-by-change-set', allow(['cloudformation:CreateChangeSet', 'cloudformation:ExecuteChangeSet']), allow('iam:PassRole', role('stack-admin'))),
        // 조건부 경로(CodeBuild)가 있어도, 조건 없이 되는 길(editor로 edited를 바꾸기)이 가려지면 안 된다
        only('edits-through', allow('sts:AssumeRole', [role('editor'), role('edited')]), allow('codebuild:StartBuild')),
        { name: 'editor', trusts: [root(REACH)], last: 1, inline: [allow('iam:AttachRolePolicy', role('edited'))] }, { name: 'edited', trusts: [root(REACH)], last: 1 },
        only('updates-service', allow(['ecs:RegisterTaskDefinition', 'ecs:UpdateService']), allow('iam:PassRole', role('task-admin'))),
        only('runs-pipeline', allow(['datapipeline:CreatePipeline', 'datapipeline:PutPipelineDefinition', 'datapipeline:ActivatePipeline']), allow('iam:PassRole', role('server-admin'))),
        on('notebook-admin', 'sagemaker'),
        only('opens-notebook', allow(['sagemaker:CreateNotebookInstance', 'sagemaker:CreatePresignedNotebookInstanceUrl']), allow('iam:PassRole', role('notebook-admin'))),
        on('runtime-admin', 'bedrock-agentcore'),
        only('opens-runtime', allow(['bedrock-agentcore:CreateAgentRuntime', 'bedrock-agentcore:InvokeAgentRuntimeCommandShell']), allow('iam:PassRole', role('runtime-admin'))),
        // 다섯 묶음
        only('nothing', allow('ec2:DescribeInstances')),
        only('hides-if-mfa', allow(['cloudtrail:StopLogging', 'guardduty:DeleteDetector'], '*', mfa)),
        only('deletes-one-bucket', allow('s3:DeleteObject', 'arn:aws:s3:::acme-billing/*')),
        only('delete-denied', allow('s3:DeleteObject', 'arn:aws:s3:::acme-billing/*'), deny('s3:DeleteObject', 'arn:aws:s3:::acme-*')),
        only('one-log-denied', allow('s3:DeleteObject', ['arn:aws:s3:::logs-?/*', 'arn:aws:s3:::logs-1/*']), deny('s3:DeleteObject', 'arn:aws:s3:::logs-1/?*')),
        only('deletes-by-tag', allow('s3:DeleteObject', 'arn:aws:s3:::data/${aws:PrincipalTag/team}/*')),
        only('role-own-key', allow('iam:CreateAccessKey', 'arn:aws:iam::*:user/${aws:username}')),
        only('deletes-keys', allow('kms:ScheduleKeyDeletion', arn('kms', 'key/*'))),
        only('shares-snapshots', allow('ec2:ModifySnapshotAttribute')),
        only('enters-unread-account', allow('sts:AssumeRole', `arn:aws:iam::${MONITORING}:role/reader`)),
        only('enters-any-account', allow('sts:AssumeRole', 'arn:aws:iam::*:role/deploy')),
        // 조치 명령을 만들지 않거나 다르게 만드는 Role
        { name: 'AWSReservedSSO_Admin_fedcba9876543210', path: '/aws-reserved/sso.amazonaws.com/', trusts: [root(REACH)], use: ['AdministratorAccess'], last: 1 },
        { name: 'AWSServiceRoleForLost', path: '/aws-service-role/lost.amazonaws.com/', trusts: [service('lost')], use: ['NotReadable'], last: 1 },
        { ...only('stopped', allow('*')), use: ['AWSDenyAll'] },
        // 외부에서 들어와 다른 Role로 넘어간다
        { name: 'vendor', trusts: [root(PARTNER)], last: 1, inline: [allow('sts:AssumeRole', `arn:aws:iam::${REACH}:role/file-reader`)] },
        { name: 'file-reader', trusts: [root(REACH)], use: ['AmazonS3ReadOnlyAccess'], last: 1 },
      ],
    }),
    ec2: { [REGION]: [{ id: 'i-0a1b2c3d4e5f62000', n: 'app-1', s: 'running', p: `arn:aws:iam::${REACH}:instance-profile/server-admin` }] },
    config: { [REGION]: {
      lambda: [{ resourceName: 'billing', configuration: { role: `arn:aws:iam::${REACH}:role/function-admin` } }],
      ecs: [{ resourceId: arn('ecs', 'task-definition/api:7'), configuration: { TaskRoleArn: `arn:aws:iam::${REACH}:role/task-admin`, ExecutionRoleArn: `arn:aws:iam::${REACH}:role/pull-image` } }],
    } },
    trail: {},
  }
}

/**
 * 공개된 권한 상승 경로마다 그 경로에 필요한 권한만 가진 사용자나 Role 하나. 이름이 경로 ID다. npm run coverage와 테스트에서 읽는다.
 * 서비스마다 그 서비스만 신뢰하는 관리자 Role(admin-*)과 권한 없는 Role(other-*)이 있다.
 * isTrusted가 false면 관리자 Role을 아무 경로에도 나오지 않는 서비스만 쓸 수 있다. passes는 PassRole 대상 이름의 앞부분이고 '*'면 제한이 없다.
 */
function pathsLab(id, { isTrusted = true, passes = 'admin-' } = {}) {
  const services = [...new Set(paths.map((p) => p.service).filter(Boolean))].map((s) => s.replace('.amazonaws.com', ''))
  const trusts = (s) => s === 'cognito-identity' ? trust({ Federated: 'cognito-identity.amazonaws.com' }, { StringEquals: { 'cognito-identity.amazonaws.com:aud': `${REGION}:00000000-0000-0000-0000-000000000000` } }, web) : service(s)
  const needs = (p) => {
    const others = p.actions.filter((a) => a !== 'iam:PassRole')
    return [allow(others), ...(others.length < p.actions.length ? [allow('iam:PassRole', passes === '*' ? '*' : `arn:aws:iam::${id}:role/${passes}${p.service.replace('.amazonaws.com', '')}`)] : [])]
  }
  // 자기 자신의 Role 정책을 바꾸는 경로는 사용자가 아니라 Role이어야 한다
  const isRole = (p) => ['iam-005', 'iam-009'].includes(p.id)
  const role = (s) => `arn:aws:iam::${id}:role/admin-${s}`
  const hasCompute = isTrusted && passes === 'admin-'
  return {
    id,
    iam: account(id, {
      users: paths.filter((p) => !isRole(p)).map((p) => ({ name: p.id, inline: needs(p) })),
      roles: [
        ...paths.filter(isRole).map((p) => ({ name: p.id, trusts: [service('backup')], last: 1, inline: needs(p) })),
        ...services.flatMap((s) => [{ name: `admin-${s}`, trusts: [isTrusted ? trusts(s) : service('backup')], use: ['AdministratorAccess'], last: 1 }, { name: `other-${s}`, trusts: [trusts(s)], last: 1 }]),
        { name: 'admin-assumable', trusts: [isTrusted ? root(id) : service('backup')], use: ['AdministratorAccess'], last: 1 },
      ],
    }),
    ec2: { [REGION]: hasCompute ? [{ id: 'i-0a1b2c3d4e5f63000', n: 'app-1', s: 'running', p: `arn:aws:iam::${id}:instance-profile/admin-ec2` }] : [] },
    config: { [REGION]: {
      lambda: hasCompute ? [{ resourceName: 'app', configuration: { role: role('lambda') } }] : [],
      ecs: hasCompute ? [{ resourceId: `arn:aws:ecs:${REGION}:${id}:task-definition/app:1`, configuration: { TaskRoleArn: role('ecs-tasks') } }] : [],
    } },
    trail: {},
  }
}
/** 대상마다 다른 조건이 붙은 정책의 예. 테스트에서만 읽는다: --profiles acme-pairs */
function pairsLab() {
  const role = (name) => `arn:aws:iam::${PAIRS}:role/${name}`
  const only = (name, ...inline) => ({ name, trusts: [service('backup')], last: 1, inline })
  const on = (name, type) => ({ name, trusts: [service(type)], use: ['AdministratorAccess'], last: 1 })
  const to = (...names) => ({ StringEquals: { 'iam:PassedToService': names.map((n) => `${n}.amazonaws.com`) } })
  const runs = allow(['ec2:RunInstances', 'lambda:CreateFunction', 'lambda:InvokeFunction'])
  const mfa = { Bool: { 'aws:MultiFactorAuthPresent': 'true' } }
  const notFrom = (name) => deny('iam:PutRolePolicy', '*', { StringNotLike: { 'aws:PrincipalArn': role(name) } })
  const recentDeny = (name) => deny('iam:PutRolePolicy', role(name), { NumericGreaterThanIfExists: { 'aws:MultiFactorAuthAge': '3600' } })
  return {
    id: PAIRS,
    iam: account(PAIRS, {
      policies: [{ name: 'tasks-only', versions: [[allow(['ec2:*', 'ecs:*']), allow('iam:PassRole', '*', { StringLike: { 'iam:PassedToService': 'ecs-tasks.amazonaws.com' } })]] },
        { name: 'server-only', versions: [[allow(['ec2:*', 'lambda:*']), allow('iam:PassRole', role('server-*'))]] },
        { name: 'all-but-roles', versions: [[allBut('iam:*', role('*'))]] },
        { name: 'ec2-wildcard', versions: [[allow(['ec2:*', 'lambda:*']), allow('iam:PassRole', '*', { StringLike: { 'iam:PassedToService': 'ec2.*' } })]] }],
      roles: [
        on('server-admin', 'ec2'), on('ecsInstanceRole-admin', 'ec2'), on('task-admin', 'ecs-tasks'), on('function-admin', 'lambda'),
        { name: 'ecs-full', trusts: [service('backup')], use: ['AmazonECS_FullAccess'], last: 1 },
        { name: 'ecs-full-capped', trusts: [service('backup')], use: ['AmazonECS_FullAccess'], boundary: 'tasks-only', last: 1 },
        { ...only('ecs-full-denied', deny('iam:PassRole', role('task-admin'))), use: ['AmazonECS_FullAccess'] },
        // Role마다 넘길 수 있는 서비스가 다르다. 맞게 짝지은 것과 엇갈린 것.
        only('passes-right', runs, allow('iam:PassRole', role('server-admin'), to('ec2')), allow('iam:PassRole', role('function-admin'), to('lambda'))),
        only('passes-crossed', runs, allow('iam:PassRole', role('server-admin'), to('lambda')), allow('iam:PassRole', role('function-admin'), to('ec2'))),
        only('denied-crossed', runs, allow('iam:PassRole', [role('server-admin'), role('function-admin')]), deny('iam:PassRole', role('server-admin'), to('lambda')), deny('iam:PassRole', role('function-admin'), to('ec2'))),
        only('denied-right', runs, allow('iam:PassRole', [role('server-admin'), role('function-admin')]), deny('iam:PassRole', role('server-admin'), to('ec2')), deny('iam:PassRole', '*', { StringNotEquals: to('ec2', 'ecs-tasks').StringEquals })),
        // 같은 대상에 서비스만 다르면 둘 다 된다
        only('passes-both', runs, allow('iam:PassRole', '*', to('ec2')), allow('iam:PassRole', '*', to('lambda'))),
        // 한 문장이 빼놓은 대상을 다른 문장이 허용해서, 합치면 제한이 없다
        only('two-halves', allow('iam:PutRolePolicy', role('unrelated')), allBut('iam:PutRolePolicy', role('unrelated'))),
        // 권한 경계와 일부만 겹치면 겹치는 대상은 된다. 경계가 빼놓은 종류는 안 된다.
        { ...only('capped-partly', runs, allow('iam:PassRole', role('*-admin'))), boundary: 'server-only' },
        { ...only('capped-no-roles', allow('iam:PutRolePolicy')), boundary: 'all-but-roles' },
        // Deny 둘의 조건 값이 와일드카드로만 겹친다. 둘 다 피하는 경우가 있으므로 안전하다고 하면 안 된다.
        only('two-denies', allow('iam:PutRolePolicy'), notFrom('x-*'), notFrom('x-a*')),
        only('same-exception', allBut('iam:PutRolePolicy', role('unrelated')), { ...allBut('iam:PutRolePolicy', role('unrelated')), Effect: 'Deny', Condition: { BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } } }),
        // 몇 개만 빼고 다 막는 Deny. 빼 둔 것은 된다.
        only('only-app-functions', allow(['lambda:*', 'iam:PassRole']), { ...allBut('lambda:*', 'arn:aws:lambda:*:*:function:app-*'), Effect: 'Deny' }),
        only('only-app-roles', allow('iam:*'), { ...allBut('iam:*', role('app-*')), Effect: 'Deny' }),
        only('no-functions', allow(['lambda:*', 'iam:PassRole']), { ...allBut('lambda:*', 'arn:aws:s3:::acme-logs'), Effect: 'Deny' }),
        only('app-functions-if-mfa', allow('lambda:*', 'arn:aws:lambda:*:*:function:app-*'), allow('iam:PassRole'), deny('lambda:*', 'arn:aws:lambda:*:*:function:app-*', { BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } })),
        only('many-denies', allow('*'), ...Array.from({ length: 12 }, (_, i) => deny('*', '*', { StringEquals: { 'aws:RequestedRegion': `region-${i}` }, Bool: { 'aws:SecureTransport': 'false' } }))),
        only('deny-beats-condition', allow('iam:PutRolePolicy', '*', mfa), deny('iam:PutRolePolicy')),
        // 권한 경계가 더 넓은 와일드카드로 허용해도 겹치는 만큼은 된다
        { ...only('capped-by-wildcard', runs, allow('iam:PassRole', '*', to('ec2'))), boundary: 'ec2-wildcard' },
        only('same-condition', allow('iam:PutRolePolicy', [role('same-condition'), role('unrelated')]), recentDeny('same-condition'), recentDeny('unrelated')),
        only('one-half', allow('iam:PutRolePolicy', role('unrelated'))),
        only('unrelated', allow('ec2:DescribeInstances')),
      ],
    }),
    ec2: {}, config: { [REGION]: { lambda: [], ecs: [] } }, trail: {},
  }
}
function event(eventName, id, role, userIdentity) {
  return { eventName, userIdentity, requestParameters: { roleArn: `arn:aws:iam::${id}:role/${role}` } }
}

/** Role 450개짜리 계정. 걸리는 시간을 잴 때만 읽는다: --profiles acme-large */
function manyRoles() {
  const arn = (name) => `arn:aws:iam::${LARGE}:role/${name}`, inside = [root(LARGE)]
  return Array.from({ length: 450 }, (_, i) => {
    const name = `role-${i}`, group = i % 30, last = i % 120
    if (group === 0) return { name, last, trusts: [service(['lambda', 'cloudformation', 'codebuild'][i % 3])], use: ['AdministratorAccess'] }
    if (group === 1) return { name, last, trusts: inside, inline: [allow(['lambda:CreateFunction', 'lambda:InvokeFunction']), allow('iam:PassRole', arn(`role-${i - 1}`))] } // 관리자까지 1단계
    if (group < 8) return { name, last, trusts: inside, inline: [allow('sts:AssumeRole', arn(`role-${i - group + 1}`))] } // 2단계
    if (group < 12) return { name, last, trusts: group === 8 ? [root(PARTNER)] : inside, inline: [allow('sts:AssumeRole', [arn(`role-${i - group + 2}`), arn(`role-${(i + 31) % 450}`)])] }
    if (group === 12) return { name, last, trusts: inside, inline: [allow('codebuild:StartBuild')] }
    if (group === 13) return { name, last, trusts: inside, use: ['ReadOnlyAccess'] }
    return { name, last, trusts: [service(['ec2', 'lambda', 'ecs-tasks'][i % 3])], inline: [allow(['s3:GetObject', 's3:PutObject'], `arn:aws:s3:::acme-${i}/*`), allow('logs:*', `arn:aws:logs:*:*:log-group:/acme/${i}:*`)] }
  })
}

/** 조직 정책(SCP·RCP)의 예. 테스트에서만 읽는다: --profiles acme-team,acme-listed,acme-manager --org-profile acme-manager */
function organizationLab() {
  const only = (name, ...inline) => ({ name, trusts: [service('backup')], last: 1, inline })
  const admin = (name, trusts = [service('lambda')]) => ({ name, trusts, use: ['AdministratorAccess'], last: 1 })
  const secrets = allow('secretsmanager:GetSecretValue'), files = allow('s3:GetObject'), none = { config: {}, trail: {}, ec2: {} }
  return {
    'acme-team': { id: TEAM, ...none, iam: account(TEAM, { roles: [
      only('reads-secrets', secrets), only('reads-secrets-exempt', secrets), only('reads-files', files), only('reads-tables', allow('dynamodb:Scan')), only('reads-parameters', allow(['ssm:GetParameter', 'ssm:GetParameterHistory'])), only('reads-messages', allow('sqs:ReceiveMessage')), only('reads-two', allow(['s3:GetObject', 'sqs:ReceiveMessage'])),
      only('reads-logs', allow('logs:FilterLogEvents')), { ...only('partner'), trusts: [root(PARTNER)] },
      only('passes', allow('iam:PassRole'), allow(['lambda:CreateFunction', 'lambda:InvokeFunction'])), admin('function-admin'),
      admin('target-admin', [trust({ AWS: ['moves-to-team', 'moves-denied'].map((name) => `arn:aws:iam::${LISTED}:role/${name}`) })]),
      { name: 'AWSServiceRoleForSupport', path: '/aws-service-role/support.amazonaws.com/', trusts: [service('support')], last: 5, inline: [secrets] },
    ] }) },
    'acme-listed': { id: LISTED, ...none, iam: account(LISTED, { roles: [
      only('reads-secrets', secrets), only('reads-files', files), admin('admin'), { ...only('partner'), trusts: [root(PARTNER)] },
      only('moves-to-team', allow('sts:AssumeRole', `arn:aws:iam::${TEAM}:role/target-admin`)), only('moves-denied', allow('sts:AssumeRole', `arn:aws:iam::${TEAM}:role/target-admin`)),
    ] }) },
    'acme-manager': { id: MANAGER, ...none, iam: account(MANAGER, { roles: [only('reads-secrets', secrets), only('reads-files', files), admin('admin')] }) },
  }
}

/** acme의 조직. 정책은 루트, OU, 계정에 붙는다. */
export const organization = {
  id: 'o-acmeexample', manager: MANAGER, root: 'r-acme',
  parents: { [TEAM]: 'ou-acme-payments', 'ou-acme-payments': 'ou-acme-workloads', 'ou-acme-workloads': 'r-acme', [LISTED]: 'r-acme', [PROD]: 'ou-acme-live', [SHARED]: 'ou-acme-live', 'ou-acme-live': 'ou-acme-apps', 'ou-acme-apps': 'r-acme' },
  attached: {
    SERVICE_CONTROL_POLICY: { 'ou-acme-workloads': ['p-nosecrets', 'p-nopassing'], 'ou-acme-payments': ['p-tablesinregion', 'p-noattaching', 'p-nohistory', 'p-logreaders', 'p-otheraccounts'], [LISTED]: ['p-onlythese', 'p-nomoving'], 'ou-acme-apps': ['p-appsecrets'] },
    RESOURCE_CONTROL_POLICY: { 'ou-acme-workloads': ['p-nofiles', 'p-onlyourorg'] },
  },
  policies: {
    'p-FullAWSAccess': doc(allow('*')),
    'p-RCPFullAWSAccess': doc({ ...allow('*'), Principal: '*' }),
    'p-nosecrets': doc(deny(['secretsmanager:GetSecretValue', 'ssm:GetParameters'], '*', { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/*-exempt' } })),
    'p-nopassing': doc(deny('iam:PassRole')),
    'p-tablesinregion': doc(deny('dynamodb:*', '*', { StringNotEquals: { 'aws:RequestedRegion': [REGION] } })),
    'p-noattaching': doc(deny('iam:AttachRolePolicy')),
    'p-nohistory': doc(deny('ssm:GetParameterHistory')),
    // 계정 번호를 따옴표 없이 적은 정책. acme-team은 예외라서 막히지 않는다.
    'p-otheraccounts': doc(deny('sqs:*', '*', { StringNotEquals: { 'aws:PrincipalAccount': [Number(TEAM)] } })),
    // 예외로 둔 Role을 변수로 적은 정책. 변수는 계산하지 않으므로 막는지 모른다.
    'p-logreaders': doc(deny('logs:*', '*', { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::${aws:PrincipalAccount}:role/reads-logs' } })),
    // 허용 목록 방식: FullAWSAccess를 떼고 쓸 서비스만 적는다
    'p-onlythese': doc(allow(['s3:*', 'ec2:*', 'sts:*'])),
    'p-nomoving': doc(deny('sts:AssumeRole', '*', { StringLike: { 'aws:PrincipalArn': '*/moves-denied' } })),
    'p-nofiles': doc({ ...deny(['s3:GetObject', 's3:GetObjectVersion']), Principal: '*' }),
    // 조직 밖에서 오는 요청만 막는 흔한 RCP. 조직 안끼리는 막지 않는다.
    'p-onlyourorg': doc({ ...deny(['sts:AssumeRole', 'sqs:*'], '*', { StringNotEqualsIfExists: { 'aws:PrincipalOrgID': 'o-acmeexample' }, BoolIfExists: { 'aws:PrincipalIsAWSService': 'false' } }), Principal: '*' }),
    // 공개 예시 화면의 정책: 주문 서비스와 관리자만 시크릿을 읽는다
    'p-appsecrets': doc(deny(['secretsmanager:GetSecretValue', 'ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath', 'ssm:GetParameterHistory'], '*', { ArnNotLike: { 'aws:PrincipalArn': ['arn:aws:iam::*:role/order-*', 'arn:aws:iam::*:role/aws-reserved/*', 'arn:aws:iam::*:user/minji.ops'] } })),
  },
}

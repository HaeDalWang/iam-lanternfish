// 가상 회사 "acme". 계정 번호와 이름은 모두 지어냈다. 관리형 정책 문서만 AWS가 공개한 실제 내용이다.
import { readFileSync, readdirSync } from 'node:fs'

const PROD = '111122223333', SHARED = '444455556666', PARTNER = '777788889999', MONITORING = '888877776666'
const REGION = 'ap-northeast-2'
const ago = (days) => new Date(Date.now() - days * 864e5).toISOString()
const dir = new URL('./policies/', import.meta.url)
export const policyDocs = readdirSync(dir).map((f) => {
  const [, path, version] = f.match(/^(.*)\.(v\d+)\.json$/)
  const name = path.replace('service-role_', 'service-role/')
  return { Arn: `arn:aws:iam::aws:policy/${name}`, PolicyName: name.split('/').at(-1), DefaultVersionId: version, Document: JSON.parse(readFileSync(new URL(f, dir), 'utf8')) }
})

const doc = (...Statement) => ({ Version: '2012-10-17', Statement })
const allow = (Action, Resource = '*', Condition) => ({ Effect: 'Allow', Action, Resource, ...(Condition && { Condition }) })
const trust = (Principal, Condition, Action = 'sts:AssumeRole') => ({ Effect: 'Allow', Principal, Action, ...(Condition && { Condition }) })
const service = (name) => trust({ Service: `${name}.amazonaws.com` })
const root = (id) => trust({ AWS: `arn:aws:iam::${id}:root` })
const managed = (names) => names.map((n) => ({ PolicyName: n.split('/').at(-1), PolicyArn: `arn:aws:iam::aws:policy/${n}` }))

function account(id, { users = [], groups = [], roles = [] }) {
  const role = ({ name, path = '/', trusts, use = [], inline, last, created = 400 }) => {
    const Arn = `arn:aws:iam::${id}:role${path}${name}`
    return {
      Path: path, RoleName: name, RoleId: `AROA${name}`, Arn, CreateDate: ago(created), AssumeRolePolicyDocument: doc(...trusts),
      InstanceProfileList: trusts.some((t) => t.Principal.Service === 'ec2.amazonaws.com') ? [{ Arn: `arn:aws:iam::${id}:instance-profile/${name}` }] : [],
      RolePolicyList: inline ? [{ PolicyName: `${name}-policy`, PolicyDocument: doc(...inline) }] : [],
      AttachedManagedPolicies: managed(use), Tags: [], RoleLastUsed: last == null ? {} : { LastUsedDate: ago(last), Region: REGION },
    }
  }
  return {
    UserDetailList: users.map(({ name, group, inline }) => ({
      Path: '/', UserName: name, UserId: `AIDA${name}`, Arn: `arn:aws:iam::${id}:user/${name}`, CreateDate: ago(600), GroupList: group ? [group] : [],
      AttachedManagedPolicies: [], UserPolicyList: inline ? [{ PolicyName: `${name}-policy`, PolicyDocument: doc(...inline) }] : [], Tags: [],
    })),
    GroupDetailList: groups.map(({ name, use }) => ({ Path: '/', GroupName: name, GroupId: `AGPA${name}`, Arn: `arn:aws:iam::${id}:group/${name}`, CreateDate: ago(700), GroupPolicyList: [], AttachedManagedPolicies: managed(use) })),
    RoleDetailList: roles.map(role), Policies: [],
  }
}

const cdk = (kind, id) => `cdk-hnb659fds-${kind}-role-${id}-${REGION}`
const oidc = (id, host) => ({ Federated: `arn:aws:iam::${id}:oidc-provider/${host}` })
const web = 'sts:AssumeRoleWithWebIdentity'

/** step 1은 지난 점검, 그 뒤는 이번 점검. 둘의 차이가 "신규"와 "해소"로 나온다. */
export function accounts(step) {
  const before = step === '1'
  return {
    'acme-prod': {
      id: PROD,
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
          { name: 'legacy-report', trusts: [service('lambda')], last: 480, inline: [allow('s3:GetObject', 'arn:aws:s3:::acme-reports/*')] },
          { name: 'old-backup', trusts: [service('backup')], inline: [allow(['backup:StartBackupJob'])] },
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
  }
}
function event(eventName, id, role, userIdentity) {
  return { eventName, userIdentity, requestParameters: { roleArn: `arn:aws:iam::${id}:role/${role}` } }
}

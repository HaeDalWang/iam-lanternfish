// 권한이 뚫렸을 때 무엇이 새어 나가는지 판정한다. 정책 이름이 아니라 허용된 작업으로 본다.
import { joined, say } from './text.mjs'

/** 내용을 바로 내려받는 작업. 묶어 둔 것은 다 있어야 한다. */
export const DATA = {
  s3: ['s3:GetObject', 's3:GetObjectVersion'],
  dynamodb: ['dynamodb:Scan', 'dynamodb:Query', 'dynamodb:GetItem', 'dynamodb:BatchGetItem', 'dynamodb:PartiQLSelect'],
  sqs: ['sqs:ReceiveMessage'],
  logs: ['logs:GetLogEvents', 'logs:FilterLogEvents', ['logs:StartQuery', 'logs:GetQueryResults']],
}
/** 응답에 환경변수나 사용자 데이터가 들어 있어, 거기에 적어 둔 비밀값까지 보이는 작업. ViewOnlyAccess와 SecurityAudit도 할 수 있다. */
export const CONFIG = {
  lambda: ['lambda:ListFunctions', 'lambda:GetFunction', 'lambda:GetFunctionConfiguration', 'lambda:ListVersionsByFunction'],
  ecs: ['ecs:DescribeTaskDefinition'],
  ec2: ['ec2:DescribeInstanceAttribute', 'ec2:DescribeLaunchTemplateVersions', 'ec2:GetLaunchTemplateData'],
  codebuild: ['codebuild:BatchGetProjects'],
}

/** 이 작업(묶음이면 전부)을 대상 제한 없이 할 수 있는가: 'yes' | 'cond'(조건이 맞을 때만) | undefined */
export function everywhere(p, action) {
  const each = [action].flat().map((a) => p.anywhere.has(a) ? 'yes' : p.maybe.has(a) ? 'cond' : undefined)
  return each.includes(undefined) ? undefined : each.includes('cond') ? 'cond' : 'yes'
}
const best = (answers) => answers.includes('yes') ? 'yes' : answers.includes('cond') ? 'cond' : undefined

/** 무엇을 전부 읽을 수 있는가: [{ kind, how }] */
export const reads = (p, kinds) => Object.entries(kinds).map(([kind, actions]) => ({ kind, how: best(actions.map((a) => everywhere(p, a))) })).filter((r) => r.how)

/** S3 파일을 전부 내려받을 수 있는가: 'yes' | 'version' | 'cond' | undefined */
export function files(p) {
  // GetObject를 막아도 버전 ID를 붙이면 GetObjectVersion만으로 내려받는다
  // https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html
  if (everywhere(p, 's3:GetObject') !== 'yes' && everywhere(p, 's3:GetObjectVersion') === 'yes') return 'version'
  return best(DATA.s3.map((a) => everywhere(p, a)))
}

/** 근거 문장. 조건 없이 되는 것이 하나도 없으면 onlyIf가 true다. */
export function readsText(p, kinds) {
  const found = reads(p, kinds)
  if (!found.length) return null
  const name = ({ kind }) => say(`data.${kind === 's3' && files(p) === 'version' ? 's3-version' : kind}`)
  const [sure, unsure] = ['yes', 'cond'].map((how) => found.filter((r) => r.how === how))
  const parts = [sure.length && joined(sure.map(name), ', '), unsure.length && say('data.only-if', { names: joined(unsure.map(name), ', ') })].filter(Boolean)
  return { onlyIf: !sure.length, text: kinds === DATA ? say('data.limit', { names: joined(parts, ' · ') }) : joined(parts, ' · ') }
}

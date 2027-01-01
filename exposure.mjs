// 권한이 뚫렸을 때 무엇이 새어 나가는지 판정한다. 정책 이름이 아니라 허용된 작업으로 본다.
import { list, overlap, someName } from './permissions.mjs'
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
  // 액세스 포인트로만 될지 모르는 것(Unknown)은 막힌 것으로 적고, 조건이 맞을 때 되는 것은 막혔다고 하지 않는다
  const isBlocked = !p.anywhere.has('s3:GetObject') && (p.maybe.get('s3:GetObject')?.Unknown || !p.maybe.has('s3:GetObject'))
  if (isBlocked && everywhere(p, 's3:GetObjectVersion') === 'yes') return 'version'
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

// ---------- 뚫리면 어디까지 되나 ----------
export const SECRETS = ['secretsmanager:GetSecretValue', 'ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath', 'ssm:GetParameterHistory']
const SNAPSHOTS = ['ec2:ModifySnapshotAttribute', 'rds:ModifyDBSnapshotAttribute']
const STAY = ['iam:CreateAccessKey', 'iam:CreateUser', 'iam:CreateLoginProfile', 'iam:UpdateLoginProfile', 'iam:UpdateAssumeRolePolicy']
const HIDE = ['cloudtrail:StopLogging', 'cloudtrail:DeleteTrail', 'cloudtrail:PutEventSelectors', 'guardduty:DeleteDetector', 'config:StopConfigurationRecorder']
const DESTROY = ['s3:DeleteObject', 's3:DeleteObjectVersion', 'ec2:RunInstances', 'bedrock:InvokeModel']
/** 돌고 있는 컴퓨트의 Role을 얻는 작업. 묶어 둔 것은 다 있어야 한다. 사용자 데이터는 서버가 멈춰 있을 때 바꿀 수 있고 켤 때 실행된다. 멈추고 켜는 것은 남이 할 수도 있다. */
const TAKES = { EC2: ['ssm:SendCommand', 'ssm:StartSession', 'ec2-instance-connect:SendSSHPublicKey', 'ec2:ModifyInstanceAttribute',
  ['codedeploy:CreateDeployment', 'codedeploy:RegisterApplicationRevision']], Lambda: ['lambda:UpdateFunctionCode'], ECS: ['ecs:ExecuteCommand'] }

const RANK = { yes: 0, cond: 1, unknown: 2 }
const one = (p, a) => p.anywhere.has(a) ? { how: 'yes' } : p.partly.get(a) === false ? { how: 'yes', narrow: true }
  : p.maybe.has(a) ? { how: 'cond' } : p.partly.has(a) ? { how: 'cond', narrow: true } : null
/** 할 수 있으면 { how, narrow: 일부 대상에만 되는가 }, 못 하면 null. 묶어 둔 작업은 다 되어야 한다. */
function doable(p, action) {
  const each = [action].flat().map((a) => one(p, a))
  return each.every(Boolean) ? { how: each.some((x) => x.how === 'cond') ? 'cond' : 'yes', ...(each.some((x) => x.narrow) && { narrow: true }) } : null
}
const strongestOf = (found) => found.filter(Boolean).sort((a, b) => RANK[a.how] - RANK[b.how] || !!a.narrow - !!b.narrow)[0]
/** what: text.json의 이름(data.s3)이거나 AWS 작업 이름 */
const item = (what, actions, p) => { const found = strongestOf(actions.map((a) => doable(p, a))); return found && { what, ...found } }

/** 정책 문서만 보고 이 작업이 적혀 있는가. iam-lens는 KMS 키 정책과 다른 계정의 신뢰 정책을 모르면 권한에서 아예 빼 버린다. */
const naming = (documents, action, effect) => documents.flatMap((d) => list(d?.Statement)).filter((st) => st.Effect === effect
  && list(st.Action ?? st.NotAction).some((a) => overlap(a.toLowerCase(), action.toLowerCase())) === !!st.Action)
const blocked = (documents, action) => naming(documents, action, 'Deny').some((st) => !Object.keys(st.Condition ?? {}).length && list(st.Resource).includes('*'))

/**
 * p가 이 컴퓨트를 이용해 그 Role을 얻을 수 있는가: { action, conditional } | null.
 * SSM 에이전트와 ECS Exec이 켜져 있는지, SSH 포트가 열려 있는지, 서버가 멈췄다 켜지는지, CodeDeploy가 그 서버에 배포하는지는 읽지 않으므로 조건부다.
 */
export function takes(p, c) {
  if (c.note) return null // 실행 역할은 컨테이너 안에서 쓸 수 없고, 다른 계정의 Role은 한 번 더 넘어가야 한다
  if (c.type === 'EC2') {
    // SendCommand는 서버와 실행할 문서를 둘 다 허용해야 한다. 문서 하나라도 쓸 수 있으면 된다.
    const [, partition, , region] = c.arn.split(':')
    const documents = ['AWS-RunShellScript', 'AWS-RunPowerShellScript', someName('*')].map((name) => `arn:${partition}:ssm:${region}::document/${name}`)
      .concat(p.scopes('ssm:SendCommand').flatMap((s) => s.except ? [] : s.resources).filter((r) => r.includes(':document/')).map(someName))
    // CodeDeploy 권한의 대상은 서버가 아니라 배포 그룹이다
    const on = (a) => a.startsWith('codedeploy:') ? one(p, a) : p.allows(a, c.arn)
    const action = TAKES.EC2.find((a) => [a].flat().every(on) && (a !== 'ssm:SendCommand' || documents.some((d) => p.allows(a, d))))
    return action ? { action: [action].flat()[0], conditional: true } : null
  }
  if (c.type === 'ECS') return p.allows(TAKES.ECS[0]) ? { action: TAKES.ECS[0], conditional: true } : null
  if (c.type !== 'Lambda') return null
  const code = p.allows(TAKES.Lambda[0], c.arn)
  // 바꾼 코드는 함수가 실행되어야 돈다. 직접 실행하거나 자기 계정이 실행하게 허용할 수 없으면 누가 부를 때까지 기다려야 한다.
  const canRun = ['lambda:InvokeFunction', 'lambda:AddPermission'].some((a) => p.allows(a, c.arn)?.includes(undefined))
  return code ? { action: TAKES.Lambda[0], conditional: code.every(Boolean) || !canRun } : null
}

/**
 * 뚫렸을 때 할 수 있는 일 다섯 묶음: [{ group, how: 'yes' | 'cond' | 'unknown' | 'no', items }].
 * moves: 다른 권한을 얻는 길(호출하는 쪽이 계산). documents: 붙은 정책 문서. lost: 그 계정에서 읽지 못한 것. hasLostAccount: 점검하려던 계정 가운데 못 읽은 것이 있는가. isUnread: 정책 내용을 못 읽었는가.
 */
export function blast(p, { moves, documents, boundary, own, lost, hasLostAccount, isUnread }) {
  const kms = 'kms:ScheduleKeyDeletion'
  const canKms = naming(documents, kms, 'Allow').length && !blocked(documents, kms) && (!boundary || naming([boundary], kms, 'Allow').length)
  // 넘어갈 Role이 있는 계정. 계정 번호 자리가 와일드카드면 못 읽은 계정도 들어간다.
  const targets = blocked(documents, 'sts:AssumeRole') ? [] : naming(documents, 'sts:AssumeRole', 'Allow').flatMap((st) => st.NotResource ? ['*'] : list(st.Resource)).map((r) => r.split(':')[4] ?? '*')
  const away = [...new Set(targets.filter((a) => /^\d{12}$/.test(a) && !own.has(a)))]
  const intoLost = hasLostAccount && targets.some((a) => /[*?$]/.test(a))
  const lostCompute = Object.keys(TAKES).filter((type) => lost.has(type) && TAKES[type].some((a) => doable(p, a)))
  const groups = {
    data: [...Object.entries(DATA).map(([kind, actions]) => item(kind === 's3' && files(p) === 'version' ? 'data.s3-version' : `data.${kind}`, actions, p)),
      item('data.secrets', SECRETS, p), item('data.config', Object.values(CONFIG).flat(), p), item('data.snapshots', SNAPSHOTS, p)],
    move: moves.some((m) => m.what === 'blast.is-admin') ? moves : [...moves, ...away.map((account) => ({ what: 'blast.away', account, how: 'unknown' })), intoLost && { what: 'blast.lost-account', how: 'unknown' }, ...lostCompute.map((type) => ({ what: 'blast.lost', type, how: 'unknown' })), lost.has('assume') && { what: 'blast.lost-callers', how: 'unknown' }],
    stay: STAY.map((a) => item(a, [a], p)),
    hide: HIDE.map((a) => item(a, [a], p)),
    destroy: [...DESTROY.map((a) => item(a, [a], p)), canKms && { what: kms, how: 'cond' }],
  }
  return Object.entries(groups).map(([group, found]) => {
    const items = found.filter(Boolean).sort((a, b) => RANK[a.how] - RANK[b.how])
    return { group, how: items[0]?.how === 'yes' || items[0]?.how === 'cond' ? items[0].how : isUnread || items.length ? 'unknown' : 'no', items }
  })
}

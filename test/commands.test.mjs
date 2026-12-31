import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { before, test } from 'node:test'
import { commandsFor } from '../commands.mjs'
import { run } from '../demo/run.mjs'

const temp = () => mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-'))
let prod, reach
before(() => { prod = run(temp(), {}, 'acme-prod').commands; reach = run(temp(), { DEMO_CALLER: 'arn:aws:sts::ACCOUNT:assumed-role/server-admin/me' }, 'acme-reach').commands })
const of = (from, name) => Object.entries(from).find(([arn]) => arn.endsWith(`/${name}`))?.[1]
const CHECK = `[ "$(aws sts get-caller-identity --query Account --output text --profile 'acme-prod')" = '111122223333' ] && \\\n`
const END = ` \\\n|| { echo 'STOPPED: wrong account, or a command failed'; false; }`
const DENY = `--policy-arn 'arn:aws:iam::aws:policy/AWSDenyAll' --profile 'acme-prod'`

test('사용자의 명령', () => {
  const { list: [stop, keyOff, remove, ...rest], inUse, isUseUnknown } = of(prod, 'minji.ops')
  assert.deepEqual([stop, keyOff, remove].map((c) => [c.kind, c.reversible]), [['stop', true], ['key-off', true], ['delete', false]])
  assert.deepEqual([rest, isUseUnknown], [[], undefined])
  assert.match(inUse.ko, /^액세스 키 마지막 사용 \d{4}-\d\d-\d\d$/)
  assert.equal(stop.command, `${CHECK}aws iam attach-user-policy --user-name 'minji.ops' ${DENY}${END}`)
  assert.equal(stop.undo, `${CHECK}aws iam detach-user-policy --user-name 'minji.ops' ${DENY}${END}`)
  // 비활성 키는 끌 것이 없고, 사용자를 지울 때는 함께 지운다
  assert.equal(keyOff.command, `${CHECK}aws iam update-access-key --user-name 'minji.ops' --access-key-id 'DEMOACCESSKEY0007Q2M' --status Inactive --profile 'acme-prod'${END}`)
  assert.equal(keyOff.undo, `${CHECK}aws iam update-access-key --user-name 'minji.ops' --access-key-id 'DEMOACCESSKEY0007Q2M' --status Active --profile 'acme-prod'${END}`)
  assert.equal(remove.command, `${CHECK}f="iam-backup-111122223333-minji.ops-$(date +%Y%m%d%H%M%S).json" && \\
aws iam get-account-authorization-details --filter User --query "UserDetailList[?UserName=='minji.ops']|[0]" --output json --profile 'acme-prod' > "$f" && \\
grep -q '"UserName"' "$f" && \\
aws iam remove-user-from-group --user-name 'minji.ops' --group-name 'admins' --profile 'acme-prod' && \\
aws iam delete-access-key --user-name 'minji.ops' --access-key-id 'DEMOACCESSKEY0007Q2M' --profile 'acme-prod' && \\
aws iam delete-access-key --user-name 'minji.ops' --access-key-id 'DEMOACCESSKEY000K8PD' --profile 'acme-prod' && \\
{ aws iam delete-login-profile --user-name 'minji.ops' --profile 'acme-prod' 2>/dev/null || true; } && \\
{ aws iam detach-user-policy --user-name 'minji.ops' ${DENY} 2>/dev/null || true; } && \\
{ aws iam delete-user --user-name 'minji.ops' --profile 'acme-prod' || { aws iam attach-user-policy --user-name 'minji.ops' ${DENY}; false; }; }${END}`)
})

test('Role의 명령', () => {
  const { list: [stop, remove], inUse } = of(prod, 'support-readonly')
  assert.match(inUse.ko, /^마지막 사용 \d{4}-\d\d-\d\d$/)
  assert.equal(stop.command, `${CHECK}aws iam attach-role-policy --role-name 'support-readonly' ${DENY}${END}`)
  assert.equal(stop.undo, `${CHECK}aws iam detach-role-policy --role-name 'support-readonly' ${DENY}${END}`)
  assert.equal(remove.command, `${CHECK}f="iam-backup-111122223333-support-readonly-$(date +%Y%m%d%H%M%S).json" && \\
aws iam get-account-authorization-details --filter Role --query "RoleDetailList[?RoleName=='support-readonly']|[0]" --output json --profile 'acme-prod' > "$f" && \\
grep -q '"RoleName"' "$f" && \\
aws iam get-role --role-name 'support-readonly' --profile 'acme-prod' --output json > "role-$f" && \\
grep -q '"RoleName"' "role-$f" && \\
aws iam detach-role-policy --role-name 'support-readonly' --policy-arn 'arn:aws:iam::aws:policy/ReadOnlyAccess' --profile 'acme-prod' && \\
{ aws iam detach-role-policy --role-name 'support-readonly' ${DENY} 2>/dev/null || true; } && \\
{ aws iam delete-role --role-name 'support-readonly' --profile 'acme-prod' || { aws iam attach-role-policy --role-name 'support-readonly' ${DENY}; false; }; }${END}`)
})

test('컴퓨트에 붙은 Role은 쓰는 중이라고 적고, 정책을 뗀 뒤 인스턴스 프로파일에서 뺀다', () => {
  const { list: [, remove], inUse } = of(prod, 'web-server')
  assert.equal(inUse.ko, 'web-1 (i-0a1b2c3d4e5f60001), web-2 (i-0a1b2c3d4e5f60002)')
  assert.equal(remove.command, `${CHECK}f="iam-backup-111122223333-web-server-$(date +%Y%m%d%H%M%S).json" && \\
aws iam get-account-authorization-details --filter Role --query "RoleDetailList[?RoleName=='web-server']|[0]" --output json --profile 'acme-prod' > "$f" && \\
grep -q '"RoleName"' "$f" && \\
aws iam get-role --role-name 'web-server' --profile 'acme-prod' --output json > "role-$f" && \\
grep -q '"RoleName"' "role-$f" && \\
aws iam detach-role-policy --role-name 'web-server' --policy-arn 'arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore' --profile 'acme-prod' && \\
aws iam detach-role-policy --role-name 'web-server' --policy-arn 'arn:aws:iam::aws:policy/CloudWatchAgentServerPolicy' --profile 'acme-prod' && \\
aws iam delete-role-policy --role-name 'web-server' --policy-name 'web-server-policy' --profile 'acme-prod' && \\
aws iam remove-role-from-instance-profile --role-name 'web-server' --instance-profile-name 'web-server' --profile 'acme-prod' && \\
{ aws iam detach-role-policy --role-name 'web-server' ${DENY} 2>/dev/null || true; } && \\
{ aws iam delete-role --role-name 'web-server' --profile 'acme-prod' || { aws iam attach-role-policy --role-name 'web-server' ${DENY}; false; }; }${END}`)
  // 컴퓨트가 없어도 최근에 assume됐으면 쓰는 중이다
  assert.equal(of(prod, 'partner-support').inUse.ko, '최근 7일간 6회 assume됨')
})

test('쓰는 흔적이 없어도 읽지 못한 것이 있으면 모른다고 적는다', () => {
  assert.equal(of(prod, 'legacy-report').isUseUnknown, undefined)
  const [lost, noKeys] = ['cloudtrail', 'list-access-keys'].map((DEMO_DENY) => run(temp(), { DEMO_DENY }, 'acme-prod').commands)
  assert.equal(of(lost, 'legacy-report').isUseUnknown, true)
  assert.deepEqual([of(lost, 'web-server').isUseUnknown, of(noKeys, 'minji.ops').isUseUnknown], [undefined, true])
})

test('AWS가 관리하는 Role에는 명령이 없다', () => {
  assert.deepEqual(of(reach, 'AWSServiceRoleForLost'), { why: 'service-linked' })
  assert.deepEqual(of(reach, 'AWSReservedSSO_Admin_fedcba9876543210'), { why: 'reserved' })
})

test('점검을 돌린 Role은 스스로 되돌릴 수 없다고 알리고, 이미 멈춘 Role에는 되돌리는 명령만 낸다', () => {
  assert.equal(of(reach, 'server-admin').isSelf, true)
  assert.equal(of(reach, 'function-admin').isSelf, undefined)
  // 사용자의 ARN에는 경로가 낄 수 있다
  const user = run(temp(), { DEMO_CALLER: 'arn:aws:iam::ACCOUNT:user/ops/minji.ops' }, 'acme-prod').commands
  assert.deepEqual([of(user, 'minji.ops').isSelf, of(user, 'web-server').isSelf], [true, undefined])
  // 멈춘 Role은 위험으로 나오지 않지만 되돌리는 명령은 남는다
  const [stopped] = of(reach, 'stopped').list
  assert.deepEqual([stopped.kind, stopped.command, typeof stopped.undo], ['stopped', undefined, 'string'])
})

const where = { account: '111122223333', profile: 'acme-prod' }
const role = (RoleName, more) => ({ RoleName, Path: '/', Arn: `arn:aws:iam::111122223333:role/${RoleName}`, AttachedManagedPolicies: [], RolePolicyList: [], InstanceProfileList: [], ...more })

test('IAM 이름 규칙에 맞지 않는 값으로는 명령을 만들지 않는다', () => {
  for (const bad of [`x'y`, 'x;id', '$(id)', '`id`', 'x y', 'x\ny', 'x"y', 'x|y', '', 'x\\']) {
    assert.deepEqual(commandsFor(role(bad), where), { why: 'unsafe-name' }, bad)
    assert.deepEqual(commandsFor(role('ok', { RolePolicyList: [{ PolicyName: bad }] }), where), { why: 'unsafe-name' }, bad)
    assert.deepEqual(commandsFor(role('ok', { InstanceProfileList: [{ Arn: `arn:aws:iam::111122223333:instance-profile/${bad}` }] }), where), { why: 'unsafe-name' }, bad)
    if (bad) assert.deepEqual(commandsFor(role('ok', { AttachedManagedPolicies: [{ PolicyArn: `arn:aws:iam::111122223333:policy/${bad}` }] }), where), { why: 'unsafe-name' }, bad)
  }
  for (const id of [`x'; id #`, 'short', '$(id)$(id)$(id)$(id)']) assert.deepEqual(commandsFor(role('ok'), { ...where, keys: [{ id, active: true }] }), { why: 'unsafe-name' }, id)
  assert.deepEqual(commandsFor(role('ok'), { ...where, profile: 'a\nb' }), { why: 'unsafe-name' })
  assert.ok(commandsFor(role('A_b+=,.@-9', { AttachedManagedPolicies: [{ PolicyArn: 'arn:aws:iam::111122223333:policy/team/a_b' }] }), where).list)
})

test('명령을 셸에서 돌리면 확인에 실패한 뒤로는 아무것도 바꾸지 않는다', { skip: process.platform === 'win32' && 'bash용 명령' }, () => {
  const x = role('web', { AttachedManagedPolicies: [{ PolicyArn: 'arn:aws:iam::aws:policy/ReadOnlyAccess' }] })
  const profile = `it's $(touch hacked) "x"`
  const [stop, remove] = commandsFor(x, { ...where, profile }).list
  const shell = (command, env) => {
    const cwd = temp(), aws = join(cwd, 'aws')
    writeFileSync(aws, '#!/bin/sh\nprintf "%s\\n" "$*" >> "$LOG"\ncase "$2" in get-caller-identity) echo "$ACCOUNT";; get-account-authorization-details) printf "%s" "$BACKUP"; exit "${BACKUP_EXIT:-0}";; get-role) printf "%s" "$BACKUP";; delete-role) exit "${DELETE_EXIT:-0}";; esac\n')
    chmodSync(aws, 0o755)
    const { status, stdout } = spawnSync('bash', ['-c', command], { cwd, encoding: 'utf8', env: { ...process.env, PATH: cwd + delimiter + process.env.PATH, LOG: join(cwd, 'log'), ACCOUNT: where.account, BACKUP: '{"RoleName": "web"}', ...env } })
    assert.ok(!existsSync(join(cwd, 'hacked')))
    return { status, stdout, calls: readFileSync(join(cwd, 'log'), 'utf8').trim().split('\n'), backups: readdirSync(cwd).filter((f) => f.startsWith('iam-backup-')) }
  }
  const verbs = (r) => r.calls.map((c) => c.split(' ')[1])
  const all = ['get-caller-identity', 'get-account-authorization-details', 'get-role', 'detach-role-policy', 'detach-role-policy', 'delete-role']
  const done = shell(remove.command)
  assert.deepEqual([done.status, done.stdout, verbs(done), done.backups.length], [0, '', all, 1])
  assert.ok(done.calls.every((c) => c.includes(`--profile ${profile}`)))
  // 다른 계정, 백업 명령 실패, 빈 백업
  for (const [env, count] of [[{ ACCOUNT: '999999999999' }, 1], [{ BACKUP_EXIT: '1' }, 2], [{ BACKUP: 'null' }, 2]]) {
    const r = shell(remove.command, env)
    assert.deepEqual([r.status, verbs(r)], [1, all.slice(0, count)])
    assert.match(r.stdout, /^STOPPED/)
  }
  // 마지막에 지우지 못하면 다시 멈춘다
  const stuck = shell(remove.command, { DELETE_EXIT: '1' })
  assert.deepEqual([stuck.status, verbs(stuck).slice(-2)], [1, ['delete-role', 'attach-role-policy']])
  assert.deepEqual(verbs(shell(stop.command, { ACCOUNT: '' })), ['get-caller-identity'])
})

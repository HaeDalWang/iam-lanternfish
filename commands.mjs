// 위험 항목에 붙일 AWS CLI 명령을 글자로 만든다. 이 도구는 명령을 실행하지 않는다. bash와 zsh에 붙여 넣는 것을 기준으로 한다.

const quote = (s) => `'${s.replaceAll("'", `'\\''`)}'`
/** IAM 이름 규칙(영문, 숫자, _+=,.@-)에 맞는가. 맞지 않는 값은 어디서 왔는지 모르므로 명령에 넣지 않는다. */
const isName = (s) => /^[\w+=,.@-]{1,128}$/.test(s)
const isPolicyArn = (s) => /^arn:[a-z-]+:iam::(\d{12}|aws):policy\/[\w+=,.@/-]+$/.test(s)

/** 앞이 실패하면 뒤를 실행하지 않는다. 계정 번호 확인이 맨 앞이라 다른 계정에서는 아무것도 바뀌지 않는다. */
const chain = (account, profile, lines) => [
  `[ "$(aws sts get-caller-identity --query Account --output text --profile ${quote(profile)})" = '${account}' ]`, ...lines,
].join(' && \\\n') + " \\\n|| { echo 'STOPPED: wrong account, or a command failed'; false; }"

/**
 * 사용자·Role 하나의 명령: { list: [{ kind, reversible, command, undo }] } 또는 만들지 않는 이유 { why }.
 * keys: 이 사용자의 액세스 키 [{ id, active }]. 못 읽었으면 undefined.
 * x: get-account-authorization-details의 항목. 멈추는 명령이 먼저, 지우는 명령이 나중이다.
 */
export function commandsFor(x, { account, profile, keys }) {
  const kind = x.RoleName ? 'role' : 'user'
  const name = x.RoleName ?? x.UserName
  if (x.Path.startsWith('/aws-service-role/')) return { why: 'service-linked' }
  if (x.Path.startsWith('/aws-reserved/')) return { why: 'reserved' } // IAM Identity Center가 만든 Role은 IAM에서 바꿀 수 없다
  const attached = x.AttachedManagedPolicies.map((p) => p.PolicyArn)
  const inline = (x.RolePolicyList ?? x.UserPolicyList ?? []).map((p) => p.PolicyName)
  const profiles = (x.InstanceProfileList ?? []).map((p) => p.Arn.split('/').at(-1))
  const groups = x.GroupList ?? []
  if (![name, ...inline, ...profiles, ...groups].every(isName) || !attached.every(isPolicyArn) || !(keys ?? []).every((k) => /^\w{16,128}$/.test(k.id)) || !/^\d{12}$/.test(account) || /[\x00-\x1f\x7f]/.test(profile)) return { why: 'unsafe-name' }

  const iam = (command, rest = '') => `aws iam ${command} --${kind}-name ${quote(name)}${rest} --profile ${quote(profile)}`
  const denyAll = `arn:${x.Arn.split(':')[1]}:iam::aws:policy/AWSDenyAll`
  const block = (...lines) => chain(account, profile, lines)
  const undo = block(iam(`detach-${kind}-policy`, ` --policy-arn '${denyAll}'`))
  const stop = attached.includes(denyAll) ? { kind: 'stopped', reversible: true, undo }
    : { kind: 'stop', reversible: true, command: block(iam(`attach-${kind}-policy`, ` --policy-arn '${denyAll}'`)), undo }
  const setKey = (id, status) => block(iam('update-access-key', ` --access-key-id '${id}' --status ${status}`))
  const keyOff = (keys ?? []).filter((k) => k.active).map((k) => ({ kind: 'key-off', reversible: true, key: k.id, command: setKey(k.id, 'Inactive'), undo: setKey(k.id, 'Active') }))
  const ignoreMissing = (command) => `{ ${command} 2>/dev/null || true; }`
  const list = kind === 'role' ? 'RoleDetailList' : 'UserDetailList', key = kind === 'role' ? 'RoleName' : 'UserName'
  const remove = {
    kind: 'delete', reversible: false, command: block(
      // 다시 돌려도 먼저 받은 백업을 덮어쓰지 않게 시각을 붙이고, 내용이 있는지 확인한 뒤에만 넘어간다
      `f="iam-backup-${account}-${name}-$(date +%Y%m%d%H%M%S).json"`,
      `aws iam get-account-authorization-details --filter ${kind === 'role' ? 'Role' : 'User'} --query "${list}[?${key}=='${name}']|[0]" --output json --profile ${quote(profile)} > "$f"`,
      `grep -q '"${key}"' "$f"`,
      // 최대 세션 시간과 설명은 get-role에만 나온다
      ...(kind === 'role' ? [`${iam('get-role')} --output json > "role-$f"`, `grep -q '"${key}"' "role-$f"`] : []),
      ...attached.filter((a) => a !== denyAll).map((a) => iam(`detach-${kind}-policy`, ` --policy-arn ${quote(a)}`)),
      ...inline.map((n) => iam(`delete-${kind}-policy`, ` --policy-name ${quote(n)}`)),
      ...profiles.map((n) => iam('remove-role-from-instance-profile', ` --instance-profile-name ${quote(n)}`)),
      ...groups.map((g) => iam('remove-user-from-group', ` --group-name ${quote(g)}`)),
      ...(keys ?? []).map((k) => iam('delete-access-key', ` --access-key-id '${k.id}'`)),
      ...(kind === 'user' ? [ignoreMissing(iam('delete-login-profile'))] : []),
      // 정책이 붙어 있으면 지우지 못하므로 멈추려고 붙인 AWSDenyAll은 마지막에 뗀다. 지우기에 실패하면 다시 붙여 멈춘 채로 둔다.
      ignoreMissing(iam(`detach-${kind}-policy`, ` --policy-arn '${denyAll}'`)),
      `{ ${iam(`delete-${kind}`)} || { ${iam(`attach-${kind}-policy`, ` --policy-arn '${denyAll}'`)}; false; }; }`,
    ),
  }
  return { list: [stop, ...keyOff, remove] }
}

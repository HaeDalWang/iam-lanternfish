// 읽은 IAM 데이터를 iam-lens가 읽을 수 있는 모양으로 저장한다.
// ponytail: iam-collect 내부 파일을 직접 부른다. 버전을 올릴 때 이 두 줄이 깨질 수 있다.
// 설치 위치에 따라 node_modules가 다른 곳에 있으므로 Node가 찾은 경로를 기준으로 한다.
const collect = import.meta.resolve('@actsecurity/iam-collect')
const { AuthorizationDetailsSync } = await import(new URL('syncs/iam/authorizationDetails.js', collect))
const { createStorageClient } = await import(new URL('persistence/util.js', collect))

export const openStore = (storage) => createStorageClient(storage, 'aws', true)
const enc = (d) => d && encodeURIComponent(JSON.stringify(d))

/** details: get-account-authorization-details의 응답. 바꾸지 않는다. */
export async function saveAccount(store, id, details) {
  const g = structuredClone(details)
  for (const [l, k] of [['UserDetailList', 'UserPolicyList'], ['GroupDetailList', 'GroupPolicyList'], ['RoleDetailList', 'RolePolicyList']])
    for (const x of g[l]) for (const p of x[k] ?? []) p.PolicyDocument = enc(p.PolicyDocument)
  for (const r of g.RoleDetailList) r.AssumeRolePolicyDocument = enc(r.AssumeRolePolicyDocument)
  for (const p of g.Policies) {
    p.PolicyVersionList = p.PolicyVersionList.filter((v) => v.IsDefaultVersion)
    for (const v of p.PolicyVersionList) v.Document = enc(v.Document)
  }
  // iam-collect 0.1.244는 사용자를 다 저장하기 전에 끝났다고 한다. 바로 읽으면 그룹에서 받은 관리자 권한이 빠질 수 있다.
  // 사용자는 하나씩 차례로 저장되고 metadata가 마지막이므로, 마지막 사용자의 metadata까지 기다린다.
  const users = new Set(g.UserDetailList.map((u) => u.Arn))
  const last = g.UserDetailList.at(-1)?.Arn
  const { promise: usersSaved, resolve, reject } = Promise.withResolvers()
  if (!last) resolve()
  // 기다리지 않는 저장이 실패하면 잡을 곳이 없으므로 사용자 쪽 오류는 usersSaved로 넘긴다
  const watched = Object.create(store, { syncResourceList: { value: async (account, options, arns) => {
    await store.syncResourceList(account, options, arns).catch((e) => { if (options.resourceType !== 'user') throw e; reject(e) })
  } }, saveResourceMetadata: { value: async (account, arn, key, value) => {
    await store.saveResourceMetadata(account, arn, key, value).catch((e) => { if (!users.has(arn)) throw e; reject(e) })
    if (arn === last && key === 'metadata') resolve()
  } } })
  await AuthorizationDetailsSync.execute(id, 'us-east-1', { accountId: id, partition: 'aws' }, watched, undefined, {
    clientPool: { client: () => ({ send: async () => ({ ...g, IsTruncated: false }) }) }, workerPool: null, writeOnly: false,
  })
  await usersSaved
}

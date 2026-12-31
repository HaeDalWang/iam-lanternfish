// 가짜 정책 시뮬레이터. 이 도구의 계산 코드를 쓰지 않고 정책 문서를 직접 평가해야 비교에 뜻이 있다.
const list = (v) => (v == null ? [] : Array.isArray(v) ? v : [v])
const glob = (pattern, text, flags) => new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.')}$`, flags).test(text)

/** account.iam과 관리형 정책 문서로 작업 하나를 평가한다. 조건 값은 주지 않은 것으로 본다. */
export function simulate(iam, managed, arn, action, resource) {
  const documentOf = (policy) => managed.find((p) => p.Arn === policy)?.Document ?? iam.Policies.find((p) => p.Arn === policy).PolicyVersionList.find((v) => v.IsDefaultVersion).Document
  const x = [...iam.UserDetailList, ...iam.RoleDetailList].find((p) => p.Arn === arn)
  const owners = [x, ...iam.GroupDetailList.filter((g) => list(x.GroupList).includes(g.GroupName))]
  const identity = owners.flatMap((o) => [...o.AttachedManagedPolicies.map((p) => documentOf(p.PolicyArn)),
    ...(o.RolePolicyList ?? o.UserPolicyList ?? o.GroupPolicyList).map((p) => p.PolicyDocument)])
  const missing = new Set()
  const decide = (documents) => {
    const hits = documents.flatMap((d) => list(d.Statement)).filter((st) => {
      const on = (patterns, text, flags) => list(patterns).some((p) => glob(p.replaceAll('${aws:username}', x.UserName ?? ''), text, flags))
      if (st.Action ? !on(st.Action, action, 'i') : on(st.NotAction, action, 'i')) return false
      if (st.Resource ? !on(st.Resource, resource) : on(st.NotResource, resource)) return false
      const keys = Object.values(st.Condition ?? {}).flatMap(Object.keys)
      keys.forEach((k) => missing.add(k))
      return !keys.length
    })
    return hits.some((st) => st.Effect === 'Deny') ? 'explicitDeny' : hits.length ? 'allowed' : 'implicitDeny'
  }
  const boundary = x.PermissionsBoundary && decide([documentOf(x.PermissionsBoundary.PermissionsBoundaryArn)])
  const own = decide(identity)
  const EvalDecision = own === 'allowed' && boundary ? boundary : own
  return { EvaluationResults: [{ EvalActionName: action, EvalResourceName: resource, EvalDecision, MissingContextValues: [...missing] }] }
}

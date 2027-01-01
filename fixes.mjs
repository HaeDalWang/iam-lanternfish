// 무엇부터 고칠까: 관리자까지 가는 경로를 모아, 한 곳을 고치면 가장 많이 끊기는 연결을 찾는다.
const MOST = 3

/**
 * 연결 하나를 없애려면 고칠 곳. 가진 쪽의 권한이고, assume이면 들어가는 Role의 신뢰 정책이어도 된다.
 * 같은 계정의 신뢰 정책이 그 주체를 직접 적어 두었으면(direct) 가진 쪽에 권한이 없어도 넘어가므로 신뢰 정책만 고칠 수 있다.
 */
const placesOf = (h) => [...(h.direct ? [] : [`permission|${h.from}`]), ...(h.how === 'assume' ? [`trust|${h.to}`] : [])]
const actionOf = (h) => h.action ?? { assume: 'sts:AssumeRole', pass: 'iam:PassRole' }[h.how]

/**
 * hops: 넘어가는 연결, edits: 정책을 바꿔 줄 수 있는 관계({ from, to, action }), strong: 혼자서 관리자가 되는 주체,
 * weak: 그 가운데 관리자 권한은 없고 IAM을 바꿀 수 있어서 관리자가 되는 주체 → 그 작업, sure: 조건 없이 관리자까지 가는 주체, entrances: 외부에서 조건 없이 들어오는 Role.
 * 경로는 시작하는 곳마다 하나로 센다. 고칠 곳은 차례대로이며, 다음 것은 앞의 것을 고친 뒤에 남은 경로로 다시 센다.
 */
export function findFixes({ principals, hops, edits, strong, weak, sure, entrances }) {
  const from = Object.groupBy(hops, (h) => h.from)
  /** 고친 곳(fixed)을 빼고 start에서 넘어갈 수 있는 주체 → 거기 닿은 마지막 연결 */
  function reach(start, fixed) {
    const seen = new Map([[start, undefined]])
    for (const arn of seen.keys()) for (const h of from[arn] ?? []) if (!seen.has(h.to) && !placesOf(h).some((p) => fixed.has(p))) seen.set(h.to, h)
    return seen
  }
  /** 관리자가 되는 길 하나에서 고칠 수 있는 곳들. 길이 없으면 undefined. 외부에서 들어오는 길은 들어오는 Role의 신뢰 정책부터다. */
  function wayOf({ arn, isOutside }, fixed) {
    if (isOutside && fixed.has(`trust|${arn}`)) return
    const seen = reach(arn, fixed), places = new Set(isOutside ? [`trust|${arn}`] : [])
    const walk = (to) => { for (let h = seen.get(to); h; h = seen.get(h.from)) for (const p of placesOf(h)) places.add(p) }
    const end = [...seen.keys()].find((x) => strong.has(x) && !(weak.has(x) && fixed.has(`permission|${x}`)))
    if (end) { walk(end); return weak.has(end) ? places.add(`permission|${end}`) : places }
    const edit = edits.find((e) => seen.has(e.from) && seen.has(e.to) && !fixed.has(`permission|${e.from}`))
    if (edit) { walk(edit.from); walk(edit.to); return places.add(`permission|${edit.from}`) }
  }

  const byItself = new Set(edits.filter((e) => e.from === e.to).map((e) => e.from))
  let left = [
    ...entrances.map((arn) => ({ arn, isOutside: true })),
    // 혼자서 관리자가 되는 것은 경로가 아니다. 끊을 연결이 없다.
    ...principals.filter((p) => !p.serviceLinked && !strong.has(p.arn) && !byItself.has(p.arn)).map((p) => ({ arn: p.arn })),
  ].map((s) => ({ ...s, way: wayOf(s, new Set()) })).filter((s) => s.way)
  const outside = (all) => all.filter((s) => s.isOutside).length, certain = (all) => all.filter((s) => sure.has(s.arn)).length
  const found = { paths: left.length, outside: outside(left), fixes: [] }
  const fixed = new Set()
  while (found.fixes.length < MOST) {
    // 어떤 길 하나에도 없는 곳은 고쳐도 그 경로가 끊기지 않는다. 그래서 지금 길에 있는 곳만 본다.
    const best = [...new Set(left.flatMap((s) => [...s.way]))].map((place) => {
      const cut = left.filter((s) => s.way.has(place) && !wayOf(s, new Set([...fixed, place])))
      return { place, cut }
    }).filter((x) => x.cut.length)
      .sort((a, b) => outside(b.cut) - outside(a.cut) || b.cut.length - a.cut.length || certain(b.cut) - certain(a.cut) || (a.place > b.place ? -1 : 1))[0]
    if (!best) { found.stuck = left.length || undefined; break }
    fixed.add(best.place)
    const [kind, arn] = best.place.split('|')
    // 관리자로 이어지는 것만 적는다
    const near = reach(arn, new Set()), pairs = edits.filter((e) => near.has(e.from) && near.has(e.to))
    const mine = kind === 'trust' ? [] : [
      ...hops.filter((h) => h.from === arn && !h.direct && (wayOf({ arn: h.to }, new Set()) || pairs.some((e) => [e.from, e.to].includes(h.to)))),
      ...edits.filter((e) => e.from === arn)]
    const actions = [...new Set([...mine.map(actionOf), ...(kind === 'permission' && weak.get(arn) || [])])].sort()
    found.fixes.push({ kind, principal: arn, actions: actions.length ? actions : undefined, paths: left.length, cuts: best.cut.length, outside: outside(left), cutsOutside: outside(best.cut) })
    left = left.filter((s) => !best.cut.includes(s)).map((s) => ({ ...s, way: wayOf(s, fixed) }))
  }
  return found
}

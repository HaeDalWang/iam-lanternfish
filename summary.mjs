// 자동으로 돌릴 때 읽는 짧은 요약(summary.md). 메신저나 작업 기록에 붙여도 되게 계정 번호와 키 ID를 가린다.
import { asIs, say } from './text.mjs'

const URGENT = 5, LINES = 20

export function summaryOf({ findings, blocked, accounts, notRead, organization, rules, changes, generatedAt }, lang) {
  const t = (key, params) => say(`summary.${key}`, params)[lang]
  const inLang = (text) => text?.[lang] ?? text ?? ''
  // 이름과 오류 문장에도 계정 번호가 들어 있다. 마크다운으로 읽힐 글자는 지운다.
  const safe = (text) => inLang(text).replace(/\d{12}/g, (id) => `…${id.slice(-4)}`).replace(/\b(?:AKIA|ASIA)[A-Z0-9]{8,}/g, '…').replace(/[\r\n|<>`*[\]]+/g, ' ')
  const accountName = (id) => { const alias = accounts.find((a) => a.id === id)?.alias; return safe(alias ? `${alias} ${id}` : id) }
  const who = (arn) => `${safe(arn.split(/[/:]/).at(-1))} (${accountName(arn.split(':')[4])})`
  const line = (f) => `- ${t(f.severity)}: ${who(f.principal)}, ${safe(rules[f.rule]?.title ?? f.text)}`
  /** 너무 길면 앞부분만 적고 나머지는 수로 적는다 */
  const cut = (lines) => lines.length > LINES ? [...lines.slice(0, LINES), `- ${t('more', { n: lines.length - LINES })}`] : lines
  const section = (title, lines, none) => [`## ${title} (${lines.length})`, '', ...(lines.length ? cut(lines) : [none]), '']

  const rank = { high: 0, medium: 1 }, order = Object.keys(rules)
  const added = changes ? findings.filter((f) => changes.added.includes(f.id)) : []
  // 급한 것은 사용자·Role마다 한 줄이다. 낮은 위험으로 다섯 줄을 채우지 않는다.
  const urgent = Object.values(Object.groupBy(findings.filter((f) => f.severity in rank), (f) => f.principal))
    .map((all) => all.toSorted((a, b) => rank[a.severity] - rank[b.severity] || order.indexOf(a.rule) - order.indexOf(b.rule)))
    .sort(([a], [b]) => rank[a.severity] - rank[b.severity] || order.indexOf(a.rule) - order.indexOf(b.rule)).slice(0, URGENT)
    .map((all) => `- ${t(all[0].severity)}: ${who(all[0].principal)}, ${[...new Set(all.map((f) => safe(rules[f.rule].title)))].join(' / ')}`)
  return [
    `# ${t('title')}`, '',
    t('head', { date: asIs(generatedAt.slice(0, 16).replace('T', ' ')), accounts: asIs(accounts.map((a) => accountName(a.id)).join(', ')), all: findings.length, high: findings.filter((f) => f.severity === 'high').length }),
    ...(blocked.length ? ['', t('blocked', { n: blocked.length })] : []),
    ...(Object.values(organization.accounts).includes('unknown') ? ['', t('no-scp')] : []), '',
    ...(changes ? [...section(t('new'), added.map(line), t('none')), ...section(t('resolved'), changes.resolved.map(line), t('none'))] : [t('first'), '']),
    ...section(t('not-read'), notRead.map((n) => `- ${accountName(n.account)} ${safe(n.what)}: ${safe(n.reason)}`), t('none')),
    ...section(t('urgent'), urgent, t('none')),
  ].join('\n')
}

// README 첫 그림. 예시 결과에서 외부 계정이 관리자가 되는 경로 하나만 크게 그린다. npm run demo가 같이 만든다.
const COLORS = {
  light: { bg: '#fff', line: '#d4d4d8', fg: '#18181b', dim: '#5f5f68', amb: '#854900', ambf: '#fff3d6', red: '#b42318', redf: '#fee4e2' },
  dark: { bg: '#111113', line: '#3f3f46', fg: '#f4f4f5', dim: '#a1a1aa', amb: '#fbbf24', ambf: '#3a2c0c', red: '#fb8a80', redf: '#431b18' },
}
const TEXT = {
  ko: {
    title: '외부 계정이 관리자가 되는 길', kinds: ['외부 계정', 'Role', 'Lambda 함수', 'Role'],
    notes: [['조건 없이', 'Role을 쓸 수 있음'], ['이 함수의 코드를', '바꿀 수 있음'], ['바꾼 코드가', '다음 Role로 실행됨'], ['계정 전체', '관리자 권한']],
    fix: ({ name, paths, cuts }) => `먼저 할 일: ${name}의 권한 줄이기. 관리자까지 가는 경로 ${paths}개 중 ${cuts}개가 끊깁니다.`,
  },
  en: {
    title: 'How an external account becomes admin', kinds: ['External account', 'Role', 'Lambda function', 'Role'],
    notes: [['Can use the Role', 'with no conditions'], ['Can change the code', 'of this function'], ['The changed code runs', 'with the next Role'], ['Admin of the', 'whole account']],
    fix: ({ name, paths, cuts }) => `Fix first: reduce the permissions of ${name}. This cuts ${cuts} of the ${paths} paths to admin.`,
  },
}
const WIDE = 880, HIGH = 272, BOX = 182, GAP = 40, TOP = 74, TALL = 64, LOOP = 10

/** 예시 결과에서 그릴 경로 하나. 가상 데이터가 바뀌어 이 경로가 없어지면 그림을 만들지 않고 멈춘다. */
export function pathOf({ principals, hops, findings, fixFirst }) {
  const entry = findings.find((f) => f.rule === 'trust-external' && findings.some((g) => g.rule === 'path-admin' && g.principal === f.principal && g.evidence.en === '1 step'))
  const isAdmin = (arn) => principals.some((p) => p.arn === arn && p.powers.includes('admin'))
  const hop = hops.find((h) => h.from === entry?.principal && h.action === 'lambda:UpdateFunctionCode' && !h.conditional && isAdmin(h.to))
  const fix = fixFirst.fixes[0]
  if (!hop || fix.principal !== hop.from || fix.kind !== 'permission') throw new Error('README 그림에 쓸 경로가 예시 결과에 없음')
  const name = (arn) => arn.split('/').at(-1)
  return { names: [entry.evidence.en.match(/\d{12}/)[0], name(hop.from), hop.compute.split(':').at(-1), name(hop.to)], fix: { name: name(fix.principal), paths: fix.paths, cuts: fix.cuts } }
}

/** 언어와 밝기마다 하나씩: { 'path.svg': '<svg …' } */
export const pictures = (map) => Object.fromEntries(['ko', 'en'].flatMap((lang) => ['light', 'dark'].map((theme) => [`path${lang === 'en' ? '-en' : ''}${theme === 'dark' ? '-dark' : ''}.svg`, picture(pathOf(map), lang, theme)])))

function picture({ names, fix }, lang, theme) {
  const c = COLORS[theme], t = TEXT[lang], middle = TOP + TALL / 2
  const left = (i) => 16 + i * (BOX + GAP)
  const text = (x, y, value, more = '') => `<text x="${x}" y="${y}" ${more}>${value}</text>`
  const box = (i) => {
    const [fill, line, kind] = i === 0 ? [c.ambf, c.amb, c.amb] : i === 3 ? [c.redf, c.red, c.red] : [c.bg, c.line, c.dim]
    const x = left(i), mid = x + BOX / 2
    return `<rect x="${x}" y="${TOP}" width="${BOX}" height="${TALL}" rx="10" fill="${fill}" stroke="${line}" stroke-width="1.5"/>
<rect class="on b${i}" x="${x}" y="${TOP}" width="${BOX}" height="${TALL}" rx="10" fill="none" stroke="${c.red}" stroke-width="3"/>
<g text-anchor="middle">${text(mid, TOP + 25, t.kinds[i], `font-size="13" fill="${kind}"`)}${text(mid, TOP + 47, names[i], `font-size="14.5" font-weight="600" fill="${c.fg}"`)}
${t.notes[i].map((line, n) => text(mid, TOP + TALL + 27 + n * 20, line, `font-size="14" fill="${i === 3 ? c.red : c.dim}"${i === 3 ? ' font-weight="600"' : ''}`)).join('')}</g>`
  }
  const arrow = (i) => {
    const from = left(i) + BOX + 5, to = left(i + 1) - 5
    return `<path d="M${from} ${middle}H${to}M${to - 8} ${middle - 6}l8 6l-8 6" fill="none" stroke="${c.red}" stroke-width="2"/>
<circle class="dot d${i}" cx="${from}" cy="${middle}" r="5" fill="${c.red}"/>`
  }
  // 경로는 늘 다 보이고, 지금 어느 단계인지만 10초에 한 바퀴 움직인다. 움직임을 줄인 화면에서는 멈춰 있다.
  const at = (s) => `${s * 10}%`
  const steps = [0, 1, 2, 3].map((i) => `@keyframes b${i}{0%,${at(i * 2 + 0.4)}{opacity:0}${at(i * 2 + 0.8)},${at(9.2)}{opacity:1}${at(9.8)},100%{opacity:0}}.b${i}{animation:b${i} ${LOOP}s linear infinite}`)
  const moves = [0, 1, 2].map((i) => `@keyframes d${i}{0%,${at(i * 2 + 1.2)}{opacity:0;transform:none}${at(i * 2 + 1.3)}{opacity:1;transform:none}${at(i * 2 + 2.3)}{opacity:1;transform:translateX(${GAP - 14}px)}${at(i * 2 + 2.4)},100%{opacity:0;transform:translateX(${GAP - 14}px)}}.d${i}{animation:d${i} ${LOOP}s linear infinite}`)
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${WIDE} ${HIGH}" width="${WIDE}" height="${HIGH}" role="img" aria-label="${t.title}: ${names.join(' → ')}" font-family="-apple-system,'Apple SD Gothic Neo','Malgun Gothic','Segoe UI',system-ui,sans-serif">
<style>.on,.dot{opacity:0}@media(prefers-reduced-motion:no-preference){${[...steps, ...moves].join('')}}</style>
<rect x=".5" y=".5" width="${WIDE - 1}" height="${HIGH - 1}" rx="12" fill="${c.bg}" stroke="${c.line}"/>
${text(WIDE / 2, 44, t.title, `text-anchor="middle" font-size="20" font-weight="700" fill="${c.fg}"`)}
${[0, 1, 2].map(arrow).join('\n')}
${[0, 1, 2, 3].map(box).join('\n')}
<path d="M16 212H${WIDE - 16}" stroke="${c.line}"/>
${text(WIDE / 2, 245, t.fix(fix), `text-anchor="middle" font-size="15" fill="${c.fg}"`)}
</svg>
`
}

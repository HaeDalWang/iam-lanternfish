import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { run } from '../demo/run.mjs'
import { LANGS, TEXT, say } from '../text.mjs'

const source = (name) => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')
const temp = () => mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-'))

test('모든 문구가 두 언어로 있고 들어가는 값도 같다', () => {
  const holes = (s) => [...new Set([...s.matchAll(/\{(\w+)/g)].map((m) => m[1]))].sort()
  for (const [key, text] of Object.entries(TEXT)) {
    assert.deepEqual(Object.keys(text).sort(), [...LANGS].sort(), key)
    for (const lang of LANGS) assert.ok(text[lang].trim(), `${key}.${lang}`)
    assert.deepEqual(holes(text.ko), holes(text.en), key)
    assert.doesNotMatch(text.en, /[가-힣]/, key)
  }
})

test('코드와 화면은 문구를 직접 적지 않고 text.json에서 가져온다', () => {
  // 주석, 언어 이름, 옛 결과를 읽는 표는 뺀다
  const hangul = (text) => text.split(/\r?\n/).map((l) => l.replace(/\/\*.*?\*\/|(^|\s)\/\/.*$|^\s*\*.*$/g, '')).filter((l) => /[가-힣]/.test(l) && !/<option value="ko"|OLD\b/.test(l))
  for (const name of ['iam-lanternfish.mjs', 'analyze.mjs', 'commands.mjs', 'exposure.mjs', 'fixes.mjs', 'organization.mjs', 'permissions.mjs', 'routes.mjs', 'store.mjs', 'summary.mjs', 'trust.mjs', 'view.html']) assert.deepEqual(hangul(source(name)), [], name)
  const code = ['iam-lanternfish.mjs', 'analyze.mjs', 'commands.mjs', 'exposure.mjs', 'fixes.mjs', 'organization.mjs', 'permissions.mjs', 'store.mjs', 'trust.mjs'].map(source).join('\n')
  for (const [, key] of code.matchAll(/say\('([\w.-]+)'/g)) assert.ok(TEXT[key], key)
  for (const [, key] of source('summary.mjs').matchAll(/\bt\('([\w.-]+)'[,)]/g)) assert.ok(TEXT[`summary.${key}`], key)
  for (const [, key] of source('view.html').matchAll(/\bt\('([\w.-]+)'[,)]/g)) assert.ok(TEXT[`view.${key}`], key)
})

test('영어는 하나와 여럿을 구별한다', () => {
  assert.equal(say('evidence.steps', { n: 1 }).en, '1 step')
  assert.equal(say('evidence.steps', { n: 2 }).en, '2 steps')
})

test('한국어로 만든 결과와 영어로 만든 결과를 비교해도 달라진 것이 없다', () => {
  const out = temp()
  run(out, {}, 'acme-lab', { lang: 'ko' })
  const { changes, dir } = run(out, {}, 'acme-lab', { lang: 'en' })
  assert.deepEqual([changes.added, changes.resolved], [[], []])
  const map = JSON.parse(readFileSync(join(dir, 'map.json'), 'utf8'))
  assert.equal(map.lang, 'en')
  assert.ok(map.findings.every((f) => LANGS.every((lang) => f.text[lang])))
})

test('한국어만 있던 때의 결과와도 비교된다', () => {
  const out = temp()
  const now = run(temp(), {}, 'acme-lab')
  const old = { high: '높음', medium: '중간', low: '낮음', open: '조건 없음', conditional: '조건 있음' }
  mkdirSync(join(out, '2020-01-01T000000'))
  writeFileSync(join(out, '2020-01-01T000000', 'findings.json'), JSON.stringify({ accounts: now.accounts, findings: now.findings.map((f) => ({
    ...f, severity: old[f.severity], text: f.text.ko, evidence: f.evidence?.ko, id: f.id.replace(/\|(open|conditional)$/, (_, k) => `|${old[k]}`),
  })) }))
  assert.ok(now.findings.some((f) => f.id.endsWith('|open')) && now.findings.some((f) => f.id.endsWith('|conditional')))
  const { changes } = run(out, {}, 'acme-lab')
  assert.deepEqual([changes.added, changes.resolved], [[], []])
})

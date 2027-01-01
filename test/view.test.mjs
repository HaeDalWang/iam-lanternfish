// 화면(view.html)의 스크립트를 브라우저 없이 돌려, 오류 없이 무엇이 적히는지 본다
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import vm from 'node:vm'
import { run } from '../demo/run.mjs'

/** 화면 코드가 쓰는 만큼만 흉내 낸 요소. 모양과 위치는 모른다. */
class Element {
  constructor() { Object.assign(this, { children: [], dataset: {}, className: '', hidden: true, value: '', own: '', options: [{}], classList: { contains: (c) => this.className.split(' ').includes(c) } }) }
  set textContent(text) { this.children = []; this.own = text }
  get textContent() { return this.own + this.children.map((c) => c.textContent ?? c).join(' ') }
  append(...children) { this.children.push(...children) }
  replaceChildren(...children) { this.textContent = ''; this.append(...children) }
  get childElementCount() { return this.children.filter((c) => c instanceof Element).length }
  getBoundingClientRect() { return { left: 0, right: 0, top: 0, height: 0 } }
  setAttribute() {}
  insertAdjacentHTML() {}
}
function open(dir, hash = '') {
  const html = readFileSync(join(dir, 'map.html'), 'utf8')
  const parts = {}, make = () => new Element()
  const document = { createElement: make, createElementNS: make, getElementById: (id) => parts[id] ??= make(), documentElement: {}, body: {}, querySelectorAll: () => [] }
  vm.runInNewContext(html.slice(html.indexOf('<script>') + 8, html.lastIndexOf('</script>')), { document, URLSearchParams, Option: Element, location: { hash }, history: {} })
  return parts
}
const scan = (org) => run(mkdtempSync(join(tmpdir(), 'lantern-view-')), {}, 'acme-team,acme-listed,acme-manager', { org })
const role = (name) => `#pick=${encodeURIComponent(`arn:aws:iam::131313131313:role/${name}`)}`

test('조직 정책을 반영했으면 막힌 위험을 따로 보여 준다', () => {
  const { dir, blocked } = scan('acme-manager')
  const home = open(dir)
  assert.equal(home.scp.hidden, true)
  assert.match(home.side.textContent, new RegExp(`SCP·RCP가 막음 \\(${new Set(blocked.map((f) => f.principal)).size}\\)`))
  assert.match(open(dir, role('reads-secrets')).main.textContent, /reads-secrets SCP·RCP가 막음/)
  assert.match(open(dir, `${role('reads-secrets')}&view=table&lang=en`).main.textContent, /reads-secrets +Role +Blocked by SCP\/RCP/)
  assert.match(open(dir, role('reads-secrets')).side.textContent, /SCP·RCP가 막음 .*시크릿·SSM 파라미터 전체 읽기/)
  assert.match(open(dir, role('reads-tables')).side.textContent, /조건에 따라 막힐 수 있음/)
  assert.doesNotMatch(open(dir, role('reads-secrets-exempt')).side.textContent, /SCP·RCP가 막음|막힐 수 있음/)
})
test('무엇부터 고칠까에 숫자와 고치는 방법이 나온다', () => {
  const { dir } = scan('acme-manager')
  const { main } = open(dir, '#view=ask&ask=fix')
  // target-admin은 moves-to-team 하나만 들어올 수 있다(moves-denied는 SCP가 막음)
  assert.match(main.textContent, /관리자까지 가는 경로 \d+개 중 \d+개가 끊김/)
  assert.match(main.textContent, /1 (moves-to-team|target-admin) .*(신뢰 정책에 꼭 필요한 주체만 남기기|권한 줄이기 \(예: sts:AssumeRole\))/)
})
test('조직 정책을 확인하지 못했으면 위쪽에 알리고, 누르면 방법과 계정이 나온다', () => {
  const { dir } = scan('')
  const home = open(dir, '#pick=scp')
  assert.deepEqual([home.scp.hidden, home.scp.textContent], [false, 'SCP 확인 못 함'])
  assert.match(home.side.textContent, /--org-profile.*반영하지 않은 계정 \(3\)/)
})

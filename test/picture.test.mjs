// README 첫 그림이 지금 예시 결과와 같은 경로를 말하는지
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathOf, pictures } from '../demo/picture.mjs'
import { run } from '../demo/run.mjs'

const read = (name) => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')
const { dir } = run(mkdtempSync(join(tmpdir(), 'lantern-picture-')), {}, undefined, { org: 'acme-manager' })
const map = JSON.parse(readFileSync(join(dir, 'map.json')))

test('docs/img의 그림은 예시 결과로 다시 만든 것과 같다', () => {
  for (const [name, svg] of Object.entries(pictures(map))) assert.equal(read(`docs/img/${name}`).replaceAll('\r\n', '\n'), svg, `${name}: npm run demo로 다시 만들기`)
})
test('그림의 이름이 README의 대체 글에도 있다', () => {
  for (const readme of ['README.md', 'README.ko.md']) for (const name of pathOf(map).names) assert.ok(read(readme).includes(name), `${readme}: ${name}`)
})
test('예시에서 그 경로가 없어지면 그림을 만들지 않는다', () => {
  assert.throws(() => pathOf({ ...map, hops: [] }), /경로가 예시 결과에 없음/)
})

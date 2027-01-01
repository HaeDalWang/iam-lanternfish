// docs/demo의 예시 화면과 README의 첫 그림을 다시 만든다: npm run demo
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { pictures } from './picture.mjs'
import { run } from './run.mjs'

const docs = fileURLToPath(new URL('../docs/demo/', import.meta.url))
const out = mkdtempSync(join(tmpdir(), 'iam-lanternfish-demo-'))
run(out, { DEMO_STEP: '1' }, undefined, { org: 'acme-manager' })
const { dir, stdout } = run(out, { DEMO_STEP: '2' }, undefined, { org: 'acme-manager' })
mkdirSync(docs, { recursive: true })
copyFileSync(join(dir, 'map.html'), join(docs, 'index.html'))
copyFileSync(join(dir, 'findings.json'), join(docs, 'findings.json'))
for (const [name, svg] of Object.entries(pictures(JSON.parse(readFileSync(join(dir, 'map.json')))))) writeFileSync(join(docs, '../img', name), svg)
rmSync(out, { recursive: true })
console.log(stdout.split('\n')[0], docs)

// npm으로 설치한 것처럼 공백과 한글이 든 빈 폴더에 넣고 가상 데이터로 끝까지 돌린다: npm run test:install
import assert from 'node:assert/strict'
import { execSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { run } from './run.mjs'

const root = fileURLToPath(new URL('..', import.meta.url))
const home = join(mkdtempSync(join(tmpdir(), 'iam-lanternfish-install-')), 'my app 설치')
mkdirSync(home)
const [{ filename }] = JSON.parse(execSync(`npm pack --json --pack-destination "${home}"`, { cwd: root, encoding: 'utf8' }))
writeFileSync(join(home, 'package.json'), '{}')
execSync(`npm install --ignore-scripts --no-audit --no-fund "./${filename}"`, { cwd: home, stdio: 'inherit' })

const installed = join(home, 'node_modules', 'iam-lanternfish')
const before = readdirSync(installed)
// 윈도우의 .bin은 셸 스크립트라 node로 직접 돌린다
const tool = process.platform === 'win32' ? join(installed, 'iam-lanternfish.mjs') : join(home, 'node_modules', '.bin', 'iam-lanternfish')
const { dir, findings } = run(join(home, 'out dir'), {}, 'acme-prod,acme-shared', { tool })
assert.ok(existsSync(join(dir, 'map.html')) && findings.length > 0)
assert.deepEqual(readdirSync(installed), before, '설치 폴더에 아무것도 쓰지 않는다')
assert.deepEqual(readdirSync(dirname(home)), ['my app 설치'], '이름이 %20으로 바뀐 폴더를 따로 만들지 않는다')
console.log(`설치 확인: ${dir}`)

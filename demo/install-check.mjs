// npm에 올릴 파일을 만들어, 공백과 한글이 든 빈 폴더에 설치하고 가상 데이터로 끝까지 돌린다: npm run test:install
import assert from 'node:assert/strict'
import { execFileSync, execSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { run } from './run.mjs'

const root = fileURLToPath(new URL('..', import.meta.url)), temp = mkdtempSync(join(tmpdir(), 'iam-lanternfish-install-'))
const home = join(temp, 'my app 설치')
mkdirSync(home)
console.log(execFileSync(process.execPath, [join(root, 'tools/pack.mjs')], { encoding: 'utf8' }).trim())
const file = join(root, 'dist', readdirSync(join(root, 'dist')).find((f) => f.endsWith('.tgz')))
writeFileSync(join(home, 'package.json'), '{}')
execSync(`npm install --ignore-scripts --no-audit --no-fund "${file}"`, { cwd: home, stdio: 'inherit' })

const modules = join(home, 'node_modules'), installed = join(modules, 'iam-lanternfish')
const size = readdirSync(modules, { recursive: true }).map((f) => statSync(join(modules, f))).reduce((sum, s) => sum + (s.isFile() ? s.size : 0), 0) / 1e6
console.log(`설치 크기: ${size.toFixed(1)}MB`)
assert.ok(size < 40, '설치 크기는 40MB 아래여야 한다')
assert.deepEqual(readdirSync(modules).filter((f) => !f.startsWith('.')), ['iam-lanternfish'], '다른 패키지를 더 설치하지 않는다')
for (const name of readdirSync(join(installed, 'lib/@actsecurity')).filter((n) => n !== 'log')) assert.ok(readdirSync(join(installed, 'lib/@actsecurity', name)).some((f) => /licen[cs]e/i.test(f)), `${name}의 라이선스 파일`)

const before = readdirSync(installed)
// npx가 부르는 것과 같은 이름으로 빈 폴더에서 돌린다
const printed = execSync('npx --no-install iam-lanternfish --demo --lang ko', { cwd: home, encoding: 'utf8' })
const shown = readdirSync(join(home, 'iam-lanternfish-demo'))[0]
assert.ok(existsSync(join(home, 'iam-lanternfish-demo', shown, 'map.html')) && printed.includes('map.html'), printed)

// 필요한 파일만 복사해도 결과는 저장소에서 돌린 것과 글자 그대로 같아야 한다
const profiles = 'acme-prod,acme-shared,acme-team', options = { org: 'acme-manager' }
// 계정은 먼저 읽은 것부터 적히고 가상 날짜는 지금을 기준으로 만들어지므로, 순서와 시각은 맞춰 놓고 비교한다
const sorted = (v) => Array.isArray(v) ? v.map(sorted).sort((a, b) => JSON.stringify(a) < JSON.stringify(b) ? -1 : 1) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).sort().map(([k, x]) => [k, sorted(x)])) : v
const ours = (dir) => ['findings.json', 'map.json'].map((name) => JSON.stringify(sorted({ ...JSON.parse(readFileSync(join(dir, name), 'utf8').replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, (time) => time.slice(0, 10))), generatedAt: '' }), null, 1))
const here = run(join(temp, 'here'), {}, profiles, options), there = run(join(home, 'out dir'), {}, profiles, { ...options, tool: join(installed, 'iam-lanternfish.mjs') })
assert.ok(here.findings.length > 0)
assert.ok(JSON.stringify(ours(there.dir)) === JSON.stringify(ours(here.dir)), '저장소에서 돌린 결과와 다르다')
assert.deepEqual(readdirSync(installed), before, '설치 폴더에 아무것도 쓰지 않는다')
assert.deepEqual(readdirSync(dirname(home)).sort(), ['here', 'my app 설치'], '이름이 %20으로 바뀐 폴더를 따로 만들지 않는다')
console.log(`설치 확인: ${there.dir}`)

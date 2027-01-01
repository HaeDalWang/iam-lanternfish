// npm에 올릴 패키지를 dist/에 만든다: npm run pack
// iam-lens는 iam-collect에 기대고, iam-collect는 이 도구가 부르지 않는 AWS SDK(127MB)를 끌고 온다.
// 그래서 실제로 읽는 파일만 lib/에 복사하고, 불러오는 경로를 그 사본으로 바꾼다. 계산하는 코드는 한 글자도 바꾸지 않는다.
import { execSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { cp } from 'node:fs/promises' // cpSync는 Node 22 윈도우에서 경로에 한글이 있으면 죽는다
import { builtinModules } from 'node:module'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url)), modules = join(root, 'node_modules')
const dist = join(root, 'dist'), out = join(dist, 'package')
const read = (file) => readFileSync(file, 'utf8')
const write = (file, text) => { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, text) }
const slashed = (path) => path.split(sep).join('/')
const own = JSON.parse(read(join(root, 'package.json')))

/** 통째로 바꾸는 파일. 이 도구가 쓰지 않는 저장 방식(S3, SQLite)과 AWS SDK를 여기서 끊는다. */
const unused = (...names) => names.map((name) => `export class ${name} { constructor() { throw new Error('${name} is not included in iam-lanternfish') } }`).join('\n') + '\n'
const REPLACED = {
  '@actsecurity/iam-collect/dist/esm/index.js': "export { loadConfigFiles } from './config/configFile.js';\nexport { createInMemoryStorageClient, createStorageClient } from './persistence/util.js';\n",
  '@actsecurity/iam-collect/dist/esm/persistence/s3/S3PathBasedPersistenceAdapter.js': unused('S3PathBasedPersistenceAdapter'),
  '@actsecurity/iam-collect/dist/esm/persistence/sqlite/SqliteAwsIamStore.js': unused('SqliteAwsIamStore'),
  '@actsecurity/iam-collect/dist/esm/aws/ClientPool.js': unused('AwsClientPool'),
}
// 저장하는 코드는 명령을 만들어 store.mjs의 가짜 창구에 넘기기만 한다. AWS에 보내지 않는다.
const AWS_SDK = { '@aws-sdk/client-iam': 'export class IAMClient {}\nexport class GetAccountAuthorizationDetailsCommand {}\nexport class ListPolicyTagsCommand {}\n' }

const MIT = (author) => `MIT License

Copyright (c) ${author}

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
`

const packageOf = (name) => JSON.parse(read(join(modules, name, 'package.json')))
function entryOf(name) {
  const { exports, main } = packageOf(name), entry = exports?.['.']?.import ?? main
  return join(modules, name, entry.default ?? entry)
}
/** 타입만 가져오던 자리(import {} from)는 아무 일도 하지 않으므로 지운다 */
const sourceOf = (file) => REPLACED[slashed(relative(modules, file))] ?? read(file).replace(/^import \{\} from .*$/gm, '')
const IMPORT = /^((?:import|export)\b[^'"]*?\bfrom\s*|import\s*|.*?\bimport\()(['"])([^'"]+)\2/gm
const isBuiltin = (name) => name.startsWith('node:') || builtinModules.includes(name)

const copied = new Set()
/** 파일 하나와 거기서 불러오는 것을 모두 lib/에 복사한다 */
function copy(file) {
  const inside = slashed(relative(modules, file)), to = join(out, 'lib', inside)
  if (copied.has(inside)) return to
  copied.add(inside)
  write(to, rewritten(sourceOf(file), file, to))
  // CommonJS로 된 꾸러미(jsonc-parser)가 부르는 파일
  for (const [, name] of sourceOf(file).matchAll(/\brequire\(["'](\.[^"']+)["']\)/g)) copy(resolve(dirname(file), /\.c?js$/.test(name) ? name : `${name}.js`))
  // 모듈 종류(type)를 적은 package.json이 없으면 Node가 CommonJS와 ES 모듈을 구별하지 못한다
  for (let dir = dirname(file); dir.startsWith(modules + sep); dir = dirname(dir)) if (existsSync(join(dir, 'package.json'))) {
    const { name, version, license, type } = JSON.parse(read(join(dir, 'package.json')))
    write(join(out, 'lib', relative(modules, dir), 'package.json'), JSON.stringify({ name, version, license, type }, null, 2) + '\n')
  }
  return to
}
/** 불러오는 경로를 lib/의 사본으로 바꾼 글 */
function rewritten(text, from, to) {
  const link = (target) => { const path = slashed(relative(dirname(to), target)); return path.startsWith('.') ? path : `./${path}` }
  return text.replace(IMPORT, (whole, before, quote, name) => {
    if (isBuiltin(name)) return whole
    if (name.startsWith('.')) { if (from.startsWith(modules)) copy(resolve(dirname(from), name)); return whole }
    if (!AWS_SDK[name]) return before + quote + link(copy(entryOf(name))) + quote
    const stub = join(out, 'lib', `${name.replace('@', '').replace('/', '-')}.js`)
    write(stub, AWS_SDK[name])
    return before + quote + link(stub) + quote
  })
}

rmSync(dist, { recursive: true, force: true })
for (const name of own.files) await cp(join(root, name), join(out, name), { recursive: true })
for (const name of ['README.md', 'README.ko.md', 'LICENSE']) await cp(join(root, name), join(out, name))
for (const name of own.files.filter((name) => name.endsWith('.mjs'))) {
  // store.mjs는 iam-collect의 안쪽 파일을 경로로 부른다
  const text = read(join(root, name)).replace(/import\.meta\.resolve\('([^']+)'\)/g, (_, pkg) => `new URL('./lib/${slashed(relative(modules, entryOf(pkg)))}', import.meta.url)`)
  for (const [, inner] of text.matchAll(/new URL\('([^']+)', collect\)/g)) copy(join(dirname(entryOf('@actsecurity/iam-collect')), inner))
  writeFileSync(join(out, name), rewritten(text, join(root, name), join(out, name)))
}
const packages = [...new Set([...copied].map((file) => file.split('/').slice(0, file.startsWith('@') ? 2 : 1).join('/')))].sort()
if (packages.includes('@actsecurity/iam-data')) await cp(join(modules, '@actsecurity/iam-data/data'), join(out, 'lib/@actsecurity/iam-data/data'), { recursive: true })
for (const name of packages) {
  const notices = readdirSync(join(modules, name)).filter((f) => /licen[cs]e|notice/i.test(f))
  for (const file of notices) await cp(join(modules, name, file), join(out, 'lib', name, file))
  if (notices.length) continue
  // 라이선스 파일 없이 package.json에만 적어 둔 꾸러미. MIT만 대신 적을 수 있다.
  const { license, author } = packageOf(name)
  if (license !== 'MIT' || !author) throw new Error(`${name}의 라이선스 파일이 없다. lib/에 무엇을 남길지 정해야 한다`)
  write(join(out, 'lib', name, 'LICENSE.txt'), `${name} ships no license file. Its package.json declares MIT and names this author.\n\n${MIT(author.name ?? author)}`)
}

if (packages.some((name) => /^@(aws-sdk|smithy)\//.test(name))) throw new Error(`AWS SDK가 다시 딸려 왔다. 새로 생긴 import를 tools/pack.mjs에서 끊어야 한다: ${packages.join(', ')}`)
const home = ({ repository }) => (repository.url ?? repository).replace(/^git\+|\.git$/g, '').replace('ssh://git@', 'https://')
const sources = packages.map((name) => { const pkg = packageOf(name); return `| ${name} | ${pkg.version} | ${pkg.license} | ${home(pkg)} |` })
write(join(out, 'lib/SOURCES.md'), `# Copied packages

iam-lanternfish includes the parts of these packages that it runs, so that installing it does not also install the AWS SDK. Each folder keeps the license of its package.

| Package | Version | License | Source |
| --- | --- | --- | --- |
${sources.join('\n')}

The files come from the packages of the same version on npm. What was changed when they were copied:

- Import paths point to the copies in this folder, and empty type-only imports are removed.
- These files are replaced, because iam-lanternfish stores data only in local files and never calls AWS through the SDK: ${Object.keys(REPLACED).map((f) => `\`${f}\``).join(', ')}. \`${Object.keys(AWS_SDK).map((n) => n.replace('@', '').replace('/', '-')).join(', ')}.js\` stands in for the AWS SDK.

The copies are made by \`tools/pack.mjs\` in ${home(own)}, which also holds the source of iam-lanternfish itself (AGPL-3.0-or-later).
`)
// 라이브러리는 lib/에 담았으므로 dependencies를 뺀다
const { private: _, scripts, dependencies, files, ...manifest } = own
write(join(out, 'package.json'), JSON.stringify({ ...manifest, files: [...files, 'lib'] }, null, 2) + '\n')
const [{ filename, size, unpackedSize, entryCount }] = JSON.parse(execSync(`npm pack --json --ignore-scripts --pack-destination "${dist}"`, { cwd: out, encoding: 'utf8' }))
console.log(`${join('dist', filename)}: ${entryCount} files, ${(size / 1e6).toFixed(1)}MB (${(unpackedSize / 1e6).toFixed(1)}MB installed), ${packages.length} packages copied`)

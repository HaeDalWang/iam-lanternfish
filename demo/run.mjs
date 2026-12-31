// 가상 회사 데이터로 실제 iam-lanternfish.mjs를 돌린다. 테스트와 예시 화면이 같이 쓴다.
import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = fileURLToPath(new URL('.', import.meta.url))
export function run(out, env = {}, profiles = 'acme-prod,acme-shared') {
  const stdout = execFileSync(process.execPath, [join(here, '../iam-lanternfish.mjs'), '--profiles', profiles, '--regions', 'ap-northeast-2', '--out', out],
    { env: { ...process.env, ...env, PATH: join(here, 'bin') + delimiter + process.env.PATH }, encoding: 'utf8' })
  const dir = join(out, readdirSync(out).sort().at(-1))
  return { dir, stdout, ...JSON.parse(readFileSync(join(dir, 'findings.json'), 'utf8')) }
}

// 가상 회사 데이터로 실제 iam-lanternfish.mjs를 돌린다. 테스트와 예시 화면이 같이 쓴다.
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = fileURLToPath(new URL('.', import.meta.url))
const work = join(tmpdir(), 'iam-lanternfish-demo')
const isWindows = process.platform === 'win32'

/** 가짜 aws를 먼저 찾게 하는 환경변수. 실제 AWS CLI나 사용자 캐시는 건드리지 않는다. */
export function fakeAws(env = {}) {
  const bin = isWindows ? join(work, 'bin') : join(here, 'bin')
  if (isWindows && !existsSync(join(bin, 'aws.exe'))) {
    // 윈도우는 확장자 없는 스크립트를 실행하지 못한다. node.exe를 aws.exe로 복사하고 시작할 때 가짜 aws를 읽게 한다.
    mkdirSync(bin, { recursive: true })
    // 테스트 파일은 동시에 돈다. 다 복사한 뒤에 옮기고, 남이 먼저 만들었으면 그것을 쓴다.
    const part = join(bin, `aws-${process.pid}.tmp`)
    copyFileSync(process.execPath, part)
    try { renameSync(part, join(bin, 'aws.exe')) } catch (e) { if (!existsSync(join(bin, 'aws.exe'))) throw e }
  }
  const path = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH'
  // 언어를 고르지 않은 테스트가 컴퓨터마다 달라지지 않게 한국어로 둔다
  return { ...process.env, LC_ALL: 'ko_KR.UTF-8', XDG_CACHE_HOME: join(work, 'cache'), ...(isWindows && { NODE_OPTIONS: `--import=${pathToFileURL(join(here, 'windows.mjs'))}` }), [path]: bin + delimiter + process.env[path], ...env }
}
/** 도구를 그대로 돌리고 { status, stdout, stderr }를 돌려준다 */
export const start = (args, env = fakeAws(), tool = join(here, '../iam-lanternfish.mjs')) =>
  spawnSync(process.execPath, [tool, ...args], { env, encoding: 'utf8' })

export function run(out, env = {}, profiles = 'acme-prod,acme-shared', { tool, lang = 'ko', org } = {}) {
  const { status, stdout, stderr } = start(['--profiles', profiles, '--regions', 'ap-northeast-2', '--out', out, '--lang', lang, ...(org ? ['--org-profile', org] : [])], fakeAws(env), tool)
  if (status !== 0) throw new Error(`iam-lanternfish 실패(${status}): ${stderr}`)
  const dir = join(out, readdirSync(out).sort().at(-1))
  return { dir, stdout, ...JSON.parse(readFileSync(join(dir, 'findings.json'), 'utf8')) }
}

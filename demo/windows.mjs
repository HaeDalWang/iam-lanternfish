// 윈도우 시험용. aws.exe(node.exe의 사본)로 시작했을 때만 가짜 aws로 바꾼다.
import { basename } from 'node:path'
if (/aws\.exe$/i.test(process.execPath)) {
  // node는 첫 인자(sts, iam 등)를 실행할 파일로 보고 전체 경로로 바꿔 둔다
  process.argv.splice(1, 1, 'aws', basename(process.argv[1]))
  await import(new URL('./aws.mjs', import.meta.url))
  await new Promise((done) => process.stdout.write('', done))
  process.exit(0)
}

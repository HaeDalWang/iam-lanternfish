import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import { test } from 'node:test'
import { accounts } from '../demo/acme.mjs'
import { saveAccount } from '../store.mjs'

const { id, iam } = accounts()['acme-lab']
/** 느린 디스크. 저장이 끝난 것만 saved에 남는다. */
const slow = (saved, fail) => ({
  syncResourceList: async (account, { resourceType }) => { await sleep(1); if (fail?.(`list:${resourceType}`)) throw new Error('disk full') },
  saveResourceMetadata: async (account, arn, key, value) => { await sleep(1); if (fail?.(arn)) throw new Error('disk full'); saved.push({ arn, key, value }) },
})

test('저장이 느려도 모든 사용자의 그룹이 저장된 뒤에 끝난다', async () => {
  const saved = []
  await saveAccount(slow(saved), id, iam)
  const groups = saved.filter((s) => s.arn.includes(':user/') && s.key === 'groups')
  assert.deepEqual(groups.map((s) => s.arn), iam.UserDetailList.map((u) => u.Arn))
  assert.deepEqual(groups.find((s) => s.arn.endsWith('/admin.kim')).value, [`arn:aws:iam::${id}:group/admins`])
})

test('사용자가 없는 계정도 끝난다', async () => {
  const saved = []
  await saveAccount(slow(saved), id, { ...iam, UserDetailList: [] })
  assert.ok(saved.length > 0 && !saved.some((s) => s.arn.includes(':user/')))
})

test('사용자를 저장하지 못하면 실패로 끝난다', async () => {
  await assert.rejects(saveAccount(slow([], (arn) => arn.endsWith('/admin.kim')), id, iam), /disk full/)
  await assert.rejects(saveAccount(slow([], (arn) => arn.endsWith('/lambda-admin')), id, iam), /disk full/)
  for (const type of ['user', 'role']) await assert.rejects(saveAccount(slow([], (what) => what === `list:${type}`), id, iam), /disk full/)
})

import { afterEach, describe, expect, it, vi } from 'vitest'

const { authorization } = vi.hoisted(() => ({ authorization: vi.fn() }))
vi.mock('@/access/authorization', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/access/authorization')>()),
  getAuthorization: authorization,
}))
vi.mock('payload', async (importOriginal) => ({
  ...(await importOriginal<typeof import('payload')>()),
  createLocalReq: vi.fn(async ({ user }) => ({ user, context: {} })),
}))

import { dashboardAggregate } from '@/application/dashboardCache'

afterEach(() => {
  vi.useRealTimers()
  vi.resetAllMocks()
})

describe('dashboard aggregate cache', () => {
  it('coalesces requests, isolates scopes and payloads, and expires entries', async () => {
    vi.useFakeTimers()
    let sites = ['a']
    authorization.mockImplementation(async () => ({ isAdmin: false, readableSiteIDs: sites }))
    const user = {
      id: 'user',
      collection: 'users',
      role: 'role',
      email: 'u@example.com',
      createdAt: '',
      updatedAt: '',
    } as const
    const payload = { findByID: vi.fn(async () => user) } as never
    const otherPayload = { findByID: vi.fn(async () => user) } as never
    let finish!: (value: number) => void
    const load = vi.fn(() => new Promise<number>((resolve) => (finish = resolve)))
    const first = dashboardAggregate({ payload, user }, ['count'], load)
    const second = dashboardAggregate({ payload, user }, ['count'], load)
    await vi.waitFor(() => expect(load).toHaveBeenCalledTimes(1))
    finish(1)
    expect(await Promise.all([first, second])).toEqual([1, 1])
    expect(authorization).toHaveBeenCalledTimes(2)
    const next = vi.fn(async () => 2)
    sites = ['b']
    expect(await dashboardAggregate({ payload, user }, ['count'], next)).toBe(2)
    expect(await dashboardAggregate({ payload: otherPayload, user }, ['count'], next)).toBe(2)
    sites = ['a']
    vi.advanceTimersByTime(30_000)
    expect(await dashboardAggregate({ payload, user }, ['count'], next)).toBe(2)
    expect(next).toHaveBeenCalledTimes(3)
  })

  it('does not cache failures or unsafe contexts', async () => {
    authorization.mockResolvedValue({ isAdmin: true, readableSiteIDs: [] })
    const user = {
      id: 'user',
      collection: 'users',
      role: 'role',
      email: 'u@example.com',
      createdAt: '',
      updatedAt: '',
    } as const
    const payload = { findByID: vi.fn(async () => user) } as never
    const load = vi.fn().mockRejectedValueOnce(new Error('failed')).mockResolvedValue(1)
    await expect(dashboardAggregate({ payload, user }, 'query', load)).rejects.toThrow('failed')
    expect(await dashboardAggregate({ payload, user }, 'query', load)).toBe(1)
    await dashboardAggregate({ payload, user, req: {} as never }, 'query', load)
    await dashboardAggregate({ payload }, 'query', load)
    expect(load).toHaveBeenCalledTimes(4)
    await expect(
      dashboardAggregate({ payload, user: { ...user, role: 'previous' } }, 'query', load),
    ).rejects.toThrow('Your role has changed')
    expect(load).toHaveBeenCalledTimes(4)
  })
})

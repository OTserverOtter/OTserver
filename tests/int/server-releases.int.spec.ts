import { randomUUID } from 'node:crypto'
import config from '@/payload.config'
import { APIError, createLocalReq, getPayload, type Payload, type PayloadRequest } from 'payload'
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'

import {
  EVENTS_COLLECTION,
  listUnacknowledgedEvents,
  type EventDocument,
} from '../../src/application/events'
import {
  executeServerReleaseCheck,
  fetchGhcrTags,
  getServerReleaseStatus,
  queueServerReleaseCheck,
  scheduleServerReleaseCheck,
  SERVER_RELEASE_CHECK_INTERVAL_MS,
  SERVER_RELEASE_CHECK_TASK,
} from '../../src/application/serverReleases'
import { readApplicationSettings } from '../../src/application/settings'
import { ensureAdminRole } from '../../src/collections/UserRoles'
import {
  assertAllowedGhcrURL,
  buildServerReleaseEventInput,
  compareServerVersions,
  findHighestServerVersion,
  findLatestServerRelease,
  OTSERVER_GHCR_IMAGE,
  OTSERVER_GHCR_TAGS_PATH,
  OTSERVER_PACKAGE_URL,
  parseNextLinkURL,
  parseServerReleaseVersion,
  readCurrentServerVersion,
  shouldNotifyServerRelease,
  type ServerReleaseEnv,
} from '../../src/domain/serverReleases'
import { checkServerRelease } from '../../src/globals/ApplicationSettings'

const TOKEN_URL =
  'https://ghcr.io/token?service=ghcr.io&scope=repository:otserverotter/otserver:pull'
const TAGS_URL = 'https://ghcr.io/v2/otserverotter/otserver/tags/list?n=100'

const makeGhcrFetch = (
  pages: Array<{ link?: string; tags: unknown }>,
  options: { tokenField?: 'access_token' | 'token'; tokenValue?: string } = {},
) => {
  const tokenField = options.tokenField ?? 'token'
  const tokenValue = options.tokenValue ?? 'ghcr-anon-token-123'
  const pageURLs = pages.map((_, index) =>
    index === 0 ? TAGS_URL : `${TAGS_URL}&last=page-${index}`,
  )

  return vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    if (url === TOKEN_URL) {
      return new Response(JSON.stringify({ [tokenField]: tokenValue }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }
    const pageIndex = pageURLs.indexOf(url)
    if (pageIndex >= 0) {
      const auth = (init?.headers as Record<string, string> | undefined)?.Authorization
      expect(auth).toBe(`Bearer ${tokenValue}`)
      const headers: Record<string, string> = { 'content-type': 'application/json' }
      if (pages[pageIndex]!.link !== undefined) headers.link = pages[pageIndex]!.link!
      else if (pageIndex + 1 < pages.length) {
        headers.link = `</v2/otserverotter/otserver/tags/list?n=100&last=page-${pageIndex + 1}>; rel="next"`
      }
      return new Response(
        JSON.stringify({ name: 'otserverotter/otserver', tags: pages[pageIndex]!.tags }),
        {
          status: 200,
          headers,
        },
      )
    }
    throw new Error(`Unexpected GHCR URL: ${url}`)
  }) as unknown as typeof fetch
}

describe('OTserver release version domain rules', () => {
  it('parses and compares strict stable semver versions while rejecting non-stable tags', () => {
    expect(parseServerReleaseVersion('0.27.0')).toEqual({
      major: 0,
      minor: 27,
      normalized: '0.27.0',
      patch: 0,
      raw: '0.27.0',
    })
    expect(parseServerReleaseVersion('  v1.10.3  ')).toEqual({
      major: 1,
      minor: 10,
      normalized: '1.10.3',
      patch: 3,
      raw: 'v1.10.3',
    })

    for (const invalid of [
      null,
      undefined,
      42,
      '',
      '   ',
      'latest',
      'main',
      'dev',
      '0.27',
      'v0.27',
      '0.27.0-rc.1',
      '0.27.0+build.1',
      'sha-abcdef0',
      'sha256-abcdef0.sig',
      'sha256-abcdef0.att',
      '01.2.3',
      '0.02.3',
      '0.2.03',
      `v${'1'.repeat(64)}.0.0`,
      '9007199254740993.0.0',
    ]) {
      expect(parseServerReleaseVersion(invalid)).toBeNull()
    }

    expect(readCurrentServerVersion({ OTSERVER_VERSION: 'v0.27.0' })?.normalized).toBe('0.27.0')
    expect(readCurrentServerVersion({ OTSERVER_VERSION: 'main' })).toBeNull()
    expect(readCurrentServerVersion({})).toBeNull()

    expect(compareServerVersions('0.9.0', '0.10.0')).toBe(-1)
    expect(compareServerVersions('0.10.0', '0.9.0')).toBe(1)
    expect(compareServerVersions('0.27.0', '1.0.0')).toBe(-1)
    expect(compareServerVersions('1.0.0', '0.27.0')).toBe(1)
    expect(compareServerVersions('0.27.1', '0.27.2')).toBe(-1)
    expect(compareServerVersions('0.27.2', '0.27.1')).toBe(1)
    expect(compareServerVersions('v0.27.0', '0.27.0')).toBe(0)
    expect(() => compareServerVersions('invalid', '0.27.0')).toThrow('Invalid OTserver release')
  })

  it('finds the highest newer stable release and evaluates notification deduplication', () => {
    const tags = [
      'latest',
      'main',
      '0.27',
      '0.27.0',
      'v0.28.0',
      '0.28.1-rc.1',
      'sha256-1234.sig',
      'sha256-1234.att',
      123,
    ]
    expect(findHighestServerVersion(tags)?.normalized).toBe('0.28.0')
    expect(findHighestServerVersion(['latest', '0.27', 'sha-abc'])).toBeNull()
    expect(findLatestServerRelease('0.27.0', tags)?.normalized).toBe('0.28.0')
    expect(findLatestServerRelease('0.28.0', tags)).toBeNull()
    expect(findLatestServerRelease('0.29.0', tags)).toBeNull()
    expect(findLatestServerRelease('invalid', tags)).toBeNull()
    expect(findLatestServerRelease('0.27.0', ['latest', '0.27'])).toBeNull()

    expect(shouldNotifyServerRelease('0.28.0', null)).toBe(true)
    expect(shouldNotifyServerRelease('0.28.0', 'invalid')).toBe(true)
    expect(shouldNotifyServerRelease('0.28.0', '0.27.0')).toBe(true)
    expect(shouldNotifyServerRelease('0.28.0', '0.28.0')).toBe(false)
    expect(shouldNotifyServerRelease('0.28.0', '0.29.0')).toBe(false)
    expect(shouldNotifyServerRelease('invalid', null)).toBe(false)
  })

  it('validates GHCR URLs and parses Link pagination headers strictly', () => {
    expect(
      assertAllowedGhcrURL(
        'https://ghcr.io:443/v2/otserverotter/otserver/tags/list?n=100',
        OTSERVER_GHCR_TAGS_PATH,
      ),
    ).toBe('https://ghcr.io/v2/otserverotter/otserver/tags/list?n=100')
    expect(() => assertAllowedGhcrURL('http://[::1', '/token')).toThrow('invalid URL')
    for (const disallowed of [
      'http://ghcr.io/v2/otserverotter/otserver/tags/list',
      'https://evil.example/v2/otserverotter/otserver/tags/list',
      'https://ghcr.io:8443/v2/otserverotter/otserver/tags/list',
      'https://user:pass@ghcr.io/v2/otserverotter/otserver/tags/list',
      'https://ghcr.io/v2/other/repo/tags/list',
    ]) {
      expect(() => assertAllowedGhcrURL(disallowed, OTSERVER_GHCR_TAGS_PATH)).toThrow(
        'unsupported URL',
      )
    }

    expect(parseNextLinkURL(null)).toBeNull()
    expect(parseNextLinkURL('   ')).toBeNull()
    expect(
      parseNextLinkURL('</v2/otserverotter/otserver/tags/list?last=0.1.0>; rel="prev"'),
    ).toBeNull()
    expect(
      parseNextLinkURL('malformed-entry, , </v2/otserverotter/otserver/tags/list?n=100>; foo=bar'),
    ).toBeNull()
    expect(
      parseNextLinkURL(
        '</v2/otserverotter/otserver/tags/list?last=0.1.0>; rel="prev", </v2/otserverotter/otserver/tags/list?last=0.27.0&n=100>; rel="next"',
      ),
    ).toBe('https://ghcr.io/v2/otserverotter/otserver/tags/list?last=0.27.0&n=100')
    expect(parseNextLinkURL('</v2/otserverotter/otserver/tags/list?last=0.27.0>; rel=next')).toBe(
      'https://ghcr.io/v2/otserverotter/otserver/tags/list?last=0.27.0',
    )
    expect(() =>
      parseNextLinkURL('<https://evil.example/v2/otserverotter/otserver/tags/list>; rel="next"'),
    ).toThrow('unsupported URL')

    const eventInput = buildServerReleaseEventInput('0.27.0', '0.28.0')
    expect(eventInput).toEqual({
      audience: 'roles',
      category: 'system',
      eventKey: 'otserver.release.available:0.28.0',
      message: `A new OTserver container image (0.28.0) is available (currently running 0.27.0). Review the package at ${OTSERVER_PACKAGE_URL}.`,
      metadata: {
        currentVersion: '0.27.0',
        image: OTSERVER_GHCR_IMAGE,
        latestVersion: '0.28.0',
        packageUrl: OTSERVER_PACKAGE_URL,
      },
      severity: 'info',
      sourceCollection: 'application-settings',
      title: 'OTserver 0.28.0 is available',
    })
    expect('link' in eventInput).toBe(false)
  })
})

describe('GHCR OCI Distribution v2 client', () => {
  const logger = { info: vi.fn(), warn: vi.fn() } as unknown as Payload['logger']

  afterEach(() => vi.clearAllMocks())

  it('exchanges an anonymous token and paginates tags cleanly', async () => {
    const fetchImpl = makeGhcrFetch(
      [
        { tags: ['0.25.0', '0.26.0', 999] },
        { tags: null },
        { tags: ['0.27.0', 'latest'], link: '' },
      ],
      { tokenField: 'access_token', tokenValue: 'tok-abc' },
    )
    const tags = await fetchGhcrTags({ fetchImpl, logger })
    expect(tags).toEqual(['0.25.0', '0.26.0', '0.27.0', 'latest'])
    expect(fetchImpl).toHaveBeenCalledTimes(4)
  })

  it('classifies transient network/rate-limit errors as 503 and malformed/unsafe responses as 400', async () => {
    await expect(
      fetchGhcrTags({
        fetchImpl: vi
          .fn()
          .mockRejectedValueOnce(new Error('network down')) as unknown as typeof fetch,
        logger,
      }),
    ).rejects.toMatchObject({ status: 503 })

    for (const response of [
      new Response('rate limited', { status: 429 }),
      new Response('unavailable', { status: 502 }),
      new Response('rate limited', { status: 403, headers: { 'x-ratelimit-remaining': '0' } }),
    ]) {
      await expect(
        fetchGhcrTags({
          fetchImpl: vi.fn().mockResolvedValueOnce(response) as unknown as typeof fetch,
          logger,
        }),
      ).rejects.toMatchObject({ status: 503 })
    }

    for (const response of [
      new Response('forbidden', { status: 403, headers: { 'x-ratelimit-remaining': '5' } }),
      new Response('not found', { status: 404 }),
      new Response(null, { status: 200 }),
      new Response('x', { status: 200, headers: { 'content-length': String(100_000) } }),
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(70_000))
            controller.close()
          },
        }),
        { status: 200 },
      ),
      new Response('not-json', { status: 200 }),
      new Response(JSON.stringify({ token: '' }), { status: 200 }),
      new Response(JSON.stringify({ token: 'has space' }), { status: 200 }),
    ]) {
      await expect(
        fetchGhcrTags({
          fetchImpl: vi.fn().mockResolvedValueOnce(response) as unknown as typeof fetch,
          logger,
        }),
      ).rejects.toMatchObject({ status: 400 })
    }

    await expect(
      fetchGhcrTags({
        fetchImpl: vi.fn().mockResolvedValueOnce(
          new Response(
            new ReadableStream({
              start(controller) {
                controller.error(new Error('stream interrupted'))
              },
            }),
            { status: 200 },
          ),
        ) as unknown as typeof fetch,
        logger,
      }),
    ).rejects.toMatchObject({ status: 503 })

    // Invalid tag payloads
    for (const body of ['not-json', JSON.stringify([]), JSON.stringify({ tags: 'not-array' })]) {
      const fetchImpl = vi
        .fn()
        .mockResolvedValueOnce(new Response(JSON.stringify({ token: 'tok' }), { status: 200 }))
        .mockResolvedValueOnce(new Response(body, { status: 200 })) as unknown as typeof fetch
      await expect(fetchGhcrTags({ fetchImpl, logger })).rejects.toMatchObject({ status: 400 })
    }

    // Disallowed pagination link
    await expect(
      fetchGhcrTags({
        fetchImpl: makeGhcrFetch([
          {
            tags: ['0.27.0'],
            link: '<https://evil.example/v2/otserverotter/otserver/tags/list>; rel="next"',
          },
        ]),
        logger,
      }),
    ).rejects.toMatchObject({ status: 400 })

    // Pagination loop
    await expect(
      fetchGhcrTags({
        fetchImpl: makeGhcrFetch([
          {
            tags: ['0.27.0'],
            link: '</v2/otserverotter/otserver/tags/list?n=100>; rel="next"',
          },
        ]),
        logger,
      }),
    ).rejects.toMatchObject({ status: 400 })

    // Too many pages (> 20)
    const manyPagesFetch = vi.fn(async (input: string | URL | Request) => {
      const url = String(input)
      if (url === TOKEN_URL) return new Response(JSON.stringify({ token: 'tok' }), { status: 200 })
      const current = new URL(url).searchParams.get('page') || '0'
      const next = Number(current) + 1
      return new Response(JSON.stringify({ tags: [`0.0.${next}`] }), {
        status: 200,
        headers: {
          link: `</v2/otserverotter/otserver/tags/list?n=100&page=${next}>; rel="next"`,
        },
      })
    }) as unknown as typeof fetch
    await expect(fetchGhcrTags({ fetchImpl: manyPagesFetch, logger })).rejects.toMatchObject({
      status: 400,
    })

    // Too many tags (> 10,000)
    const hugeTags = Array.from({ length: 10_001 }, (_, i) => `0.0.${i}`)
    await expect(
      fetchGhcrTags({ fetchImpl: makeGhcrFetch([{ tags: hugeTags }]), logger }),
    ).rejects.toMatchObject({ status: 400 })
  })
})

describe('OTserver release notifications integration', () => {
  let payload: Payload
  let originalSettings: Awaited<ReturnType<typeof readApplicationSettings>>
  let adminRoleID: string
  let systemRoleID: string
  let plainRoleID: string
  let adminUser: { collection: 'users'; email: string; id: string; role: string }
  let systemUser: { collection: 'users'; email: string; id: string; role: string }
  let plainUser: { collection: 'users'; email: string; id: string; role: string }
  const createdEventIDs: string[] = []
  const createdJobIDs: string[] = []

  const setSettings = (data: Record<string, unknown>) =>
    payload.updateGlobal({
      slug: 'application-settings',
      data: data as never,
      overrideAccess: true,
    })

  const makeReq = async (
    user?: { collection: 'users'; email: string; id: string; role: string } | null,
    options: { origin?: string; url?: string } = {},
  ): Promise<PayloadRequest> =>
    createLocalReq(
      {
        req: {
          headers: new Headers(
            options.origin
              ? { host: 'otserver.example', origin: options.origin }
              : { host: 'otserver.example' },
          ),
          url:
            options.url ??
            'https://otserver.example/api/globals/application-settings/check-release',
        },
        user: (user ?? undefined) as never,
      },
      payload,
    )

  beforeAll(async () => {
    payload = await getPayload({ config })
    originalSettings = await readApplicationSettings(payload)
    const adminRole = await ensureAdminRole(payload)
    adminRoleID = String(adminRole.id)

    const systemRole = await payload.create({
      collection: 'user-roles',
      data: {
        name: `Release System Alert Role ${randomUUID()}`,
        alertCategories: ['system'],
        permissions: [],
      },
      overrideAccess: true,
    })
    systemRoleID = String(systemRole.id)

    const plainRole = await payload.create({
      collection: 'user-roles',
      data: {
        name: `Release Unsubscribed Role ${randomUUID()}`,
        alertCategories: ['inventory'],
        permissions: [],
      },
      overrideAccess: true,
    })
    plainRoleID = String(plainRole.id)

    const createUser = async (prefix: string, role: string) => {
      const doc = await payload.create({
        collection: 'users',
        data: {
          email: `${prefix}-${randomUUID()}@example.test`,
          password: randomUUID(),
          role,
        },
        overrideAccess: true,
      })
      return { collection: 'users' as const, email: doc.email, id: String(doc.id), role }
    }

    adminUser = await createUser('release-admin', adminRoleID)
    systemUser = await createUser('release-system', systemRoleID)
    plainUser = await createUser('release-plain', plainRoleID)
  })

  afterEach(async () => {
    vi.unstubAllEnvs()
    vi.restoreAllMocks()
    await setSettings({
      events: {
        retentionDays: originalSettings.events?.retentionDays ?? 14,
        serverReleaseNotifications: true,
      },
      serverReleaseCheck: {
        requestedAt: null,
        lastCheckedAt: null,
        latestVersion: null,
        lastNotifiedVersion: null,
        lastNotifiedAt: null,
        error: null,
        jobID: null,
      },
    })
  })

  afterAll(async () => {
    for (const id of createdEventIDs) {
      await payload
        .delete({ collection: EVENTS_COLLECTION, id, overrideAccess: true })
        .catch(() => undefined)
    }
    for (const id of createdJobIDs) {
      await payload
        .delete({ collection: 'payload-jobs', id, overrideAccess: true })
        .catch(() => undefined)
    }
    await setSettings({
      events: originalSettings.events ?? { retentionDays: 14, serverReleaseNotifications: true },
      serverReleaseCheck: originalSettings.serverReleaseCheck ?? null,
    })
    for (const user of [adminUser, systemUser, plainUser]) {
      if (user?.id)
        await payload
          .delete({ collection: 'users', id: user.id, overrideAccess: true })
          .catch(() => undefined)
    }
    for (const roleID of [systemRoleID, plainRoleID]) {
      if (roleID)
        await payload
          .delete({ collection: 'user-roles', id: roleID, overrideAccess: true })
          .catch(() => undefined)
    }
    await payload.destroy()
  })

  it('skips without contacting GHCR when unversioned, env-disabled, or disabled in settings', async () => {
    const fetchMock = vi.fn()
    const cases: Array<{
      env: ServerReleaseEnv
      enabled: boolean
      expectedCurrent: string | null
    }> = [
      { env: {}, enabled: true, expectedCurrent: null },
      { env: { OTSERVER_VERSION: 'main' }, enabled: true, expectedCurrent: null },
      {
        env: { OTSERVER_VERSION: '0.27.0', OTSERVER_RELEASE_CHECKS: 'off' },
        enabled: true,
        expectedCurrent: '0.27.0',
      },
      { env: { OTSERVER_VERSION: '0.27.0' }, enabled: false, expectedCurrent: '0.27.0' },
    ]

    for (const testCase of cases) {
      await setSettings({
        events: { retentionDays: 14, serverReleaseNotifications: testCase.enabled },
      })
      const result = await executeServerReleaseCheck(payload, {
        env: testCase.env,
        fetchImpl: fetchMock as unknown as typeof fetch,
      })
      expect(result).toEqual({
        currentVersion: testCase.expectedCurrent,
        latestVersion: null,
        status: 'skipped',
        updateAvailable: false,
      })
    }
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('emits role-based system notification on newer GHCR release, deduplicates across event deletion, and notifies again on a newer drop', async () => {
    const fetchV28 = makeGhcrFetch([
      { tags: ['latest', '0.27', '0.27.0', '0.28.0', '0.28.1-rc.1', 'sha256-abc.sig'] },
    ])

    const first = await executeServerReleaseCheck(payload, {
      env: { OTSERVER_VERSION: 'v0.27.0' },
      fetchImpl: fetchV28,
      now: () => Date.parse('2026-12-26T12:00:00.000Z'),
    })
    expect(first).toEqual({
      currentVersion: '0.27.0',
      latestVersion: '0.28.0',
      status: 'notified',
      updateAvailable: true,
    })

    const emitted = await payload.find({
      collection: EVENTS_COLLECTION,
      depth: 0,
      overrideAccess: true,
      where: { eventKey: { equals: 'otserver.release.available:0.28.0' } },
    })
    expect(emitted.totalDocs).toBe(1)
    const eventDoc = emitted.docs[0] as unknown as EventDocument
    createdEventIDs.push(String(eventDoc.id))
    expect(eventDoc).toMatchObject({
      audience: 'roles',
      category: 'system',
      eventKey: 'otserver.release.available:0.28.0',
      severity: 'info',
      sourceCollection: 'application-settings',
      title: 'OTserver 0.28.0 is available',
    })
    expect(eventDoc.link).toBeFalsy()
    expect(eventDoc.message).toContain(OTSERVER_PACKAGE_URL)
    expect(eventDoc.metadata).toEqual({
      currentVersion: '0.27.0',
      image: OTSERVER_GHCR_IMAGE,
      latestVersion: '0.28.0',
      packageUrl: OTSERVER_PACKAGE_URL,
    })

    // Admin and system-subscribed role receive it; unsubscribed non-admin role does not.
    const adminInbox = await listUnacknowledgedEvents(await makeReq(adminUser))
    expect(adminInbox.events.some((item) => item.id === String(eventDoc.id))).toBe(true)

    const systemInbox = await listUnacknowledgedEvents(await makeReq(systemUser))
    expect(systemInbox.events.some((item) => item.id === String(eventDoc.id))).toBe(true)

    const plainInbox = await listUnacknowledgedEvents(await makeReq(plainUser))
    expect(plainInbox.events.some((item) => item.id === String(eventDoc.id))).toBe(false)

    // Persisted deduplication state in ApplicationSettings
    const saved = await readApplicationSettings(payload)
    expect(saved.serverReleaseCheck).toMatchObject({
      lastCheckedAt: '2026-12-26T12:00:00.000Z',
      latestVersion: '0.28.0',
      lastNotifiedVersion: '0.28.0',
      lastNotifiedAt: '2026-12-26T12:00:00.000Z',
      error: null,
    })

    // Ordinary admin save to ApplicationSettings preserves serverReleaseCheck
    await payload.updateGlobal({
      slug: 'application-settings',
      data: {
        events: { retentionDays: 14, serverReleaseNotifications: true },
        serverReleaseCheck: { lastNotifiedVersion: '0.0.1' },
      } as never,
      overrideAccess: false,
      user: adminUser as never,
    })
    const afterAdminSave = await readApplicationSettings(payload)
    expect(afterAdminSave.serverReleaseCheck?.lastNotifiedVersion).toBe('0.28.0')

    // Re-running with same release does not duplicate
    const second = await executeServerReleaseCheck(payload, {
      env: { OTSERVER_VERSION: '0.27.0' },
      fetchImpl: makeGhcrFetch([{ tags: ['0.27.0', '0.28.0'] }]),
      now: () => Date.parse('2026-12-27T12:00:00.000Z'),
    })
    expect(second).toEqual({
      currentVersion: '0.27.0',
      latestVersion: '0.28.0',
      status: 'checked',
      updateAvailable: true,
    })

    // Deleting the event (14-day retention cleanup) still prevents duplicate notification for 0.28.0
    await payload.delete({
      collection: EVENTS_COLLECTION,
      id: String(eventDoc.id),
      overrideAccess: true,
    })
    const afterCleanup = await executeServerReleaseCheck(payload, {
      env: { OTSERVER_VERSION: '0.27.0' },
      fetchImpl: makeGhcrFetch([{ tags: ['0.27.0', '0.28.0'] }]),
      now: () => Date.parse('2027-01-15T12:00:00.000Z'),
    })
    expect(afterCleanup.status).toBe('checked')
    const afterCleanupEvents = await payload.find({
      collection: EVENTS_COLLECTION,
      depth: 0,
      overrideAccess: true,
      where: { eventKey: { equals: 'otserver.release.available:0.28.0' } },
    })
    expect(afterCleanupEvents.totalDocs).toBe(0)

    // A newer release (0.29.0) triggers a fresh notification
    const third = await executeServerReleaseCheck(payload, {
      env: { OTSERVER_VERSION: '0.27.0' },
      fetchImpl: makeGhcrFetch([{ tags: ['0.27.0', '0.28.0', '0.29.0'] }]),
      now: () => Date.parse('2027-01-20T12:00:00.000Z'),
    })
    expect(third).toEqual({
      currentVersion: '0.27.0',
      latestVersion: '0.29.0',
      status: 'notified',
      updateAvailable: true,
    })
    const v29Events = await payload.find({
      collection: EVENTS_COLLECTION,
      depth: 0,
      overrideAccess: true,
      where: { eventKey: { equals: 'otserver.release.available:0.29.0' } },
    })
    expect(v29Events.totalDocs).toBe(1)
    createdEventIDs.push(String(v29Events.docs[0]!.id))

    // Already up to date -> checked, updateAvailable: false
    const upToDate = await executeServerReleaseCheck(payload, {
      env: { OTSERVER_VERSION: '0.29.0' },
      fetchImpl: makeGhcrFetch([{ tags: ['0.27.0', '0.28.0', '0.29.0'] }]),
    })
    expect(upToDate).toEqual({
      currentVersion: '0.29.0',
      latestVersion: '0.29.0',
      status: 'checked',
      updateAvailable: false,
    })
  })

  it('persists sanitized errors when GHCR fails and still completes if email dispatch fails', async () => {
    await expect(
      executeServerReleaseCheck(payload, {
        env: { OTSERVER_VERSION: '0.27.0' },
        fetchImpl: vi.fn().mockRejectedValueOnce(new Error('offline')) as unknown as typeof fetch,
        now: () => Date.parse('2026-12-26T15:00:00.000Z'),
      }),
    ).rejects.toMatchObject({ status: 503 })

    const failedState = await readApplicationSettings(payload)
    expect(failedState.serverReleaseCheck?.error).toContain('GHCR could not be reached')
    expect(failedState.serverReleaseCheck?.lastCheckedAt).toBe('2026-12-26T15:00:00.000Z')

    // Non-API error falls back to generic error message
    const fetchThrows = vi.fn(async () => {
      throw Object.assign(new Error('write conflict'), { code: 112 })
    }) as unknown as typeof fetch
    await expect(
      executeServerReleaseCheck(payload, {
        env: { OTSERVER_VERSION: '0.27.0' },
        fetchImpl: fetchThrows,
      }),
    ).rejects.toMatchObject({ status: 503 })

    // If notifications are disabled concurrently while fetching, the commit step skips cleanly
    const toggleDuringFetch = vi.fn(async (input: string | URL | Request) => {
      const url = String(input)
      if (url === TOKEN_URL) {
        await setSettings({ events: { retentionDays: 14, serverReleaseNotifications: false } })
        return new Response(JSON.stringify({ token: 'tok' }), { status: 200 })
      }
      return new Response(JSON.stringify({ tags: ['0.30.0'] }), { status: 200 })
    }) as unknown as typeof fetch
    const skipped = await executeServerReleaseCheck(payload, {
      env: { OTSERVER_VERSION: '0.27.0' },
      fetchImpl: toggleDuringFetch,
    })
    expect(skipped).toEqual({
      currentVersion: '0.27.0',
      latestVersion: null,
      status: 'skipped',
      updateAvailable: false,
    })

    // Email dispatch failure after commit does not fail the release check
    await setSettings({
      events: { retentionDays: 14, serverReleaseNotifications: true },
      serverReleaseCheck: { lastNotifiedVersion: null },
    })
    const originalFindGlobal = payload.findGlobal.bind(payload)
    let findGlobalCalls = 0
    const emailFailSpy = vi.spyOn(payload, 'findGlobal').mockImplementation(async (args) => {
      findGlobalCalls += 1
      if (findGlobalCalls === 4) throw new Error('temporary email settings failure')
      return originalFindGlobal(args)
    })
    const warnSpy = vi.spyOn(payload.logger, 'warn')
    try {
      const result = await executeServerReleaseCheck(payload, {
        env: { OTSERVER_VERSION: '0.27.0' },
        fetchImpl: makeGhcrFetch([{ tags: ['0.27.0', '0.31.0'] }]),
      })
      expect(result).toEqual({
        currentVersion: '0.27.0',
        latestVersion: '0.31.0',
        status: 'notified',
        updateAvailable: true,
      })
      expect(warnSpy).toHaveBeenCalledWith(
        expect.objectContaining({ event: 'server-release-check.email-dispatch-failed' }),
      )
      const created = await payload.find({
        collection: EVENTS_COLLECTION,
        depth: 0,
        overrideAccess: true,
        where: { eventKey: { equals: 'otserver.release.available:0.31.0' } },
      })
      for (const doc of created.docs) createdEventIDs.push(String(doc.id))
    } finally {
      emailFailSpy.mockRestore()
    }

    // Status write failure in catch block is logged without masking the original error
    const updateGlobalSpy = vi
      .spyOn(payload, 'updateGlobal')
      .mockRejectedValueOnce(new Error('status write unavailable'))
    try {
      await expect(
        executeServerReleaseCheck(payload, {
          env: { OTSERVER_VERSION: '0.27.0' },
          fetchImpl: vi.fn().mockRejectedValueOnce(new Error('offline')) as unknown as typeof fetch,
        }),
      ).rejects.toMatchObject({ status: 503 })
      expect(warnSpy).toHaveBeenCalledWith(
        expect.objectContaining({ event: 'server-release-check.status-write-failed' }),
      )
    } finally {
      updateGlobalSpy.mockRestore()
      warnSpy.mockRestore()
    }
  })

  it('schedules, deduplicates pending jobs, and enforces admin/same-origin access on status and check endpoints', async () => {
    // Unauthenticated & non-admin denied
    await expect(getServerReleaseStatus(await makeReq(null))).rejects.toMatchObject({ status: 401 })
    await expect(getServerReleaseStatus(await makeReq(plainUser))).rejects.toMatchObject({
      status: 403,
    })
    await expect(
      checkServerRelease(await makeReq(null, { origin: 'https://otserver.example' })),
    ).rejects.toMatchObject({ status: 401 })
    await expect(
      checkServerRelease(await makeReq(plainUser, { origin: 'https://otserver.example' })),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      checkServerRelease(await makeReq(adminUser, { origin: 'https://evil.example' })),
    ).rejects.toMatchObject({ status: 403 })

    // Scheduled skips when unversioned or env-disabled or disabled in settings
    expect(await scheduleServerReleaseCheck(payload, { env: {} })).toBeUndefined()
    expect(
      await scheduleServerReleaseCheck(payload, {
        env: { OTSERVER_VERSION: '0.27.0', OTSERVER_RELEASE_CHECKS: 'off' },
      }),
    ).toBeUndefined()
    await setSettings({ events: { retentionDays: 14, serverReleaseNotifications: false } })
    expect(
      await scheduleServerReleaseCheck(payload, { env: { OTSERVER_VERSION: '0.27.0' } }),
    ).toBeUndefined()

    // Manual endpoint rejects when env-disabled, unversioned, or disabled in settings
    vi.stubEnv('OTSERVER_VERSION', '0.27.0')
    vi.stubEnv('OTSERVER_RELEASE_CHECKS', 'off')
    await expect(
      checkServerRelease(await makeReq(adminUser, { origin: 'https://otserver.example' })),
    ).rejects.toMatchObject({ status: 400 })

    vi.stubEnv('OTSERVER_RELEASE_CHECKS', 'on')
    vi.stubEnv('OTSERVER_VERSION', '')
    await expect(
      checkServerRelease(await makeReq(adminUser, { origin: 'https://otserver.example' })),
    ).rejects.toMatchObject({ status: 400 })

    vi.stubEnv('OTSERVER_VERSION', '0.27.0')
    await expect(
      checkServerRelease(await makeReq(adminUser, { origin: 'https://otserver.example' })),
    ).rejects.toMatchObject({ status: 400 })

    // GET /release-status before any job is queued (enabled: false while settings disabled, currentVersion: '0.27.0')
    const emptyStatusRes = await getServerReleaseStatus(await makeReq(adminUser))
    expect(emptyStatusRes.status).toBe(200)
    expect(await emptyStatusRes.json()).toMatchObject({
      active: false,
      currentVersion: '0.27.0',
      enabled: false,
      envDisabled: false,
      packageURL: OTSERVER_PACKAGE_URL,
      processing: false,
    })

    vi.stubEnv('OTSERVER_VERSION', '')
    const unversionedStatusRes = await getServerReleaseStatus(await makeReq(adminUser))
    expect(unversionedStatusRes.status).toBe(200)
    expect(await unversionedStatusRes.json()).toMatchObject({
      active: false,
      currentVersion: null,
      enabled: false,
    })
    vi.stubEnv('OTSERVER_VERSION', '0.27.0')

    // Enable and queue via POST /check-release
    await setSettings({ events: { retentionDays: 14, serverReleaseNotifications: true } })
    const queuedResponse = await checkServerRelease(
      await makeReq(adminUser, { origin: 'https://otserver.example' }),
    )
    expect(queuedResponse.status).toBe(202)
    expect(queuedResponse.headers.get('cache-control')).toBe('private, no-store')
    const queuedBody = (await queuedResponse.json()) as { jobID: string }
    expect(queuedBody.jobID).toBeTruthy()
    createdJobIDs.push(queuedBody.jobID)

    // Pending job is reused instead of creating a duplicate
    const secondQueued = await queueServerReleaseCheck(
      await makeReq(adminUser, { origin: 'https://otserver.example' }),
      false,
      { env: { OTSERVER_VERSION: '0.27.0' } },
    )
    expect(String(secondQueued?.id)).toBe(queuedBody.jobID)

    // GET /release-status reports active job & version
    const statusResponse = await getServerReleaseStatus(await makeReq(adminUser))
    expect(statusResponse.status).toBe(200)
    expect(statusResponse.headers.get('cache-control')).toBe('private, no-store')
    const statusBody = (await statusResponse.json()) as Record<string, unknown>
    expect(statusBody).toMatchObject({
      active: true,
      currentVersion: '0.27.0',
      enabled: true,
      envDisabled: false,
      jobID: queuedBody.jobID,
      packageURL: OTSERVER_PACKAGE_URL,
      processing: false,
    })

    // Scheduled check within 24h interval is suppressed
    const recent = await scheduleServerReleaseCheck(payload, {
      env: { OTSERVER_VERSION: '0.27.0' },
      now: () => Date.now(),
    })
    expect(recent).toBeUndefined()

    // Mark job completed so future scheduled run past 24h queues a new job
    await payload.update({
      collection: 'payload-jobs',
      id: queuedBody.jobID,
      data: { completedAt: new Date().toISOString() },
      overrideAccess: true,
    })
    const dueJob = await scheduleServerReleaseCheck(payload, {
      env: { OTSERVER_VERSION: '0.27.0' },
      now: () => Date.now() + SERVER_RELEASE_CHECK_INTERVAL_MS + 1000,
    })
    expect(dueJob).toBeDefined()
    expect((dueJob as { taskSlug?: string }).taskSlug).toBe(SERVER_RELEASE_CHECK_TASK)
    createdJobIDs.push(String(dueJob!.id))

    // Concurrent write conflict (112) surfaces 409 APIError
    const conflictReq = await makeReq(adminUser, { origin: 'https://otserver.example' })
    const spy = vi
      .spyOn(conflictReq.payload, 'findGlobal')
      .mockRejectedValueOnce(Object.assign(new Error('WriteConflict'), { code: 112 }))
    try {
      await expect(
        queueServerReleaseCheck(conflictReq, false, { env: { OTSERVER_VERSION: '0.27.0' } }),
      ).rejects.toBeInstanceOf(APIError)
    } finally {
      spy.mockRestore()
    }
  })
})

import { describe, expect, it, vi } from 'vitest'

import { inventoryQualityRows, inventoryQualitySummary } from '@/application/inventoryQuality'

describe('inventory quality pagination', () => {
  it('pages definitions, tags, physical and virtual records, services and interface evidence', async () => {
    const calls = new Map<string, number>()
    const page = (collection: string, docs: unknown[]) => {
      const count = calls.get(collection) || 0
      calls.set(collection, count + 1)
      return count ? [] : docs
    }
    const records = Array.from({ length: 100 }, (_, index) => ({
      id: `a-${index}`,
      name: `Asset ${index}`,
      site: 'site',
      assetClass: 'class',
      manualTags: ['tag-0', 'tag-0'],
      customFields: { 'field-0': 'hostname.example' },
    }))
    const find = vi.fn(async ({ collection }: { collection: string; overrideAccess?: boolean }) => {
      if (collection === 'tag-groups') return { docs: [{ id: 'group' }] }
      if (collection === 'sites') return { docs: [{ id: 'site', name: 'Plant' }] }
      if (collection === 'asset-classes') return { docs: [{ id: 'class', name: 'PLC' }] }
      const items =
        collection === 'asset-fields'
          ? Array.from({ length: 100 }, (_, index) => ({
              id: `field-${index}`,
              inventoryEquivalent: 'hostname',
            }))
          : collection === 'tags'
            ? Array.from({ length: 100 }, (_, index) => ({
                id: `tag-${index}`,
                name: `Tag ${index}`,
              }))
            : collection === 'assets'
              ? records
              : collection === 'virtual-systems'
                ? records.map((record) => ({ ...record, services: [{ port: 443 }] }))
                : collection === 'service-bindings'
                  ? Array.from({ length: 100 }, (_, index) => ({
                      id: `service-${index}`,
                      asset: index === 0 ? 'a-0' : undefined,
                    }))
                  : collection === 'network-endpoints'
                    ? Array.from({ length: 100 }, (_, index) => ({
                        id: `endpoint-${index}`,
                        asset: index === 0 ? 'a-0' : undefined,
                      }))
                    : collection === 'asset-observations'
                      ? Array.from({ length: 100 }, (_, index) => ({
                          id: `observation-${index}`,
                          asset: index < 2 ? 'a-0' : undefined,
                          observedAt: index === 0 ? '2026-01-01' : '2026-02-01',
                          source: 'snmp',
                          ports: [
                            null,
                            {},
                            { key: 'if-1', portId: 'eth0', vlans: [100, -1, 'bad'] },
                          ],
                        }))
                      : []
      return { docs: page(collection, items) }
    })
    const rows = []
    for await (const row of inventoryQualityRows({
      payload: { find } as never,
      user: { id: 'reader' } as never,
      includeDetails: true,
    }))
      rows.push(row)
    expect(rows).toHaveLength(200)
    expect(rows[0]).toMatchObject({
      assetClassName: 'PLC',
      criticality: ['Tag 0'],
      siteName: 'Plant',
      statuses: { hostname: 'recorded', services: 'recorded' },
      observedVlans: ['eth0 (snmp), observed 2026-02-01: 100'],
    })
    expect(rows[100]).toMatchObject({ kind: 'virtual', endpoints: [], observedVlans: [] })
    for (const collection of [
      'asset-fields',
      'tags',
      'assets',
      'network-endpoints',
      'service-bindings',
      'asset-observations',
      'virtual-systems',
    ])
      expect(calls.get(collection)).toBe(2)
    expect(find.mock.calls.every(([args]) => args.overrideAccess === false)).toBe(true)
  })

  it('returns no percentage when the user has no active records', async () => {
    const payload = { find: vi.fn(async () => ({ docs: [] })) }
    expect(await inventoryQualitySummary({ payload: payload as never })).toMatchObject({
      assets: 0,
      documented: 0,
      total: 0,
      percentage: null,
    })
  })

  it('uses narrow summary reads without changing complete rows or quality statuses', async () => {
    const docs: Record<string, Record<string, unknown>[]> = {
      'asset-fields': [
        { id: 'f1', inventoryEquivalent: 'model' },
        { id: 'f2', inventoryEquivalent: 'model' },
      ],
      'tag-groups': [],
      assets: [
        {
          id: 'asset',
          site: 'site',
          name: 'Full asset',
          hostname: 'host',
          customFields: { f1: 'one', f2: 'two' },
          inventoryNotApplicable: [{ field: 'macAddress', reason: 'No adapter' }],
        },
      ],
      'service-bindings': [{ id: 'service', asset: 'asset', port: 443, protocol: 'https' }],
      'virtual-systems': [
        { id: 'virtual', site: 'site', name: 'Full virtual', services: [{ port: 22 }] },
      ],
    }
    const find = vi.fn(
      async (args: {
        collection: string
        select?: Record<string, boolean>
        overrideAccess?: boolean
      }) => ({
        docs: (docs[args.collection] || []).map((doc) =>
          args.select
            ? Object.fromEntries(
                Object.entries(doc).filter(([key]) => key === 'id' || args.select?.[key]),
              )
            : doc,
        ),
      }),
    )
    const payload = { find } as never
    const rows = []
    for await (const row of inventoryQualityRows({ payload })) rows.push(row)
    expect(rows[0]).toMatchObject({
      asset: { name: 'Full asset' },
      services: [{ port: 443, protocol: 'https' }],
      statuses: {
        hostname: 'recorded',
        macAddress: 'not-applicable',
        model: 'conflict',
        vendor: 'missing',
        services: 'recorded',
      },
    })
    expect(rows[1]).toMatchObject({ asset: { name: 'Full virtual' }, services: [{ port: 22 }] })
    find.mockClear()
    const summary = await inventoryQualitySummary({
      payload,
      user: { id: 'narrow-summary' } as never,
    })
    expect(summary.assets).toBe(2)
    expect(summary.documented).toBe(
      rows.reduce(
        (count, row) =>
          count +
          Object.values(row.statuses).filter(
            (status) => status === 'recorded' || status === 'not-applicable',
          ).length,
        0,
      ),
    )
    for (const [field, count] of Object.entries(summary.unresolved))
      expect(count).toBe(
        rows.filter(
          (row) =>
            !['recorded', 'not-applicable'].includes(
              row.statuses[field as keyof typeof row.statuses],
            ),
        ).length,
      )
    expect(
      find.mock.calls.find(([args]) => args.collection === 'service-bindings')?.[0].select,
    ).toEqual({ asset: true })
    expect(
      find.mock.calls.find(([args]) => args.collection === 'assets')?.[0].select,
    ).not.toHaveProperty('name')
    expect(
      find.mock.calls.find(([args]) => args.collection === 'virtual-systems')?.[0].select,
    ).not.toHaveProperty('name')
    expect(find.mock.calls.every(([args]) => args.overrideAccess === false)).toBe(true)
  })

  it('does not cache summaries for unverified principals', async () => {
    vi.useFakeTimers()
    try {
      const payload = { find: vi.fn(async () => ({ docs: [] })) }
      const user = { id: 'summary-cache-user' } as never
      await inventoryQualitySummary({ payload: payload as never, user })
      const scans = payload.find.mock.calls.length
      expect(scans).toBeGreaterThan(0)
      await inventoryQualitySummary({ payload: payload as never, user })
      expect(payload.find.mock.calls.length).toBe(scans * 2)
      await inventoryQualitySummary({
        payload: payload as never,
        user: { id: 'summary-cache-other' } as never,
      })
      expect(payload.find.mock.calls.length).toBeGreaterThan(scans)
      vi.advanceTimersByTime(60_001)
      await inventoryQualitySummary({ payload: payload as never, user })
      expect(payload.find.mock.calls.length).toBeGreaterThan(scans * 2)
    } finally {
      vi.useRealTimers()
    }
  })
})

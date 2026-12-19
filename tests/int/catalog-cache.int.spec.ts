import { describe, expect, it, vi } from 'vitest'
import { catalogProductsByID, createCatalogMatcher } from '../../src/metadata/catalog'
import { matchAssetMetadata } from '../../src/metadata/runtime'
import { catalog } from '../fixtures/device-metadata'

describe('catalog lookup and request matching', () => {
  it('returns selected products in catalog order, including duplicate IDs, for each snapshot', () => {
    const first = structuredClone(catalog)
    first.devices.push({ ...first.devices[0], data: { ...first.devices[0].data } })
    const ids = [first.devices[1].id, first.devices[0].id, first.devices[0].id, 'missing']
    expect(catalogProductsByID(first, ids)).toEqual([
      first.devices[0],
      first.devices[1],
      first.devices[3],
    ])
    const second = { ...first, devices: [...first.devices].reverse() }
    expect(catalogProductsByID(second, ids)).toEqual([
      second.devices[0],
      second.devices[2],
      second.devices[3],
    ])
    expect(catalogProductsByID(first, [])).toEqual([])
  })

  it('reuses only the last bounded match within a request and isolates evidence', async () => {
    const large = structuredClone(catalog)
    for (let i = 0; i < 64; i++) {
      const model = `Model ${i}`
      large.devices.push({
        ...catalog.devices[0],
        id: `device-${i}`,
        data: { ...catalog.devices[0].data, model },
        rules: { field: 'model', operator: 'equals', value: model },
      })
    }
    const match = vi.fn(createCatalogMatcher(large, 'one'))
    const active = { catalog: large, revision: 'one', match }
    const req = { context: { deviceMetadataCatalog: active } }
    const asset = { vendor: 'Bosch Rexroth', model: 'ACTIVE Shuttle', serialNumber: 'private' }
    const first = await matchAssetMetadata({} as never, asset, req as never)
    first.products[0].evidence[0].actual = 'changed'
    const second = await matchAssetMetadata({} as never, asset, req as never)
    expect(second.products[0].evidence[0].actual).toBe('ACTIVE Shuttle')
    expect(match).toHaveBeenCalledTimes(1)
    await matchAssetMetadata({} as never, { ...asset, serialNumber: 'different' }, req as never)
    await matchAssetMetadata({} as never, { ...asset, model: 'unknown' }, req as never)
    await matchAssetMetadata({} as never, { ...asset, model: 'unknown' }, req as never)
    expect(match).toHaveBeenCalledTimes(3)
    const otherReq = { context: { deviceMetadataCatalog: active } }
    await matchAssetMetadata({} as never, asset, otherReq as never)
    expect(match).toHaveBeenCalledTimes(4)
    req.context.deviceMetadataCatalog = { ...active, revision: 'two' }
    await matchAssetMetadata({} as never, asset, req as never)
    expect(match).toHaveBeenCalledTimes(5)
    const oversized = { ...asset, serialNumber: 'x'.repeat(513) }
    await matchAssetMetadata({} as never, oversized, req as never)
    await matchAssetMetadata({} as never, oversized, req as never)
    expect(match).toHaveBeenCalledTimes(7)
  })
})

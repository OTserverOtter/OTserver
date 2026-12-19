import { describe, expect, it, vi } from 'vitest'
import type { Payload, PayloadRequest } from 'payload'

import { processImport } from '../../src/application/processImport'
import { ensureAssetClass } from '../../src/collections/AssetClasses'
import type { AssetImport } from '../../src/payload-types'

describe('import-scoped reuse', () => {
  it('restores request context after an import failure', async () => {
    const previousCatalog = { revision: 'previous' }
    const previousMatchers = ['previous']
    const context = {
      assetClassRuleMatchers: previousMatchers,
      deviceMetadataCatalog: previousCatalog,
      unrelated: true,
    }
    const req = { context } as unknown as PayloadRequest
    await expect(
      processImport({
        data: Buffer.from('invalid'),
        doc: { id: 'import', source: 'nmap' } as AssetImport,
        req,
        throwValidationErrors: true,
      }),
    ).rejects.toThrow()
    expect(context).toEqual({
      assetClassRuleMatchers: previousMatchers,
      deviceMetadataCatalog: previousCatalog,
      unrelated: true,
    })
  })

  it('shares default class lookups only inside the import', async () => {
    const find = vi.fn().mockResolvedValue({ docs: [{ id: 'first' }] })
    const payload = { find } as unknown as Payload
    const req = {
      context: { importDefaultAssetClasses: new Map() },
    } as unknown as PayloadRequest
    const [first, second] = await Promise.all([
      ensureAssetClass(payload, 'other', req),
      ensureAssetClass(payload, 'unknown', req),
    ])
    expect(first.id).toBe('first')
    expect(second.id).toBe('first')
    expect(find).toHaveBeenCalledTimes(1)
    req.context.importDefaultAssetClasses = new Map()
    find.mockResolvedValue({ docs: [{ id: 'second' }] })
    expect((await ensureAssetClass(payload, 'other', req)).id).toBe('second')
    expect(find).toHaveBeenCalledTimes(2)
  })
})

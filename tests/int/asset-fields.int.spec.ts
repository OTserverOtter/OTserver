import { describe, expect, it, vi } from 'vitest'
import type { PayloadRequest } from 'payload'

import {
  cleanCustomFieldValues,
  sanitizeCustomFieldValues,
} from '../../src/collections/AssetFields'

const definitions = [
  { id: 'text', type: 'text' },
  { id: 'notes', type: 'textarea' },
  { id: 'number', type: 'number' },
  { id: 'flag', type: 'checkbox' },
  { id: 'date', type: 'date' },
] as const

describe('custom asset fields', () => {
  it('validates configured values and discards unknown fields', () => {
    expect(
      cleanCustomFieldValues(
        {
          date: '2026-08-09',
          flag: false,
          notes: 'Line one\nLine two',
          number: 0,
          text: 'Value',
          unknown: 'discarded',
        },
        [...definitions],
      ),
    ).toEqual({
      date: '2026-08-09',
      flag: false,
      notes: 'Line one\nLine two',
      number: 0,
      text: 'Value',
    })

    expect(() => cleanCustomFieldValues({ date: '2026-02-30' }, [...definitions])).toThrow(
      'Invalid value for custom field date',
    )
    expect(() => cleanCustomFieldValues({ number: '12' }, [...definitions])).toThrow(
      'Invalid value for custom field number',
    )
  })

  it('shares the complete field map within an import, but not between imports', async () => {
    const find = vi.fn().mockResolvedValue({ docs: definitions })
    const req = { context: { importReuse: true }, payload: { find } } as unknown as PayloadRequest
    const run = (data: Record<string, unknown>) =>
      sanitizeCustomFieldValues({ data, req } as Parameters<typeof sanitizeCustomFieldValues>[0])

    await Promise.all([
      run({ customFields: { text: 'one' } }),
      run({ customFields: { number: 2 }, customFieldOverrides: { flag: true } }),
    ])
    expect(find).toHaveBeenCalledTimes(1)
    expect(find.mock.calls[0][0]).toMatchObject({ pagination: false, req })
    await expect(run({ customFields: { number: 'invalid' } })).rejects.toThrow(
      'Invalid value for custom field number',
    )
    delete req.context.importCustomFieldTypes
    find.mockResolvedValue({ docs: [{ id: 'later', type: 'text' }] })
    const data = { customFields: { later: 'fresh' } }
    await run(data)
    expect(data.customFields).toEqual({ later: 'fresh' })
    expect(find).toHaveBeenCalledTimes(2)
  })
})

// @vitest-environment jsdom

import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  documentID: undefined as string | undefined,
  documentCanUpdate: true,
  authPermissions: undefined as
    { collections?: Record<string, { read?: boolean; create?: boolean }> } | undefined,
  fieldValue: {} as Record<string, boolean | number | string> | boolean | string | null,
  openModal: vi.fn(),
  push: vi.fn(),
  refresh: vi.fn(),
  redirect: vi.fn(() => {
    throw new Error('redirect')
  }),
  collectionSlug: undefined as string | undefined,
  modalOpen: true,
  pathname: '/admin/otters',
  query: {} as { search?: string; where?: Record<string, unknown> },
  refineListData: vi.fn(),
  formFields: {} as {
    name?: { value: unknown }
    site?: { value: unknown }
    scanner?: { value: unknown }
    'configuration.microOtter'?: { value: unknown }
    'configuration.microOtterAuthMode'?: { value: unknown }
  },
  selection: { count: 0, getQueryParams: vi.fn(() => ''), selectAll: 'none', selected: {} } as {
    count: number
    getQueryParams: () => string
    selected: Record<string, boolean>
    selectAll: string
  },
  setValue: vi.fn(),
}))

vi.mock('@payloadcms/ui', async () => {
  const { createElement } = await import('react')
  return {
    Button: ({ children, ...props }: Record<string, unknown>) => {
      delete props.buttonStyle
      return createElement('button', props, children as never)
    },
    Gutter: ({ children }: { children: React.ReactNode }) => createElement('div', null, children),
    NavGroup: ({ children, label }: { children: React.ReactNode; label: string }) =>
      createElement('nav', { 'aria-label': label }, children),
    Pill: ({ children }: { children: React.ReactNode }) => createElement('span', null, children),
    FieldLabel: ({ label }: { label: string }) => createElement('label', null, label),
    FieldError: () => null,
    ReactSelect: ({
      options,
      onChange,
      value,
      disabled,
    }: {
      options: Array<{ label: string; value: string }>
      onChange: (value: { label: string; value: string } | null) => void
      value?: { label: string; value: string }
      disabled?: boolean
    }) =>
      createElement(
        'select',
        {
          disabled,
          value: value?.value || '',
          onChange: (event: React.ChangeEvent<HTMLSelectElement>) =>
            onChange(
              options.find(({ value: optionValue }) => optionValue === event.target.value) || null,
            ),
        },
        options.map(({ label, value }) => createElement('option', { key: value, value }, label)),
      ),
    TextInput: ({
      value,
      onChange,
      path,
      readOnly,
      htmlAttributes,
      label,
      inputRef,
    }: {
      value?: string
      onChange: React.ChangeEventHandler<HTMLInputElement>
      path: string
      readOnly?: boolean
      htmlAttributes?: React.InputHTMLAttributes<HTMLInputElement>
      label?: string
      inputRef?: React.RefObject<HTMLInputElement>
    }) =>
      createElement(
        'div',
        null,
        createElement('label', { htmlFor: `field-${path.replaceAll('.', '__')}` }, label),
        createElement('input', {
          ref: inputRef,
          ...htmlAttributes,
          id: `field-${path.replaceAll('.', '__')}`,
          value,
          onChange,
          disabled: readOnly,
          'data-path': path,
        }),
      ),
    TextareaInput: ({
      label,
      onChange,
      path,
      value,
    }: {
      label: string
      onChange: React.ChangeEventHandler<HTMLTextAreaElement>
      path: string
      value: string
    }) =>
      createElement(
        'div',
        null,
        createElement('label', { htmlFor: `field-${path.replaceAll('.', '__')}` }, label),
        createElement('textarea', { id: `field-${path.replaceAll('.', '__')}`, onChange, value }),
      ),
    CheckboxInput: ({
      checked,
      id,
      label,
      onToggle,
    }: {
      checked: boolean
      id: string
      label: string
      onToggle: React.ChangeEventHandler<HTMLInputElement>
    }) =>
      createElement(
        'label',
        null,
        createElement('input', { checked, id, onChange: onToggle, type: 'checkbox' }),
        label,
      ),
    ConfirmationModal: ({
      body,
      onConfirm,
      onCancel,
      confirmLabel = 'Confirm',
      cancelLabel = 'Cancel',
    }: {
      body: unknown
      onConfirm: () => void
      onCancel?: () => void
      confirmLabel?: string
      cancelLabel?: string
    }) =>
      createElement(
        'div',
        null,
        body as never,
        createElement('button', { onClick: onConfirm }, confirmLabel),
        createElement('button', { onClick: onCancel }, cancelLabel),
      ),
    CopyToClipboard: ({ defaultMessage }: { defaultMessage: string }) =>
      createElement('span', null, defaultMessage),
    Banner: ({ children }: { children: React.ReactNode }) => createElement('div', null, children),
    Link: ({ children, href }: { children: React.ReactNode; href: string }) =>
      createElement('a', { href }, children),
    useDocumentInfo: () => ({
      id: mocks.documentID,
      collectionSlug: mocks.collectionSlug,
      docPermissions: { update: mocks.documentCanUpdate },
    }),
    useField: () => ({ setValue: mocks.setValue, value: mocks.fieldValue }),
    useFormFields: (
      selector: (
        state: [
          {
            name?: { value: unknown }
            site?: { value: unknown }
            scanner?: { value: unknown }
          },
        ],
      ) => unknown,
    ) => selector([mocks.formFields]),
    useListQuery: () => ({ query: mocks.query, refineListData: mocks.refineListData }),
    useModal: () => ({
      openModal: mocks.openModal,
      closeModal: vi.fn(),
      isModalOpen: () => mocks.modalOpen,
    }),
    useSelection: () => mocks.selection,
    useAuth: () => ({ permissions: mocks.authPermissions }),
    useConfig: () => ({ config: { routes: { admin: '/admin', api: '/api' } } }),
  }
})

vi.mock('next/navigation', () => ({
  redirect: mocks.redirect,
  usePathname: () => mocks.pathname,
  useRouter: () => ({ push: mocks.push, refresh: mocks.refresh }),
}))
vi.mock('next/link', async () => {
  const { createElement } = await import('react')
  return {
    default: ({ href, children, ...props }: Record<string, unknown>) =>
      createElement('a', { href, ...props }, children as never),
  }
})
vi.mock('@payloadcms/next/templates', async () => {
  const { createElement } = await import('react')
  return {
    DefaultTemplate: ({ children }: { children: React.ReactNode }) =>
      createElement('div', null, children),
  }
})

import AssetListInteractions from '../../src/components/AssetListInteractions'
import AssetSearchHeader from '../../src/components/AssetSearchHeader'
import BulkManualTags from '../../src/components/AssetListInteractions/BulkManualTags'
import CopyButton from '../../src/components/AssetView/CopyButton'
import DensityToggle from '../../src/components/AssetView/DensityToggle'
import CustomAssetFields from '../../src/components/CustomAssetFields'
import AssetOwnerField from '../../src/components/AssetOwnerField'
import ImportInstructions from '../../src/components/ImportInstructions'
import SiteIDField from '../../src/components/SiteIDField'
import OtterCredentialsField from '../../src/components/OtterCredentialsField'
import OtterInterfaceField from '../../src/components/OtterInterfaceField'
import OtterInternalMicroOtterPasswordField from '../../src/components/OtterInternalMicroOtterPasswordField'
import OtterMicroOtterClientCertField from '../../src/components/OtterMicroOtterClientCertField'
import OtterMicroOtterNotice from '../../src/components/OtterMicroOtterNotice'
import HostInventory from '../../src/components/AssetView/HostInventory'
import HostSoftwareTable from '../../src/components/AssetView/HostSoftwareTable'
import OtterManagementView from '../../src/components/OtterManagementView'
import OtterEnrollment, { otterAction } from '../../src/components/OtterEnrollment'
import OtterScannerActions from '../../src/components/OtterScannerActions'
import OtterManagedSettingsField from '../../src/components/OtterManagedSettingsField'
import TopologyNavLink from '../../src/components/TopologyNavLink'
import ApiDocsNavLink from '../../src/components/ApiDocsNavLink'

let container: HTMLDivElement
let root: Root

const render = async (component: React.ReactNode) => {
  await act(async () => {
    root.render(component)
    await new Promise((resolve) => setTimeout(resolve, 0))
  })
}

const renderFresh = async (component: React.ReactNode) => {
  await act(async () => root.unmount())
  root = createRoot(container)
  await render(component)
}

beforeEach(() => {
  ;(
    globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
  ).IS_REACT_ACT_ENVIRONMENT = true
  vi.clearAllMocks()
  mocks.documentID = undefined
  mocks.documentCanUpdate = true
  mocks.collectionSlug = undefined
  mocks.authPermissions = undefined
  mocks.fieldValue = {}
  mocks.query = {}
  mocks.formFields = { scanner: { value: 'scanner-1' } }
  mocks.modalOpen = true
  mocks.pathname = '/admin/otters'
  mocks.selection = { count: 0, getQueryParams: vi.fn(() => ''), selectAll: 'none', selected: {} }
  window.localStorage.clear()
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
})

afterEach(async () => {
  await act(async () => root.unmount())
  document.body.replaceChildren()
  vi.unstubAllGlobals()
})

describe('global asset search', () => {
  const type = async (input: HTMLInputElement, value: string) => {
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value)
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
  }
  const settlePreview = () =>
    act(async () => {
      await vi.advanceTimersByTimeAsync(300)
    })

  it('shows filter help, bounded result links and a fresh Assets search URL', async () => {
    await render(createElement(AssetSearchHeader))
    expect(container.querySelector('input')).toBeNull()
    expect(
      container.querySelector('img[alt="OTserver dashboard"]')?.closest('a')?.getAttribute('href'),
    ).toBe('/admin')
    const help = container.querySelector('a[aria-label="OTserver documentation"]')
    expect(help?.getAttribute('href')).toBe('https://www.otserver.org/docs/')
    expect(help?.textContent).toBe('?')
    mocks.authPermissions = { collections: { assets: { read: true } } }
    await renderFresh(createElement(AssetSearchHeader))
    const input = container.querySelector('input')!
    const form = input.form!
    const fetch = vi.fn().mockResolvedValue(
      Response.json({
        docs: [
          { id: 'a', name: 'PLC', site: { path: 'Plant / Line' }, ipAddress: '192.0.2.1' },
          { id: 'b', name: 'PLC B', site: { name: 'Other' } },
          { id: 'c', name: 'PLC C', site: 'id' },
        ],
      }),
    )
    vi.stubGlobal('fetch', fetch)
    vi.useFakeTimers()
    try {
      await act(async () => input.focus())
      expect(container.textContent).toContain('Suggested filters')
      expect(fetch).not.toHaveBeenCalled()
      await type(input, 'ven')
      await act(async () =>
        container.querySelector<HTMLButtonElement>('.asset-search-header__filters button')!.click(),
      )
      expect(input.value).toBe('vendor:')
      expect(container.textContent).toContain('Enter a value for vendor.')
      expect(
        await act(async () =>
          form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true })),
        ),
      ).toBe(false)
      await type(input, 'vendor:Siemens AND status:online')
      expect(container.textContent).toContain('Searching assets')
      await settlePreview()
      const url = new URL(fetch.mock.calls[0][0], location.origin)
      expect(url.pathname).toBe('/api/assets')
      expect(url.searchParams.get('limit')).toBe('3')
      expect(url.searchParams.get('search')).toBe(input.value)
      expect(container.querySelectorAll('li')).toHaveLength(3)
      expect(container.textContent).toContain('Plant / Line · 192.0.2.1')
      expect(container.querySelector('li a')?.getAttribute('href')).toBe(
        '/admin/collections/assets/a',
      )
      expect(form.getAttribute('action')).toBe('/admin/collections/assets')
      expect([...new window.FormData(form)]).toEqual([['search', input.value]])
      await act(async () => {
        input.setSelectionRange(3, 3)
        input.dispatchEvent(new KeyboardEvent('keyup', { key: 'ArrowLeft', bubbles: true }))
      })
      const vendor = [...container.querySelectorAll('button')].find(
        (button) => button.textContent === 'vendor:',
      )!
      await act(async () => vendor.click())
      expect(container.querySelectorAll('li')).toHaveLength(3)
      expect(form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))).toBe(
        true,
      )
      await act(async () =>
        input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })),
      )
      expect(container.querySelector('li')).toBeNull()
      expect(input.value).toBe('vendor:Siemens AND status:online')
    } finally {
      vi.useRealTimers()
    }
  })

  it('discards late previews, distinguishes errors from zero matches, and handles immediate Enter', async () => {
    mocks.authPermissions = { collections: { assets: { read: true } } }
    await render(createElement(AssetSearchHeader))
    const input = container.querySelector('input')!
    const form = input.form!
    const submit = vi.spyOn(form, 'submit').mockImplementation(() => {})
    const enter = () =>
      act(async () => form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true })))
    let resolveOld!: (value: Response) => void
    const old = new Promise<Response>((resolve) => {
      resolveOld = resolve
    })
    const fetch = vi
      .fn()
      .mockReturnValueOnce(old)
      .mockResolvedValueOnce(
        Response.json(
          { errors: [{ message: 'Invalid asset search: unknown field' }] },
          { status: 400 },
        ),
      )
      .mockResolvedValueOnce(Response.json({ docs: [] }))
      .mockRejectedValueOnce(new Error('offline'))
    vi.stubGlobal('fetch', fetch)
    vi.useFakeTimers()
    try {
      await act(async () => input.focus())
      await type(input, 'old')
      await settlePreview()
      await type(input, 'bad:x')
      await enter()
      await settlePreview()
      await act(async () => resolveOld(Response.json({ docs: [{ id: 'old', name: 'Stale' }] })))
      expect(container.textContent).toContain('unknown field')
      expect(container.textContent).not.toContain('Stale')
      expect(submit).not.toHaveBeenCalled()
      await type(input, 'plc')
      await enter()
      await settlePreview()
      expect(container.textContent).toContain('No matching assets.')
      expect(submit).toHaveBeenCalledOnce()
      await type(input, 'plc ')
      await settlePreview()
      expect(container.textContent).toContain('Could not load asset previews.')
      await act(async () => input.blur())
      expect(container.querySelector('[role=status]')).toBeNull()
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('custom asset fields', () => {
  it('prevents edits in read-only mode and accepts cleared JSON values', async () => {
    mocks.fieldValue = null
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ docs: [{ id: 'text', label: 'Owner', type: 'text' }] }),
      }),
    )
    await render(
      createElement(CustomAssetFields, {
        field: {},
        path: 'customFields',
        readOnly: true,
      } as never),
    )
    expect(container.querySelector('fieldset')?.disabled).toBe(true)
    const input = container.querySelector('input')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        input,
        'changed',
      )
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(mocks.setValue).not.toHaveBeenCalled()
  })
  it('loads every input type and sends normalized edits', async () => {
    mocks.fieldValue = { checkbox: true, number: 3, text: 'old', textarea: false }
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        json: () =>
          Promise.resolve({
            docs: [
              { description: 'Enabled state', id: 'checkbox', label: 'Enabled', type: 'checkbox' },
              { id: 'number', label: 'Level', type: 'number' },
              { id: 'text', label: 'Owner', type: 'text' },
              { id: 'textarea', label: 'Notes', type: 'textarea' },
              { id: 'date', label: 'Installed', type: 'date' },
            ],
          }),
        ok: true,
      }),
    )

    await render(
      createElement(CustomAssetFields, {
        field: { label: 'Details' },
        path: 'customFields',
      } as never),
    )
    expect(container.textContent).toContain('Enabled state')
    expect(container.querySelector('legend')?.textContent).toBe('Details')

    const checkbox = container.querySelector<HTMLInputElement>('#customFields-checkbox')!
    await act(async () => checkbox.click())
    expect(mocks.setValue).toHaveBeenCalledWith(expect.objectContaining({ checkbox: false }))

    const number = container.querySelector<HTMLInputElement>('#customFields-number')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(number, '12')
      number.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(mocks.setValue).toHaveBeenCalledWith(expect.objectContaining({ number: 12 }))

    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(number, '')
      number.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(mocks.setValue).toHaveBeenLastCalledWith(
      expect.not.objectContaining({ number: expect.anything() }),
    )

    const text = container.querySelector<HTMLInputElement>('#field-customFields__text')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(text, '')
      text.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(mocks.setValue).toHaveBeenCalledWith(
      expect.not.objectContaining({ text: expect.anything() }),
    )

    const textarea = container.querySelector<HTMLTextAreaElement>('#field-customFields__textarea')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set?.call(
        textarea,
        'new notes',
      )
      textarea.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(mocks.setValue).toHaveBeenCalledWith(expect.objectContaining({ textarea: 'new notes' }))
  })

  it('shows empty and failed loading states', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ json: () => Promise.resolve({ docs: [] }), ok: true }),
    )
    await render(createElement(CustomAssetFields, { field: {}, path: 'customFields' } as never))
    expect(container.textContent).toContain('No custom fields have been configured')

    await act(async () => root.unmount())
    root = createRoot(container)
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false }))
    await render(createElement(CustomAssetFields, { field: {}, path: 'customFields' } as never))
    expect(container.textContent).toContain('Could not load custom asset fields')
  })

  it('aborts loading when unmounted', async () => {
    let signal: AbortSignal | undefined
    vi.stubGlobal(
      'fetch',
      vi.fn((_url, options) => {
        signal = options.signal
        return new Promise(() => undefined)
      }),
    )
    await render(createElement(CustomAssetFields, { field: {}, path: 'customFields' } as never))
    await act(async () => root.unmount())
    root = createRoot(container)
    expect(signal?.aborted).toBe(true)
  })
})

describe('asset owner suggestions', () => {
  it('keeps the owner editable while recommending permitted registered users', async () => {
    mocks.fieldValue = 'Operations team'
    const fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        docs: [
          { email: 'alice@example.test', name: 'Alice Example' },
          { email: 'robot@example.test' },
        ],
      }),
    })
    vi.stubGlobal('fetch', fetch)

    await render(
      createElement(AssetOwnerField, {
        field: {
          admin: { placeholder: 'Operations team or responsible person' },
          label: 'Asset owner',
        },
        path: 'assetOwner',
      } as never),
    )

    const input = container.querySelector<HTMLInputElement>('input')!
    const list = container.querySelector('datalist')!
    expect(input.getAttribute('list')).toBe(list.id)
    expect(input.value).toBe('Operations team')
    expect(list.querySelectorAll('option')).toHaveLength(2)
    expect(list.querySelector('option')).toMatchObject({
      value: 'Alice Example',
      label: 'alice@example.test',
    })
    const requestURL = new URL(fetch.mock.calls[0]![0] as string, 'http://localhost')
    expect(requestURL.pathname).toBe('/api/users')
    expect(requestURL.searchParams.get('select[name]')).toBe('true')
    expect(requestURL.searchParams.get('select[email]')).toBe('true')

    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        input,
        'another free-text owner',
      )
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(mocks.setValue).toHaveBeenCalledWith('another free-text owner')
  })

  it('keeps free-text entry available when user suggestions cannot load', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false }))
    await render(
      createElement(AssetOwnerField, {
        field: { label: 'Asset owner' },
        path: 'assetOwner',
      } as never),
    )

    expect(container.querySelector('input')).not.toBeNull()
    expect(container.textContent).toContain('User suggestions are unavailable')
    expect(container.textContent).toContain('You can still enter free text')
  })

  it('shows an empty state and aborts the user lookup when unmounted', async () => {
    mocks.fieldValue = ''
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ ok: true, json: async () => ({ docs: [] }) }),
    )
    await render(
      createElement(AssetOwnerField, {
        field: { label: 'Asset owner' },
        path: 'assetOwner',
      } as never),
    )
    expect(container.textContent).toContain('No registered users are available as suggestions')
    expect(container.querySelector('input')?.value).toBe('')

    await act(async () => root.unmount())
    root = createRoot(container)
    let signal: AbortSignal | undefined
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_url: string, options: { signal: AbortSignal }) =>
          new Promise((_, reject) => {
            signal = options.signal
            signal.addEventListener('abort', () =>
              reject(new DOMException('Aborted', 'AbortError')),
            )
          }),
      ),
    )
    await render(
      createElement(AssetOwnerField, {
        field: { label: 'Asset owner' },
        path: 'assetOwner',
      } as never),
    )
    await act(async () => root.unmount())
    expect(signal?.aborted).toBe(true)
  })
})

describe('asset view controls', () => {
  it('uses the native clipboard control', async () => {
    await render(createElement(CopyButton, { value: '192.0.2.1' }))
    expect(container.textContent).toContain('Copy value')
  })

  it('restores saved density, persists changes, and tolerates a missing view root', async () => {
    window.localStorage.setItem('otserver-asset-density', 'compact')
    const view = document.createElement('div')
    view.className = 'asset-view'
    document.body.append(view)
    await render(createElement(DensityToggle))

    const button = container.querySelector<HTMLButtonElement>('button')!
    expect(button.textContent).toBe('Compact')
    expect(button.ariaPressed).toBe('true')
    expect(view.dataset.density).toBe('compact')
    expect(window.localStorage.getItem('otserver-asset-density')).toBe('compact')

    view.remove()
    await act(async () => button.click())
    expect(button.textContent).toBe('Comfortable')
    expect(button.ariaPressed).toBe('false')
    expect(window.localStorage.getItem('otserver-asset-density')).toBe('comfortable')
  })
})

describe('asset list interactions', () => {
  it('synchronizes filters, labels search, and opens a double-clicked row', async () => {
    document.body.insertAdjacentHTML(
      'afterbegin',
      '<div class="collection-list--assets"><input id="search-filter-input"><table><tbody><tr data-id="asset/a"><td>PLC</td><td><a href="#">Link</a></td></tr></tbody></table></div>',
    )
    mocks.query = { search: '', where: { status: { equals: 'online' } } }
    await render(createElement(AssetListInteractions))

    expect(mocks.refineListData).toHaveBeenCalledWith({ page: 1, search: 'status:"online"' })
    const search = document.querySelector<HTMLInputElement>('#search-filter-input')!
    expect(search.ariaLabel).toBe('Lucene asset search and filter')
    expect(search.placeholder).toContain('Lucene:')

    document.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }))
    document.querySelector('a')!.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }))
    document.querySelector('td')!.dispatchEvent(new MouseEvent('dblclick', { bubbles: true }))
    expect(mocks.push).toHaveBeenCalledWith('/admin/collections/assets/asset%2Fa')
  })

  it('does not resubmit missing or already synchronized filters', async () => {
    await render(createElement(AssetListInteractions))
    expect(mocks.refineListData).not.toHaveBeenCalled()
    mocks.query = { search: 'status:"online"', where: { status: { equals: 'online' } } }
    await render(createElement(AssetListInteractions))
    expect(mocks.refineListData).not.toHaveBeenCalled()
  })

  it('downloads the selected or filtered assets as CSV from the selection bar', async () => {
    document.body.insertAdjacentHTML(
      'afterbegin',
      '<div class="collection-list--assets"><div class="list-selection"><div class="list-selection__actions"></div></div></div>',
    )
    vi.stubGlobal('URL', { createObjectURL: vi.fn(() => 'blob:csv'), revokeObjectURL: vi.fn() })
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ blob: () => Promise.resolve(new Blob()), ok: true }),
    )

    mocks.query = { search: 'vendor:Siemens' }
    mocks.selection = {
      count: 1,
      getQueryParams: () => '?where%5Bid%5D%5Bin%5D=abc',
      selected: { abc: true },
      selectAll: 'some',
    }
    await render(createElement(AssetListInteractions))
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50))
    })
    const bar = document.querySelector<HTMLElement>('.list-selection__actions')!
    const button = bar.querySelector<HTMLButtonElement>('.asset-export-csv')!
    expect(button.textContent).toContain('Export diagnostic CSV')
    await act(async () => button.click())
    expect(fetch).toHaveBeenCalledWith('/api/assets/export-csv?where%5Bid%5D%5Bin%5D=abc')

    mocks.selection = {
      count: 5,
      getQueryParams: vi.fn(() => ''),
      selected: {},
      selectAll: 'allAvailable',
    }
    await render(createElement(AssetListInteractions))
    await act(async () => bar.querySelector<HTMLButtonElement>('.asset-export-csv')!.click())
    expect(fetch).toHaveBeenCalledWith('/api/assets/export-csv?search=vendor%3ASiemens')
    vi.mocked(fetch).mockResolvedValueOnce({ ok: false } as Response)
    await act(async () => bar.querySelector<HTMLButtonElement>('.asset-export-csv')!.click())
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not export assets',
    )
    expect(button.disabled).toBe(false)
    vi.mocked(fetch).mockRejectedValueOnce(new Error('offline'))
    await act(async () => bar.querySelector<HTMLButtonElement>('.asset-export-csv')!.click())
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('try again')
  })
})

describe('bulk manual asset tags', () => {
  it('loads tags, applies a selected add or remove action, and reports the result', async () => {
    mocks.selection = {
      count: 2,
      getQueryParams: vi.fn(() => ''),
      selected: { assetA: true, assetB: false, assetC: true },
      selectAll: 'some',
    }
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          docs: [
            { id: 'critical', name: 'Critical', color: '#B91C1C', group: { name: 'Criticality' } },
            { id: 'review', name: 'Review', color: '#64748B', group: 'legacy-group' },
          ],
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ updated: 1 }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ updated: 2 }) })
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(BulkManualTags))
    expect(container.textContent).toContain('2 selected assets')
    expect(container.textContent).toContain('Criticality')
    expect(container.textContent).not.toContain('legacy-group')
    const apply = () =>
      [...container.querySelectorAll('button')].find(
        (button) => button.textContent === 'Apply tags',
      )!

    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Set manual tags')!
        .click(),
    )
    await act(async () => apply().click())
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Select at least one manual tag.',
    )

    const tag = container.querySelector<HTMLInputElement>('input[type="checkbox"]')!
    await act(async () => tag.click())
    await act(async () => tag.click())
    await act(async () => tag.click())
    await act(async () => apply().click())
    expect(container.querySelector('[role="status"]')?.textContent).toContain(
      'Updated manual tags on 1 asset.',
    )
    const action = container.querySelector<HTMLSelectElement>('select')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set?.call(
        action,
        'remove',
      )
      action.dispatchEvent(new Event('change', { bubbles: true }))
    })
    await act(async () => apply().click())

    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      '/api/assets/bulk-tags',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          action: 'remove',
          assetIDs: ['assetA', 'assetC'],
          tagIDs: ['critical'],
        }),
      }),
    )
    expect(container.querySelector('[role="status"]')?.textContent).toContain(
      'Updated manual tags on 2 assets.',
    )
    expect(mocks.refresh).toHaveBeenCalledTimes(2)
  })

  it('shows API and network failures when saving manual tags', async () => {
    mocks.selection = {
      count: 1,
      getQueryParams: vi.fn(() => ''),
      selected: { assetA: true },
      selectAll: 'some',
    }
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ docs: [{ id: 'critical', name: 'Critical', color: '#B91C1C' }] }),
      })
      .mockResolvedValueOnce({
        ok: false,
        json: async () => ({ errors: [{ message: 'Write denied' }] }),
      })
      .mockRejectedValueOnce('offline')
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(BulkManualTags))
    await act(async () =>
      container.querySelector<HTMLInputElement>('input[type="checkbox"]')!.click(),
    )
    const apply = () =>
      [...container.querySelectorAll('button')].find(
        (button) => button.textContent === 'Apply tags',
      )!

    await act(async () => apply().click())
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('Write denied')
    await act(async () => apply().click())
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not update manual tags.',
    )
  })

  it('handles empty selections, load failures, and disabled select-all operations', async () => {
    mocks.selection = {
      count: 0,
      getQueryParams: vi.fn(() => ''),
      selected: {},
      selectAll: 'none',
    }
    await render(createElement(BulkManualTags))
    expect(container.textContent).toBe('')

    mocks.selection = {
      count: 2,
      getQueryParams: vi.fn(() => ''),
      selected: { assetA: true, assetB: true },
      selectAll: 'some',
    }
    const failedFetch = vi.fn().mockRejectedValue('offline')
    vi.stubGlobal('fetch', failedFetch)
    await renderFresh(createElement(BulkManualTags))
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load manual tags.',
    )

    mocks.modalOpen = false
    await render(createElement(BulkManualTags))
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load manual tags.',
    )

    mocks.selection = {
      count: 1,
      getQueryParams: vi.fn(() => ''),
      selected: {},
      selectAll: 'allAvailable',
    }
    await renderFresh(createElement(BulkManualTags))
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((entry) => entry.textContent === 'Apply tags')!
        .click(),
    )
    expect(failedFetch).toHaveBeenCalledTimes(1)

    mocks.selection = {
      count: 201,
      getQueryParams: vi.fn(() => ''),
      selected: Object.fromEntries(
        Array.from({ length: 201 }, (_, index) => [`asset-${index}`, true]),
      ),
      selectAll: 'allAvailable',
    }
    await renderFresh(createElement(BulkManualTags))
    const button = [...container.querySelectorAll('button')].find(
      (entry) => entry.textContent === 'Set manual tags',
    )!
    expect(button.disabled).toBe(true)
    expect(container.textContent).toContain('Select individual assets to assign tags.')
    expect(container.textContent).toContain('Bulk tag actions support up to 200 assets.')
  })
})

describe('import instructions', () => {
  it('opens automatically and responds to controls', async () => {
    mocks.fieldValue = 'nmap'
    await render(createElement(ImportInstructions))
    expect(mocks.openModal).toHaveBeenCalledWith('asset-import-instructions')

    const buttons = [...container.querySelectorAll('button')]
    await act(async () => buttons[0].click())
    await act(async () => buttons.at(-1)!.click())
    await act(async () =>
      container.querySelector<HTMLInputElement>('input[value="proneta"]')!.click(),
    )
    expect(mocks.openModal).toHaveBeenCalledTimes(2)
    expect(mocks.setValue).toHaveBeenCalledWith('proneta')
  })
})

describe('site ID field', () => {
  it('shows a copyable ID on existing site documents', async () => {
    mocks.documentID = 'site-automatic-import'
    await render(createElement(SiteIDField))

    expect(container.textContent).toContain('Site ID')
    expect(container.textContent).toContain('site-automatic-import')
    expect(container.textContent).toContain('Copy site ID')
    expect(container.textContent).toContain('automatic imports')
  })

  it('stays hidden until a site has been created', async () => {
    await render(createElement(SiteIDField))
    expect(container.textContent).toBe('')
  })
})

describe('Otter profile credentials field', () => {
  const click = async (label: string) => {
    const button = [...container.querySelectorAll('button')].find((entry) =>
      entry.textContent?.includes(label),
    )!
    await act(async () => button.click())
  }

  const setInput = async (label: string, value: string) => {
    const field = [...container.querySelectorAll('label')].find((entry) =>
      entry.textContent?.trim().startsWith(label),
    )!
    const element = field.querySelector<HTMLInputElement>('input')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        element,
        value,
      )
      element.dispatchEvent(new Event('input', { bubbles: true }))
    })
  }

  it('lists stored credentials without secrets and clears them without reloading the document', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = true
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'revision-1',
          entries: [{ id: 'snmp:0', type: 'snmp', version: '2c' }],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'revision-2',
          entries: [
            { id: 'snmp:0', type: 'snmp', version: '2c' },
            { id: 'snmp:1', type: 'snmp', version: '2c' },
          ],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: false, revision: null, entries: [] }),
      })
    vi.stubGlobal('fetch', fetchMock)
    await render(createElement(OtterCredentialsField))
    expect(container.textContent).toContain('encrypted at rest')
    expect(container.textContent).toContain('SNMP 2c')
    expect(container.textContent).not.toContain('public')
    await click('Add credentials')
    await click('Add SNMP credential')
    await setInput('Community', 'secret')
    await click('Add credentials')
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      '/api/otter/v1/profiles/profile-1/credentials',
      expect.objectContaining({ method: 'POST' }),
    )
    expect(JSON.parse(String(fetchMock.mock.calls[1]?.[1]?.body))).toEqual({
      action: 'add',
      revision: 'revision-1',
      credentials: { snmp: [{ version: '2c', community: 'secret' }] },
    })
    expect(container.textContent).toContain('Credentials added')

    await click('Clear all credentials')
    expect(fetchMock).toHaveBeenCalledTimes(2)
    await click('Clear all credentials now')
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      '/api/otter/v1/profiles/profile-1/credentials',
      expect.objectContaining({
        body: JSON.stringify({ action: 'clear', revision: 'revision-2' }),
      }),
    )
    expect(container.textContent).toContain('No credentials are stored')
  })

  it('replaces and removes one credential while keeping the secret write-only', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = true
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'revision-1',
          entries: [{ id: 'opcua:0', type: 'opcua', username: 'operator' }],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'revision-2',
          entries: [{ id: 'opcua:0', type: 'opcua', username: 'operator' }],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: false, revision: null, entries: [] }),
      })
    vi.stubGlobal('fetch', fetchMock)
    await render(createElement(OtterCredentialsField))

    expect(container.textContent).toContain('Username: operator')
    expect(container.textContent).not.toContain('old-secret')
    await click('Replace OPC UA')
    expect(container.querySelector<HTMLInputElement>('input[type="password"]')?.value).toBe('')
    await setInput('Password', 'fresh-secret')
    await click('Replace credential')
    expect(JSON.parse(String(fetchMock.mock.calls[1]?.[1]?.body))).toEqual({
      action: 'replace',
      revision: 'revision-1',
      id: 'opcua:0',
      credentials: { username: 'operator', password: 'fresh-secret' },
    })
    expect(container.textContent).not.toContain('fresh-secret')

    await click('Remove OPC UA')
    expect(fetchMock).toHaveBeenCalledTimes(2)
    await click('Remove credential')
    expect(JSON.parse(String(fetchMock.mock.calls[2]?.[1]?.body))).toEqual({
      action: 'remove',
      revision: 'revision-2',
      id: 'opcua:0',
    })
    expect(container.textContent).toContain('No credentials are stored')
  })

  it('retries failed reads and validates SNMP and fallback replacements', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = true
    let completeInitialLoad!: (response: { ok: boolean; json: () => Promise<unknown> }) => void
    const initialLoad = new Promise<{ ok: boolean; json: () => Promise<unknown> }>((resolve) => {
      completeInitialLoad = resolve
    })
    const entries = [
      {
        id: 'snmp:0',
        type: 'snmp',
        version: '3',
        username: 'snmp-user',
        contextName: 'line-a',
        authProtocol: 'sha256',
        privacyProtocol: 'aes128',
      },
      { id: 'opcuaFallback', type: 'opcua-fallback' },
    ]
    const fetchMock = vi
      .fn()
      .mockReturnValueOnce(initialLoad)
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: true, revision: 'revision-1', entries }),
      })
      .mockResolvedValueOnce({
        ok: false,
        json: async () => ({
          errors: [{ message: 'Enter a new secret to replace this credential.' }],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: true, revision: 'revision-2', entries }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'revision-3',
          entries: [
            ...entries.slice(0, 1),
            { id: 'opcuaFallback', type: 'opcua-fallback', username: 'fallback-user' },
          ],
        }),
      })
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(OtterCredentialsField))
    expect(container.textContent).toContain('Loading credentials')
    await act(async () =>
      completeInitialLoad({
        ok: false,
        json: async () => ({ errors: [{ message: 'Credential service unavailable.' }] }),
      }),
    )
    expect(container.textContent).toContain('Credential service unavailable.')
    await click('Retry loading credentials')
    expect(container.textContent).toContain('Authentication: SHA256')
    expect(container.textContent).toContain('Privacy: AES128')

    await click('Replace SNMP 3')
    expect(container.querySelector('select')?.value).toBe('3')
    expect(container.querySelector<HTMLInputElement>('input[type="password"]')?.value).toBe('')
    await click('Replace credential')
    expect(container.textContent).toContain('Enter a new secret to replace this credential.')
    await setInput('Community', 'new-community')
    await click('Replace credential')
    expect(JSON.parse(String(fetchMock.mock.calls[3]?.[1]?.body))).toEqual({
      action: 'replace',
      revision: 'revision-1',
      id: 'snmp:0',
      credentials: {
        version: '3',
        community: 'new-community',
        username: 'snmp-user',
        contextName: 'line-a',
        authProtocol: 'sha256',
        privacyProtocol: 'aes128',
      },
    })

    await click('Replace OPC UA fallback')
    await click('Replace credential')
    expect(container.textContent).toContain('Enter the replacement credential')
    expect(fetchMock).toHaveBeenCalledTimes(4)
    await setInput('Fallback username', 'fallback-user')
    await setInput('Fallback password', 'new-fallback-secret')
    await click('Replace credential')
    expect(JSON.parse(String(fetchMock.mock.calls[4]?.[1]?.body))).toEqual({
      action: 'replace',
      revision: 'revision-2',
      id: 'opcuaFallback',
      credentials: { opcuaUsername: 'fallback-user', opcuaPassword: 'new-fallback-secret' },
    })
    expect(container.textContent).not.toContain('new-fallback-secret')
  })

  it('refreshes stored entries after a revision conflict', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = false
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: false, revision: 'revision-1', entries: [] }),
      })
      .mockResolvedValueOnce({
        ok: false,
        json: async () => ({
          errors: [{ message: 'Credentials changed in another session. Refresh and try again.' }],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'revision-2',
          entries: [{ id: 'opcua:0', type: 'opcua', username: 'latest-user' }],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'revision-3',
          entries: [{ id: 'opcua:0', type: 'opcua', username: 'latest-user' }],
        }),
      })
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(OtterCredentialsField))
    await click('Add credentials')
    await click('Add OPC UA credential')
    await setInput('Username', 'stale-user')
    await click('Add credentials')
    expect(container.textContent).toContain('Credentials changed in another session')
    expect(container.textContent).toContain('Username: latest-user')

    await act(async () =>
      [...container.querySelectorAll('button')]
        .filter((button) => button.textContent === 'Cancel')
        .at(-1)!
        .click(),
    )
    await click('Replace OPC UA')
    await setInput('Password', 'replacement-secret')
    await click('Replace credential')
    expect(JSON.parse(String(fetchMock.mock.calls[3]?.[1]?.body))).toEqual({
      action: 'replace',
      revision: 'revision-2',
      id: 'opcua:0',
      credentials: { username: 'latest-user', password: 'replacement-secret' },
    })
  })

  it('keeps the revision conflict visible when its refresh fails', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = false
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: false, revision: 'revision-1', entries: [] }),
      })
      .mockResolvedValueOnce({
        ok: false,
        json: async () => ({
          errors: [{ message: 'Credentials changed in another session. Refresh and try again.' }],
        }),
      })
      .mockRejectedValueOnce(new Error('Network unavailable'))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(OtterCredentialsField))
    await click('Add credentials')
    await click('Add OPC UA credential')
    await setInput('Username', 'operator')
    await click('Add credentials')
    expect(fetchMock).toHaveBeenCalledTimes(3)
    expect(container.textContent).toContain('Credentials changed in another session')
  })

  it('blocks edits until the current profile credentials have loaded', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = false
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: false, revision: 'revision-1', entries: [] }),
      })
      .mockResolvedValueOnce({
        ok: false,
        json: async () => ({ errors: [{ message: 'Profile credentials could not be loaded.' }] }),
      })
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(OtterCredentialsField))
    await click('Add credentials')
    await click('Add OPC UA credential')
    await setInput('Username', 'operator')

    mocks.documentID = 'profile-2'
    await render(createElement(OtterCredentialsField))
    await click('Add credentials')
    expect(container.textContent).toContain('Load the stored credentials before changing them.')
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('requires a saved profile for credentials and hides controls in read-only mode', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = false
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ credentialsConfigured: false, revision: null, entries: [] }),
    })
    vi.stubGlobal('fetch', fetchMock)
    await render(createElement(OtterCredentialsField))
    await click('Add credentials')
    await click('Add credentials')
    expect(container.textContent).toContain('Add at least one')
    expect(fetchMock).toHaveBeenCalledTimes(1)

    await click('Add OPC UA credential')
    await setInput('Username', 'operator')
    mocks.documentID = undefined
    await render(createElement(OtterCredentialsField))
    expect(container.textContent).toContain('SNMP v2c credential')
    expect(container.querySelector('button')).toBeNull()

    await act(async () => root.unmount())
    root = createRoot(container)
    await render(createElement(OtterCredentialsField, { readOnly: true } as never))
    expect(container.querySelector('input')).toBeNull()
    expect(container.querySelector('button')).toBeNull()
  })

  it('shows credential API failures without returning stored values', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = false
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: false, revision: 'revision-1', entries: [] }),
      })
      .mockResolvedValueOnce({
        ok: false,
        json: async () => ({ errors: [{ message: 'Otter Config permission is required.' }] }),
      })
    vi.stubGlobal('fetch', fetchMock)
    await render(createElement(OtterCredentialsField))
    await click('Add credentials')
    await click('Add OPC UA credential')
    await setInput('Username', 'operator')
    await click('Add credentials')
    expect(container.textContent).toContain('Otter Config permission is required')
  })
})

describe('Otter profile interface field', () => {
  it('disables both manual and reported adapter controls in read-only mode', async () => {
    mocks.fieldValue = 'eth0'
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ ok: true, json: async () => ({ networkAdapters: [] }) }),
    )
    await render(
      createElement(OtterInterfaceField, {
        field: {},
        path: 'configuration.interface',
        readOnly: true,
      } as never),
    )
    expect(container.querySelector('input')?.disabled).toBe(true)
    expect(container.querySelector('select')?.disabled).toBe(true)
  })
  it('offers the selected scanner adapters and displays their addresses', async () => {
    mocks.fieldValue = 'eth0'
    mocks.formFields = { scanner: { value: 'scanner-201' } }
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          id: 'scanner-201',
          networkAdapters: [
            {
              name: 'eth0',
              friendlyName: 'Industrial Ethernet',
              description: 'Primary adapter',
              macAddress: '00:11:22:33:44:55',
              ipAddresses: ['192.0.2.10'],
            },
            {
              name: 'eth1',
              friendlyName: 'Service Ethernet',
              description: 'Maintenance adapter',
              macAddress: '00:11:22:33:44:66',
              ipAddresses: ['192.0.2.20'],
            },
          ],
        }),
      }),
    )
    await render(
      createElement(OtterInterfaceField, {
        field: { label: 'Network interface', type: 'text' },
        path: 'configuration.interface',
      } as never),
    )
    expect(container.textContent).toContain('Primary adapter')
    expect(container.textContent).toContain('00:11:22:33:44:55')
    expect(container.textContent).toContain('operating system route table')
    expect(fetch).toHaveBeenCalledWith(
      '/api/otter/v1/scanners/scanner-201',
      expect.objectContaining({ cache: 'no-store' }),
    )
    const select = container.querySelector('select')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set?.call(
        select,
        'eth1',
      )
      select.dispatchEvent(new Event('change', { bubbles: true }))
    })
    expect(mocks.setValue).toHaveBeenCalledWith('eth1')
  })
})

describe('Otter management overview', () => {
  it('creates an enrollment token in the scanner list popup and opens native settings', async () => {
    mocks.authPermissions = { collections: { 'otter-profiles': { create: true } } }
    const fetch = vi.fn().mockImplementation(async (_url: string, options?: RequestInit) => ({
      ok: true,
      json: async () =>
        options?.method === 'POST'
          ? {
              scanner: { id: 'new-scanner' },
              enrollmentToken: 'single-use-token',
              controllerUrl: 'https://otserver.example',
              expiresAt: new Date().toISOString(),
            }
          : {
              sites: [
                { id: 'blocked-site', name: 'Country' },
                { id: 'site-1', name: 'Plant' },
                { id: 'read-only-site', name: 'Read-only plant' },
              ],
              writableSites: [{ id: 'site-1', name: 'Plant' }],
            },
    }))
    vi.stubGlobal('fetch', fetch)
    await render(createElement(OtterEnrollment))
    expect(container.textContent).toContain('Enroll scanner')
    expect(
      [...container.querySelectorAll('select option')].map((option) => ({
        value: (option as HTMLOptionElement).value,
        label: option.textContent,
      })),
    ).toEqual([
      { value: '', label: 'Select a site' },
      { value: 'site-1', label: 'Plant' },
    ])
    const input = container.querySelector('input')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        input,
        'Line scanner',
      )
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () =>
      container
        .querySelector('form')!
        .dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/otter/v1/scanners',
      expect.objectContaining({ body: JSON.stringify({ name: 'Line scanner', site: 'site-1' }) }),
    )
    expect(container.textContent).toContain('single-use-token')
    expect(container.textContent).toContain('--enroll --ack-authorized')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Configure scanner')!
        .click(),
    )
    expect(mocks.push).toHaveBeenCalledWith('/admin/collections/otter-scanners/new-scanner')
    expect(container.textContent).not.toContain('single-use-token')
  })

  it('runs the saved configuration only after confirming authorization with Yes', async () => {
    mocks.documentID = 'profile-1'
    mocks.collectionSlug = 'otter-profiles'
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ ok: true, json: async () => ({ status: 'queued' }) }),
    )
    await render(createElement(OtterScannerActions))
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Run now')!
        .click(),
    )
    expect(mocks.openModal).toHaveBeenCalledWith('otter-run-confirm')
    expect(fetch).not.toHaveBeenCalled()
    expect(container.textContent).toContain('permission to run this configuration')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'No')!
        .click(),
    )
    expect(fetch).not.toHaveBeenCalled()
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Run now')!
        .click(),
    )
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Yes')!
        .click(),
    )
    expect(fetch).toHaveBeenCalledWith(
      '/api/otter/v1/runs',
      expect.objectContaining({
        body: JSON.stringify({ scannerID: 'scanner-1', profileID: 'profile-1' }),
      }),
    )
    expect(container.textContent).toContain('Scan queued')
  })

  it('directs scanner settings to configurations instead of running an implicit profile', async () => {
    mocks.documentID = 'scanner-1'
    mocks.collectionSlug = 'otter-scanners'
    await render(createElement(OtterScannerActions))
    expect(container.querySelector('a')?.getAttribute('href')).toBe(
      '/admin/collections/otter-profiles',
    )
    expect(container.textContent).not.toContain('Run now')
  })

  it('redirects the old management URL to the scanner collection', async () => {
    await expect(
      OtterManagementView({
        payload: { config: { routes: { admin: '/admin' } } },
        viewType: 'custom',
      } as never),
    ).rejects.toThrow('redirect')
    expect(mocks.redirect).toHaveBeenCalledWith('/admin/collections/otter-scanners')
  })
})

describe('remaining Otter component states', () => {
  it('renders controller-owned settings for selected and unresolved values', async () => {
    let overview: {
      controllerUrl?: string
      sites?: Array<{ id: string; name: string }>
      scanners?: Array<{ id: string; enabled: boolean; enrolled: boolean }>
    } = {
      controllerUrl: 'https://otserver.example',
      sites: [{ id: 'site-1', name: 'Plant' }],
      scanners: [{ id: 'scanner-1', enabled: true, enrolled: true }],
    }
    const fetchMock = vi.fn(async () => ({ ok: true, json: async () => overview }))
    vi.stubGlobal('fetch', fetchMock)
    const field = createElement(OtterManagedSettingsField)

    mocks.formFields = {
      name: { value: 'Production' },
      site: { value: { value: 'site-1' } },
      scanner: { value: { value: 'scanner-1' } },
    }
    await render(field)
    expect(container.textContent).toContain('Production')
    expect(container.textContent).toContain('Plant')
    expect(container.textContent).toContain('https://otserver.example')
    expect(container.textContent).toContain('Enrolled machine credential')

    overview = {
      sites: [],
      scanners: [{ id: 'scanner-1', enabled: false, enrolled: true }],
    }
    mocks.formFields = {
      name: { value: 3 },
      site: { value: 'deleted-site' },
      scanner: { value: 'scanner-1' },
    }
    await renderFresh(field)
    expect(container.textContent).toContain('Enter a configuration name')
    expect(container.textContent).toContain('deleted-site')
    expect(container.textContent).toContain('Scanner is disabled')
    expect(container.textContent).toContain('Set the public controller URL in Application settings')

    overview = { scanners: [{ id: 'scanner-1', enabled: true, enrolled: false }] }
    mocks.formFields = { site: { value: '' }, scanner: { value: 'scanner-1' } }
    await renderFresh(field)
    expect(container.textContent).toContain('Select a site')
    expect(container.textContent).toContain('Awaiting enrollment')

    mocks.formFields = {}
    fetchMock.mockResolvedValueOnce({ ok: false, json: async () => ({}) })
    await renderFresh(field)
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load managed settings',
    )
    expect(container.textContent).toContain('Select a site')

    fetchMock.mockRejectedValueOnce('offline')
    await renderFresh(field)
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load managed settings',
    )
  })

  it('shows adapter fallbacks and keeps manual interface names usable', async () => {
    mocks.collectionSlug = 'otter-scanners'
    mocks.documentID = 'scanner-2'
    mocks.fieldValue = 'eth9'
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false }))
    const field = createElement(OtterInterfaceField, { field: {}, path: 'interface' } as never)
    await render(field)
    expect(fetch).toHaveBeenCalledWith('/api/otter/v1/scanners/scanner-2', expect.anything())
    expect(container.textContent).toContain('eth9 · not currently reported')
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load scanner adapters',
    )

    const input = container.querySelector<HTMLInputElement>('input')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(input, 'eth8')
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(mocks.setValue).toHaveBeenCalledWith('eth8')

    const select = container.querySelector('select')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set?.call(select, '')
      select.dispatchEvent(new Event('change', { bubbles: true }))
    })
    expect(mocks.setValue).toHaveBeenCalledWith('')

    mocks.collectionSlug = undefined
    mocks.documentID = undefined
    mocks.formFields = { scanner: { value: { value: 'scanner-3' } } }
    mocks.fieldValue = 'eth0'
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          id: 'scanner-3',
          networkAdapters: [
            { name: 'eth0', friendlyName: 'LAN', description: 'Local', ipAddresses: [] },
          ],
        }),
      }),
    )
    await renderFresh(field)
    expect(container.textContent).toContain('LAN · no IP · no MAC')
    expect(container.textContent).toContain('MAC not reported · No IP addresses')
  })

  it('shows the topology nav indicator only on its route', async () => {
    const link = createElement(TopologyNavLink)
    await render(link)
    expect(container.querySelector('.nav__link-indicator')).toBeNull()

    mocks.pathname = '/admin/topology'
    await renderFresh(link)
    expect(container.querySelector('.nav__link-indicator')).not.toBeNull()
  })

  it('shows the API documentation nav link and active route indicator', async () => {
    const link = createElement(ApiDocsNavLink)
    await render(link)

    expect(container.querySelector('nav[aria-label="Documentation"]')).not.toBeNull()
    expect(container.querySelector('a.nav__link')?.getAttribute('href')).toBe('/admin/api-docs')
    expect(container.querySelector('a.nav__link')?.textContent).toContain('API documentation')
    expect(container.querySelector('.nav__link-indicator')).toBeNull()

    mocks.pathname = '/admin/api-docs'
    await renderFresh(link)
    expect(container.querySelector('.nav__link-indicator')).not.toBeNull()
  })

  it('keeps remaining SNMP and OPC UA credential rows after removing the first row', async () => {
    mocks.documentID = 'profile-1'
    mocks.fieldValue = false
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: true, revision: 'revision-1', entries: [] }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ credentialsConfigured: true, revision: 'revision-2', entries: [] }),
      })
    vi.stubGlobal('fetch', fetchMock)
    await render(createElement(OtterCredentialsField))

    const click = async (label: string) => {
      const button = [...container.querySelectorAll('button')].find((entry) =>
        entry.textContent?.includes(label),
      )!
      await act(async () => button.click())
    }
    const setEntryInput = async (entry: ParentNode, name: string, value: string) => {
      const label = [...entry.querySelectorAll('label')].find((item) =>
        item.textContent?.trim().startsWith(name),
      )!
      const input = label.querySelector<HTMLInputElement>('input')!
      await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
          input,
          value,
        )
        input.dispatchEvent(new Event('input', { bubbles: true }))
      })
    }
    await click('Add credentials')
    const setSelect = async (select: HTMLSelectElement, value: string) => {
      await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set?.call(
          select,
          value,
        )
        select.dispatchEvent(new Event('change', { bubbles: true }))
      })
    }

    await click('Add SNMP credential')
    await click('Add SNMP credential')
    const sections = container.querySelectorAll('.otter-credentials__section')
    const snmpEntries = sections[1]!.querySelectorAll<HTMLElement>('.otter-credentials__entry')
    const snmpSelects = container.querySelectorAll<HTMLSelectElement>(
      '.otter-credentials__section select',
    )
    await setSelect(snmpSelects[0]!, '1')
    await setSelect(snmpSelects[1]!, 'sha1')
    await setSelect(snmpSelects[2]!, 'des')
    await setSelect(snmpSelects[3]!, 'auto')
    await setSelect(snmpSelects[4]!, 'sha256')
    await setSelect(snmpSelects[5]!, 'aes128')
    for (const [entry, values] of [
      [
        snmpEntries[0]!,
        [
          ['Community', 'discard-community'],
          ['Username', 'discard-user'],
          ['Context name', 'discard-context'],
          ['Authentication password', 'discard-auth'],
          ['Privacy password', 'discard-privacy'],
        ],
      ],
      [
        snmpEntries[1]!,
        [
          ['Community', 'private'],
          ['Username', 'snmp-user'],
          ['Context name', 'engineering'],
          ['Authentication password', 'auth-secret'],
          ['Privacy password', 'privacy-secret'],
        ],
      ],
    ] as const) {
      for (const [name, value] of values) await setEntryInput(entry, name, value)
    }

    await click('Add OPC UA credential')
    await click('Add OPC UA credential')
    const opcuaSection = sections[2]!
    const opcuaEntries = opcuaSection.querySelectorAll<HTMLElement>('.otter-credentials__entry')
    await setEntryInput(opcuaEntries[0]!, 'Username', 'discard-opcua-user')
    await setEntryInput(opcuaEntries[0]!, 'Password', 'discard-opcua-password')
    await setEntryInput(opcuaEntries[1]!, 'Username', 'operator')
    await setEntryInput(opcuaEntries[1]!, 'Password', 'opcua-secret')

    await act(async () => snmpEntries[0]!.querySelector('button')!.click())
    await act(async () => opcuaEntries[0]!.querySelector('button')!.click())
    await click('Add credentials')

    expect(JSON.parse(String(fetchMock.mock.calls[1]?.[1]?.body))).toEqual({
      action: 'add',
      revision: 'revision-1',
      credentials: {
        snmp: [
          {
            version: 'auto',
            community: 'private',
            username: 'snmp-user',
            contextName: 'engineering',
            authProtocol: 'sha256',
            authPassword: 'auth-secret',
            privacyProtocol: 'aes128',
            privacyPassword: 'privacy-secret',
          },
        ],
        opcuaCredentials: [{ username: 'operator', password: 'opcua-secret' }],
      },
    })
    expect(container.textContent).toContain('Credentials added')
  })

  it('handles enrollment permission, loading, and response error paths', async () => {
    const enrollment = createElement(OtterEnrollment)
    const fetchMock = vi.fn().mockRejectedValue('offline')
    vi.stubGlobal('fetch', fetchMock)
    mocks.modalOpen = false
    await render(enrollment)
    expect(container.textContent).toBe('')
    expect(fetchMock).not.toHaveBeenCalled()

    mocks.authPermissions = { collections: { 'otter-profiles': { create: true } } }
    mocks.modalOpen = false
    await renderFresh(enrollment)
    expect(fetchMock).not.toHaveBeenCalled()
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Enroll scanner')!
        .click(),
    )
    expect(mocks.openModal).toHaveBeenCalledWith('otter-scanner-enrollment')
    mocks.modalOpen = true
    await renderFresh(enrollment)
    expect(container.textContent).toContain('Could not load sites.')

    const actions = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ accepted: true }) })
      .mockResolvedValueOnce({ ok: false, json: async () => ({ message: 'Enrollment rejected.' }) })
      .mockResolvedValueOnce({ ok: false, json: async () => ({}) })
    vi.stubGlobal('fetch', actions)
    await expect(otterAction('/api/ok')).resolves.toEqual({ accepted: true })
    await expect(otterAction('/api/denied')).rejects.toThrow('Enrollment rejected.')
    await expect(otterAction('/api/unknown')).rejects.toThrow('The Otter action failed.')
    expect(actions.mock.calls[0]?.[1]).toMatchObject({ method: 'POST' })
    expect(actions.mock.calls[0]?.[1]).not.toHaveProperty('body')
  })

  it('handles scanner re-enrollment, revocation, and non-Error failures', async () => {
    const actions = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          enrollmentToken: 'new-token',
          expiresAt: new Date().toISOString(),
          controllerUrl: 'https://otserver.example',
        }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ status: 'revoked' }) })
      .mockRejectedValueOnce('offline')
    vi.stubGlobal(
      'fetch',
      vi.fn((url: RequestInfo | URL) =>
        String(url).endsWith('/otter/v1/updates/releases')
          ? Promise.resolve({ ok: true, json: async () => ({ releases: [] }) })
          : actions(),
      ),
    )
    const component = createElement(OtterScannerActions)

    await render(component)
    expect(container.textContent).toBe('')
    mocks.documentID = 'scanner-1'
    mocks.documentCanUpdate = false
    await renderFresh(component)
    expect(container.textContent).toBe('')

    mocks.documentCanUpdate = true
    mocks.collectionSlug = 'otter-scanners'
    await renderFresh(component)
    const click = async (label: string) => {
      const button = [...container.querySelectorAll('button')].find((entry) =>
        entry.textContent?.includes(label),
      )!
      await act(async () => button.click())
    }
    await click('Re-enroll')
    const confirmation = [...container.querySelectorAll('button')].filter(
      (entry) => entry.textContent === 'Confirm',
    )[0]!
    await act(async () => confirmation.click())
    expect(container.textContent).toContain('new-token')

    await click('Revoke')
    const confirmations = [...container.querySelectorAll('button')].filter(
      (entry) => entry.textContent === 'Confirm',
    )
    await act(async () => confirmations[1]!.click())
    expect(container.textContent).toContain('Scanner credential revoked.')

    await click('Revoke')
    const retryConfirmations = [...container.querySelectorAll('button')].filter(
      (entry) => entry.textContent === 'Confirm',
    )
    await act(async () => retryConfirmations[1]!.click())
    expect(container.textContent).toContain('The action failed.')
    expect(mocks.refresh).toHaveBeenCalled()
  })

  it('handles signed-release load failures and ignores responses after unmount', async () => {
    mocks.documentID = 'scanner-1'
    mocks.documentCanUpdate = true
    mocks.collectionSlug = 'otter-scanners'
    const component = createElement(OtterScannerActions)

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false }))
    await render(component)
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load signed Otter releases.',
    )

    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ ok: true, json: async () => ({ releases: null }) }),
    )
    await renderFresh(component)
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load signed Otter releases.',
    )

    vi.stubGlobal('fetch', vi.fn().mockRejectedValue('offline'))
    await renderFresh(component)
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load signed releases.',
    )

    let signal: AbortSignal | undefined
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: string, options: { signal: AbortSignal }) => {
        signal = options.signal
        return new Promise((_, reject) => {
          signal!.addEventListener('abort', () => reject('offline'))
        })
      }),
    )
    await renderFresh(component)
    await act(async () => root.unmount())
    expect(signal?.aborted).toBe(true)
    root = createRoot(container)
  })

  it('resolves scanner relationship values and reports failed manual runs', async () => {
    mocks.documentID = 'profile-2'
    mocks.collectionSlug = 'otter-profiles'
    mocks.formFields = { scanner: { value: { value: 'scanner-2' } } }
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ status: 'queued' }),
    })
    vi.stubGlobal('fetch', fetchMock)
    const component = createElement(OtterScannerActions)
    const click = async (label: string) =>
      act(async () =>
        [...container.querySelectorAll('button')]
          .find((button) => button.textContent === label)!
          .click(),
      )

    await render(component)
    await click('Run now')
    await click('Yes')
    expect(JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body))).toEqual({
      scannerID: 'scanner-2',
      profileID: 'profile-2',
    })

    mocks.formFields = { scanner: { value: {} } }
    await renderFresh(component)
    await click('Run now')
    await click('Yes')
    expect(JSON.parse(String(fetchMock.mock.calls[1]?.[1]?.body))).toEqual({
      scannerID: '',
      profileID: 'profile-2',
    })

    mocks.formFields = {}
    fetchMock.mockResolvedValueOnce({ ok: false, json: async () => ({}) })
    await renderFresh(component)
    await click('Run now')
    await click('Yes')
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'The Otter action failed.',
    )
  })

  it('selects a version tag, automatically targets the scanner platform, and closes enrollment', async () => {
    mocks.documentID = 'scanner-1'
    mocks.documentCanUpdate = true
    mocks.collectionSlug = 'otter-scanners'
    let updateCount = 0
    const fetchMock = vi.fn(async (url: string) => ({
      ok: true,
      json: async () =>
        url.endsWith('/updates/releases')
          ? {
              releases: [
                { id: 'release-1', version: 'v1.0.0', target: 'linux-x86_64' },
                { id: 'release-2', version: 'v1.1.0', target: 'windows-x86_64' },
              ],
            }
          : url.endsWith('/reenroll')
            ? {
                enrollmentToken: 'single-use-token',
                expiresAt: new Date().toISOString(),
                controllerUrl: 'https://otserver.example',
              }
            : {
                queued: Array.from({ length: ++updateCount === 1 ? 1 : 2 }, (_, index) => ({
                  id: `scanner-${index + 1}`,
                })),
              },
    }))
    vi.stubGlobal('fetch', fetchMock)
    await render(createElement(OtterScannerActions))

    const release = container.querySelector<HTMLSelectElement>('select')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set?.call(
        release,
        'v1.1.0',
      )
      release.dispatchEvent(new Event('change', { bubbles: true }))
    })
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Update Otter')!
        .click(),
    )
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Queue update')!
        .click(),
    )
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/otter/v1/updates',
      expect.objectContaining({
        body: JSON.stringify({ version: 'v1.1.0', scannerIDs: ['scanner-1'] }),
      }),
    )
    expect(container.textContent).toContain('Update queued for 1 scanner.')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Update Otter')!
        .click(),
    )
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Queue update')!
        .click(),
    )
    expect(container.textContent).toContain('Update queued for 2 scanners.')

    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Re-enroll')!
        .click(),
    )
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Confirm')!
        .click(),
    )
    expect(container.textContent).toContain('single-use-token')
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Close')!
        .click(),
    )
    await act(async () =>
      [...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Done')!
        .click(),
    )
  })

  it('renders Micro-Otter host inventory sections and filters installed software packages', async () => {
    await render(createElement(HostInventory, { snapshot: undefined }))
    expect(container.textContent).toContain('No Micro-Otter host inventory observation')

    await render(
      createElement(HostInventory, {
        snapshot: {
          source: 'micro-otter',
          observedAt: '2026-12-12T10:00:00Z',
          inventory: {
            schema: 'micro-otter.inventory',
            schema_version: 1,
            agent: { id: '550e8400-e29b-41d4-a716-446655440000', version: '0.2.0' },
            identity: {
              hostname: 'hmi-01',
              fqdn: 'hmi-01.plant.local',
              manufacturer: 'Siemens AG',
              model: 'IPC647E',
              asset_tag: 'TAG-01',
            },
            hardware: {
              cpu: {
                manufacturer: 'Intel',
                model: 'Xeon W',
                architecture: 'x86_64',
                cores: 8,
                threads: 16,
              },
              memory_bytes: 17_179_869_184,
              memory_modules: [{ capacity_bytes: 17_179_869_184, type: 'DDR4', speed_mhz: 3200 }],
              bios: { manufacturer: 'AMI', version: 'V2.1' },
              storage: [
                {
                  device: '/dev/nvme0n1',
                  model: 'PM9A3',
                  type: 'nvme',
                  capacity_bytes: 512_000_000_000,
                },
              ],
              tpm: { present: true, enabled: true, version: '2.0' },
            },
            os: { family: 'linux', name: 'Ubuntu 24.04 LTS', kernel_version: '6.8.0' },
            network: {
              default_gateways: ['192.0.2.1'],
              dns_servers: ['192.0.2.53'],
              interfaces: [
                {
                  name: 'eno1',
                  mac: '02:aa:bb:cc:dd:ee',
                  addresses: [{ ip: '192.0.2.80', prefix: 24 }],
                  status: 'up',
                  speed_mbps: 1000,
                },
              ],
            },
            software: [
              { name: 'openssl', version: '3.0.13', vendor: 'Canonical', manager: 'dpkg' },
              { name: 'scada-client', version: '2.4.0', vendor: 'Acme OT', manager: 'rpm' },
            ],
            security: {
              secure_boot: true,
              firewall: { enabled: true, status: 'active' },
              disk_encryption: { enabled: true, status: 'luks2' },
              security_software: [{ name: 'ClamAV', enabled: true, up_to_date: true }],
              os_updates: { pending_count: 3, installed_count: 200 },
            },
            custom: { line: 'Line-A' },
            overrides: { 'identity.asset_tag': { source: 'static' } },
            status: { software: 'ok', security: 'ok' },
          },
        },
      }),
    )
    expect(container.textContent).toContain('hmi-01.plant.local')
    expect(container.textContent).toContain('Xeon W')
    expect(container.textContent).toContain('16.0 GiB')
    expect(container.textContent).toContain('ClamAV')
    expect(container.textContent).toContain('3 pending')
    expect(container.textContent).toContain('Line-A')
    expect(container.textContent).toContain('openssl')
    expect(container.textContent).toContain('scada-client')

    // Client-side software search and manager filtering.
    const search = container.querySelector<HTMLInputElement>('input[type="search"]')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        search,
        'scada',
      )
      search.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(container.textContent).toContain('scada-client')
    expect(container.textContent).not.toContain('3.0.13')

    await renderFresh(createElement(HostSoftwareTable, { items: [] }))
    expect(container.textContent).toContain('No installed software packages were reported.')

    // Exercise manager filter, pagination (>50 items), package_id/purl/scope/install_date, and zero-match search.
    const manyPackages = Array.from({ length: 55 }, (_, i) => ({
      name: i === 0 ? 'alpha-pkg' : `pkg-${String(i).padStart(2, '0')}`,
      version: i === 0 ? '1.0.0' : undefined,
      vendor: i === 0 ? 'Vendor A' : undefined,
      package_id: i === 0 ? 'alpha-pkg-id' : undefined,
      purl: i === 0 ? 'pkg:deb/ubuntu/alpha-pkg@1.0.0' : undefined,
      manager: i % 2 === 0 ? 'dpkg' : 'rpm',
      scope: i === 0 ? 'system' : undefined,
      architecture: i === 0 ? 'amd64' : undefined,
      install_date: i === 0 ? '2026-01-10T00:00:00Z' : i === 1 ? 'not-a-date' : undefined,
    }))
    await renderFresh(createElement(HostSoftwareTable, { items: manyPackages }))
    expect(container.textContent).toContain('Page 1 of 2')
    expect(container.textContent).toContain('alpha-pkg-id')
    expect(container.textContent).toContain('pkg:deb/ubuntu/alpha-pkg@1.0.0')
    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Next')!
        .click()
    })
    expect(container.textContent).toContain('Page 2 of 2')
    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Previous')!
        .click()
    })
    expect(container.textContent).toContain('Page 1 of 2')
    const managerSelect = container.querySelector<HTMLSelectElement>('select')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set?.call(
        managerSelect,
        'rpm',
      )
      managerSelect.dispatchEvent(new Event('change', { bubbles: true }))
    })
    expect(container.textContent).toContain('filtered from 55')
    const searchMany = container.querySelector<HTMLInputElement>('input[type="search"]')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        searchMany,
        'definitely-not-installed',
      )
      searchMany.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(container.textContent).toContain('No installed software matches the current filter.')

    // Exercise self-report source, graphics, 0-byte capacity, disabled/object security entries, missing software, and overrides original_value.
    await renderFresh(
      createElement(HostInventory, {
        snapshot: {
          source: 'self-report',
          observedAt: '2026-12-12T10:00:00Z',
          inventory: {
            schema: 'micro-otter.inventory',
            schema_version: 1,
            agent: { id: '550e8400-e29b-41d4-a716-446655440001', version: '0.21.0' },
            identity: {},
            hardware: {
              cpu: { manufacturer: 'AMD', cores: 1, threads: 1 },
              memory_bytes: 0,
              memory_modules: [{}],
              motherboard: { manufacturer: 'Supermicro', model: 'X12', serial_number: 'MB-1' },
              bios: { manufacturer: 'AMI', version: '1.0', release_date: '2025-01-01' },
              storage: [{ model: 'Virtual Disk', capacity_bytes: 512 }],
              graphics: [{ manufacturer: 'Intel', model: 'UHD 630', memory_bytes: 1_073_741_824 }],
              tpm: { present: false, enabled: false, manufacturer: 'None' },
            },
            os: { install_date: '2025-01-01T00:00:00Z', last_boot_time: '2026-12-12T00:00:00Z' },
            network: {
              interfaces: [
                {
                  description: 'Virtual bridge',
                  virtual: true,
                  vlan_id: 100,
                },
              ],
            },
            security: {
              secure_boot: false,
              firewall: {
                enabled: false,
                profiles: ['Public', { name: 'Private', enabled: false }],
              },
              disk_encryption: {
                enabled: false,
                volumes: ['/dev/sda1', { path: '/dev/sda2', encrypted: false }],
              },
              security_software: [{}],
              os_updates: { last_checked: '2026-12-12T05:00:00Z' },
            },
            custom: { meta: { nested: true }, plain: 'ok' },
            overrides: {
              'identity.hostname': { source: 'file', original_value: { old: 'a' } },
              'identity.model': { source: 'command', original_value: 'old-model' },
            },
          },
        },
      }),
    )
    expect(container.textContent).toContain('Otter self-report')
    expect(container.textContent).toContain('UHD 630')
    expect(container.textContent).toContain('0 B')
    expect(container.textContent).toContain('Not present · Disabled')
    expect(container.textContent).toContain('The software collector was not included')
    expect(container.textContent).toContain('No details reported.')

    // Minimal snapshot exercises all omitted-section fallback branches.
    await renderFresh(
      createElement(HostInventory, {
        snapshot: {
          source: 'micro-otter',
          observedAt: '2026-12-12T10:00:00Z',
          inventory: {
            schema: 'micro-otter.inventory',
            schema_version: 1,
            agent: { id: '550e8400-e29b-41d4-a716-446655440002', version: '0.2.0' },
          },
        },
      }),
    )
    expect(container.textContent).toContain('Micro-Otter collection summary')
    expect(container.textContent).toContain('Not collected')
  })

  it('shows Micro-Otter capability status notice and manages Micro-Otter credentials in OtterCredentialsField', async () => {
    mocks.collectionSlug = 'otter-profiles'
    mocks.documentID = 'profile-micro-1'
    mocks.formFields = {
      scanner: { value: 'scanner-micro-1' },
      'configuration.microOtter': { value: true },
    }
    const noticeFetch = vi.fn().mockResolvedValueOnce({
      ok: true,
      json: async () => ({ id: 'scanner-micro-1', capabilities: ['scan-v2'] }),
    })
    vi.stubGlobal('fetch', noticeFetch)
    await render(createElement(OtterMicroOtterNotice))
    expect(container.textContent).toContain('has not advertised the micro-otter-v1 capability')

    const supportedFetch = vi.fn().mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        id: 'scanner-micro-2',
        capabilities: ['scan-v2', 'micro-otter-v1', 'self-report-v2'],
      }),
    })
    mocks.formFields = {
      scanner: { value: 'scanner-micro-2' },
      'configuration.microOtter': { value: true },
    }
    vi.stubGlobal('fetch', supportedFetch)
    await renderFresh(createElement(OtterMicroOtterNotice))
    expect(container.textContent).toContain('micro-otter-v1')
    expect(container.textContent).toContain('self-report-v2')

    // Cover object relationship scannerValue, scanner collectionSlug, empty scanner, and failed fetch.
    mocks.formFields = {
      scanner: { value: { value: 'scanner-obj' } },
      'configuration.microOtter': { value: false },
    }
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce({
        ok: true,
        json: async () => ({ id: 'scanner-obj', capabilities: ['scan-v2'] }),
      }),
    )
    await renderFresh(createElement(OtterMicroOtterNotice))
    expect(container.textContent).toContain('micro-otter-v1')

    mocks.collectionSlug = 'otter-scanners'
    mocks.documentID = 'scanner-direct'
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce({ ok: false }))
    await renderFresh(createElement(OtterMicroOtterNotice))
    vi.stubGlobal('fetch', vi.fn().mockRejectedValueOnce(new Error('offline')))
    await renderFresh(createElement(OtterMicroOtterNotice))
    mocks.collectionSlug = 'otter-profiles'
    mocks.documentID = 'profile-micro-1'
    mocks.formFields = { scanner: { value: '' } }
    await renderFresh(createElement(OtterMicroOtterNotice))
    expect(container.textContent).toBe('')

    const credFetch = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'rev-mo-1',
          entries: [
            {
              id: 'micro-otter:0',
              type: 'micro-otter',
              authMode: 'password',
              username: 'otter',
              passwordConfigured: 'true',
            },
          ],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'rev-mo-2',
          entries: [
            {
              id: 'micro-otter:0',
              type: 'micro-otter',
              authMode: 'password',
              username: 'otter',
              passwordConfigured: 'true',
            },
            {
              id: 'micro-otter:1',
              type: 'micro-otter',
              authMode: 'mtls_pq',
              clientCertConfigured: 'true',
            },
          ],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          credentialsConfigured: true,
          revision: 'rev-mo-3',
          entries: [
            {
              id: 'micro-otter:0',
              type: 'micro-otter',
              authMode: 'password',
              username: 'otter-2',
              passwordConfigured: 'true',
            },
            {
              id: 'micro-otter:1',
              type: 'micro-otter',
              authMode: 'mtls_pq',
              clientCertConfigured: 'true',
            },
          ],
        }),
      })
    vi.stubGlobal('fetch', credFetch)
    await renderFresh(createElement(OtterCredentialsField))
    expect(container.textContent).toContain('Micro-Otter (password)')
    expect(container.textContent).toContain('Password: Configured')

    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Add credentials')!
        .click()
    })
    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Add Micro-Otter credential')!
        .click()
    })
    const modeSelect = [...container.querySelectorAll<HTMLSelectElement>('select')].at(-1)!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set?.call(
        modeSelect,
        'mtls_pq',
      )
      modeSelect.dispatchEvent(new Event('change', { bubbles: true }))
    })
    const [certArea, keyArea] = [...container.querySelectorAll<HTMLTextAreaElement>('textarea')]
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set?.call(
        certArea,
        '-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----',
      )
      certArea.dispatchEvent(new Event('input', { bubbles: true }))
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set?.call(
        keyArea,
        '-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----',
      )
      keyArea.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Add credentials')!
        .click()
    })
    expect(credFetch).toHaveBeenLastCalledWith(
      '/api/otter/v1/profiles/profile-micro-1/credentials',
      expect.objectContaining({
        method: 'POST',
        body: expect.stringContaining('microOtterCredentials'),
      }),
    )
    expect(container.textContent).toContain('Client certificate and key: Configured')

    // Exercise replacing a password Micro-Otter credential and removing an editor row.
    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Replace Micro-Otter (password)')!
        .click()
    })
    const [userInput, passInput] = [...container.querySelectorAll<HTMLInputElement>('input')]
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        userInput,
        'otter-2',
      )
      userInput.dispatchEvent(new Event('input', { bubbles: true }))
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        passInput,
        'new-password-value',
      )
      passInput.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Replace credential')!
        .click()
    })
    expect(container.textContent).toContain('otter-2')

    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Add credentials')!
        .click()
    })
    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Add Micro-Otter credential')!
        .click()
    })
    await act(async () => {
      ;[...container.querySelectorAll('button')]
        .find((button) => button.textContent === 'Remove Micro-Otter credential')!
        .click()
    })
  })

  it('configures and clears the internal Micro-Otter password in OtterInternalMicroOtterPasswordField', async () => {
    mocks.collectionSlug = 'otter-scanners'
    mocks.documentID = undefined
    await renderFresh(createElement(OtterInternalMicroOtterPasswordField))
    expect(container.textContent).toContain(
      'Save this scanner before configuring an internal Micro-Otter password.',
    )

    mocks.documentID = 'scanner-pw-1'
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce({ ok: false }))
    await renderFresh(createElement(OtterInternalMicroOtterPasswordField))
    expect(container.textContent).toContain('Loading...')

    vi.stubGlobal('fetch', vi.fn().mockRejectedValueOnce(new Error('offline')))
    await renderFresh(createElement(OtterInternalMicroOtterPasswordField))
    expect(container.textContent).toContain('Loading...')

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ configured: false }) })
      .mockResolvedValueOnce({ ok: false, json: async () => ({ message: 'Too short' }) })
      .mockResolvedValueOnce({ ok: false, json: async () => ({ error: 'Rejected by policy' }) })
      .mockResolvedValueOnce({
        ok: false,
        json: async () => {
          throw new Error('bad json')
        },
      })
      .mockRejectedValueOnce(new Error('network down'))
      .mockResolvedValueOnce({ ok: true, json: async () => ({ configured: true }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ configured: false }) })
    vi.stubGlobal('fetch', fetchMock)

    await renderFresh(createElement(OtterInternalMicroOtterPasswordField))
    expect(container.textContent).toContain('Not configured')
    expect(
      [...container.querySelectorAll('button')].find((b) => b.textContent === 'Clear password'),
    ).toBeUndefined()

    const input = container.querySelector<HTMLInputElement>('#internal-micro-otter-password')!
    const saveButton = () =>
      [...container.querySelectorAll('button')].find((b) => b.textContent === 'Save password')!
    expect(saveButton().disabled).toBe(true)

    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(
        input,
        'super-secret-pass',
      )
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(saveButton().disabled).toBe(false)

    // 1. Server error with message
    await act(async () => {
      saveButton().click()
    })
    expect(container.textContent).toContain('Too short')

    // 2. Server error with error field
    await act(async () => {
      saveButton().click()
    })
    expect(container.textContent).toContain('Rejected by policy')

    // 3. Server error with unparseable body (fallback message)
    await act(async () => {
      saveButton().click()
    })
    expect(container.textContent).toContain('Could not update internal Micro-Otter password.')

    // 4. Network error
    await act(async () => {
      saveButton().click()
    })
    expect(container.textContent).toContain(
      'Network error while saving internal Micro-Otter password.',
    )

    // 5. Successful save
    await act(async () => {
      saveButton().click()
    })
    expect(container.textContent).toContain('Configured')
    expect(container.textContent).toContain('Internal Micro-Otter password encrypted and saved.')
    expect(input.value).toBe('')

    // 6. Clear password
    const clearButton = [...container.querySelectorAll('button')].find(
      (b) => b.textContent === 'Clear password',
    )!
    await act(async () => {
      clearButton.click()
    })
    expect(container.textContent).toContain('Not configured')
    expect(container.textContent).toContain('Internal Micro-Otter password cleared.')
  })

  it('manages scanner-generated mTLS client certificates in OtterMicroOtterClientCertField', async () => {
    mocks.collectionSlug = 'otter-scanners'
    mocks.documentID = undefined
    await renderFresh(createElement(OtterMicroOtterClientCertField))
    expect(container.textContent).toContain(
      'Save and enroll this scanner before generating Micro-Otter mTLS client certificates.',
    )

    mocks.documentID = 'scanner-cert-1'
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce({ ok: false }))
    await renderFresh(createElement(OtterMicroOtterClientCertField))
    expect(container.textContent).toContain('Not initialized')
    expect(container.textContent).toContain('has not advertised the micro-otter-client-cert-v1')

    vi.stubGlobal('fetch', vi.fn().mockRejectedValueOnce(new Error('offline')))
    await renderFresh(createElement(OtterMicroOtterClientCertField))
    expect(container.textContent).toContain('Not initialized')

    // Non-array capabilities + error status
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          capabilities: null,
          microOtterClientCert: {
            caCertPem: null,
            caFingerprint: null,
            clientCertPem: null,
            clientFingerprint: null,
            error: 'Keystore full',
            expiresAt: null,
            pending: false,
            status: 'error',
          },
        }),
      }),
    )
    await renderFresh(createElement(OtterMicroOtterClientCertField))
    expect(container.textContent).toContain('Error')
    expect(container.textContent).toContain('Keystore full')

    // Full lifecycle with polling, copy, download, regenerate, and errors
    const pendingCert = {
      caCertPem: null,
      caFingerprint: null,
      clientCertPem: null,
      clientFingerprint: null,
      error: null,
      expiresAt: null,
      pending: true,
      status: 'pending' as const,
    }
    const readyCert = {
      caCertPem: '-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----',
      caFingerprint: 'AA:BB:CC',
      clientCertPem: '-----BEGIN CERTIFICATE-----\nCLIENT\n-----END CERTIFICATE-----',
      clientFingerprint: 'DD:EE:FF',
      error: null,
      expiresAt: '2027-01-01T00:00:00Z',
      pending: false,
      status: 'ready' as const,
    }

    const intervalCallbacks: Array<() => void> = []
    const setIntervalSpy = vi.spyOn(window, 'setInterval').mockImplementation(((
      cb: TimerHandler,
    ) => {
      if (typeof cb === 'function') intervalCallbacks.push(cb as () => void)
      return 42
    }) as unknown as typeof window.setInterval)
    const clearIntervalSpy = vi.spyOn(window, 'clearInterval').mockImplementation(() => {})

    const fetchMock = vi
      .fn()
      // Initial load: supported, uninitialized
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          capabilities: ['micro-otter-client-cert-v1'],
          microOtterClientCert: { ...pendingCert, pending: false, status: 'uninitialized' },
        }),
      })
      // POST ensure -> error with message
      .mockResolvedValueOnce({ ok: false, json: async () => ({ message: 'Scanner busy' }) })
      // POST ensure -> error with error field
      .mockResolvedValueOnce({ ok: false, json: async () => ({ error: 'Forbidden' }) })
      // POST ensure -> unparseable error fallback
      .mockResolvedValueOnce({
        ok: false,
        json: async () => {
          throw new Error('bad json')
        },
      })
      // POST ensure -> network error
      .mockRejectedValueOnce(new Error('network error'))
      // POST ensure -> success pending
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ microOtterClientCert: pendingCert }),
      })
      // Poll 1 -> network error (ignored)
      .mockRejectedValueOnce(new Error('poll fail'))
      // Poll 2 -> !res.ok (ignored)
      .mockResolvedValueOnce({ ok: false })
      // Poll 3 -> ready
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          capabilities: ['micro-otter-client-cert-v1'],
          microOtterClientCert: readyCert,
        }),
      })
      // POST regenerate -> success pending
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ microOtterClientCert: pendingCert }),
      })
    vi.stubGlobal('fetch', fetchMock)

    const writeText = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('clipboard denied'))
      .mockResolvedValueOnce(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    const createObjectURL = vi.fn(() => 'blob:mock-ca')
    const revokeObjectURL = vi.fn()
    vi.stubGlobal('URL', { ...URL, createObjectURL, revokeObjectURL })
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})

    try {
      await renderFresh(createElement(OtterMicroOtterClientCertField))
      expect(container.textContent).toContain('Generate client certificates')

      const genButton = () =>
        [...container.querySelectorAll('button')].find((b) =>
          b.textContent?.includes('client certificates'),
        )!

      await act(async () => {
        genButton().click()
      })
      expect(container.textContent).toContain('Scanner busy')

      await act(async () => {
        genButton().click()
      })
      expect(container.textContent).toContain('Forbidden')

      await act(async () => {
        genButton().click()
      })
      expect(container.textContent).toContain('Could not request scanner certificate generation.')

      await act(async () => {
        genButton().click()
      })
      expect(container.textContent).toContain(
        'Network error while requesting scanner certificate generation.',
      )

      await act(async () => {
        genButton().click()
      })
      expect(container.textContent).toContain('Pending scanner generation...')
      expect(container.textContent).toContain('Certificate initialization requested.')
      expect(intervalCallbacks.length).toBeGreaterThan(0)

      // Exercise polling: rejection, !ok, then ready
      const poll = intervalCallbacks.at(-1)!
      await act(async () => {
        poll()
        await new Promise((resolve) => setTimeout(resolve, 0))
      })
      await act(async () => {
        poll()
        await new Promise((resolve) => setTimeout(resolve, 0))
      })
      await act(async () => {
        poll()
        await new Promise((resolve) => setTimeout(resolve, 0))
      })

      expect(container.textContent).toContain('Ready')
      expect(container.textContent).toContain('Regenerate client certificates')
      expect(container.textContent).toContain('AA:BB:CC')
      expect(container.textContent).toContain('DD:EE:FF')
      expect(container.textContent).toContain('2027-01-01T00:00:00Z')

      // Copy Client CA (success), Copy Client Cert (failure then success)
      await act(async () => {
        ;[...container.querySelectorAll('button')]
          .find((b) => b.textContent === 'Copy Client CA (PEM)')!
          .click()
      })
      expect(container.textContent).toContain('Client CA PEM copied to clipboard.')

      await act(async () => {
        ;[...container.querySelectorAll('button')]
          .find((b) => b.textContent === 'Copy Client Cert (PEM)')!
          .click()
      })
      expect(container.textContent).toContain('Could not copy Client certificate PEM to clipboard.')

      await act(async () => {
        ;[...container.querySelectorAll('button')]
          .find((b) => b.textContent === 'Copy Client Cert (PEM)')!
          .click()
      })
      expect(container.textContent).toContain('Client certificate PEM copied to clipboard.')

      // Download Client CA (.pem)
      await act(async () => {
        ;[...container.querySelectorAll('button')]
          .find((b) => b.textContent === 'Download Client CA (.pem)')!
          .click()
      })
      expect(createObjectURL).toHaveBeenCalledTimes(1)
      expect(clickSpy).toHaveBeenCalledTimes(1)
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:mock-ca')

      // Trigger regenerate
      await act(async () => {
        genButton().click()
      })
      expect(container.textContent).toContain('Regeneration requested.')
    } finally {
      setIntervalSpy.mockRestore()
      clearIntervalSpy.mockRestore()
      clickSpy.mockRestore()
    }
  })

  it('handles mtls_pq scanner-managed client certificate actions in OtterMicroOtterNotice', async () => {
    mocks.collectionSlug = 'otter-profiles'
    mocks.documentID = 'profile-mtls-1'
    mocks.formFields = {
      scanner: { value: 'scanner-mtls-1' },
      'configuration.microOtter': { value: true },
      'configuration.microOtterAuthMode': { value: 'mtls_pq' },
    }

    const pendingCert = {
      caCertPem: null,
      caFingerprint: null,
      clientCertPem: null,
      clientFingerprint: null,
      error: null,
      expiresAt: null,
      pending: true,
      status: 'pending' as const,
    }
    const readyCert = {
      caCertPem: '-----BEGIN CERTIFICATE-----\nCA-PEM\n-----END CERTIFICATE-----',
      caFingerprint: '11:22',
      clientCertPem: null,
      clientFingerprint: null,
      error: null,
      expiresAt: null,
      pending: false,
      status: 'ready' as const,
    }

    const intervalCallbacks: Array<() => void> = []
    const setIntervalSpy = vi.spyOn(window, 'setInterval').mockImplementation(((
      cb: TimerHandler,
    ) => {
      if (typeof cb === 'function') intervalCallbacks.push(cb as () => void)
      return 77
    }) as unknown as typeof window.setInterval)
    const clearIntervalSpy = vi.spyOn(window, 'clearInterval').mockImplementation(() => {})

    const fetchMock = vi
      .fn()
      // Initial load: uninitialized
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          id: 'scanner-mtls-1',
          capabilities: ['micro-otter-v1', 'micro-otter-client-cert-v1'],
          microOtterClientCert: { ...pendingCert, pending: false, status: 'uninitialized' },
        }),
      })
      // POST ensure -> error with message
      .mockResolvedValueOnce({ ok: false, json: async () => ({ message: 'Not allowed' }) })
      // POST ensure -> error with error
      .mockResolvedValueOnce({ ok: false, json: async () => ({ error: 'Denied' }) })
      // POST ensure -> fallback error
      .mockResolvedValueOnce({
        ok: false,
        json: async () => {
          throw new Error('bad json')
        },
      })
      // POST ensure -> network error
      .mockRejectedValueOnce(new Error('offline'))
      // POST ensure -> pending
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ microOtterClientCert: pendingCert }),
      })
      // Poll 1 -> network error
      .mockRejectedValueOnce(new Error('poll fail'))
      // Poll 2 -> !ok
      .mockResolvedValueOnce({ ok: false })
      // Poll 3 -> ready
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          id: 'scanner-mtls-1',
          capabilities: ['micro-otter-v1', 'micro-otter-client-cert-v1'],
          microOtterClientCert: readyCert,
        }),
      })
    vi.stubGlobal('fetch', fetchMock)

    const writeText = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('clipboard failed'))
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })

    try {
      await renderFresh(createElement(OtterMicroOtterNotice))
      expect(container.textContent).toContain('micro-otter-client-cert-v1')
      expect(container.textContent).toContain('Not initialized')

      const genBtn = () =>
        [...container.querySelectorAll('button')].find(
          (b) => b.textContent === 'Generate certificates on scanner',
        )!

      await act(async () => {
        genBtn().click()
      })
      expect(container.textContent).toContain('Not allowed')

      await act(async () => {
        genBtn().click()
      })
      expect(container.textContent).toContain('Denied')

      await act(async () => {
        genBtn().click()
      })
      expect(container.textContent).toContain('Could not request scanner certificate generation.')

      await act(async () => {
        genBtn().click()
      })
      expect(container.textContent).toContain(
        'Network error while requesting scanner certificate generation.',
      )

      await act(async () => {
        genBtn().click()
      })
      expect(container.textContent).toContain('Pending generation on next poll...')
      expect(container.textContent).toContain(
        'Scanner will generate its ML-DSA-65 client certificates on the next poll.',
      )

      const poll = intervalCallbacks.at(-1)!
      await act(async () => {
        poll()
        await new Promise((resolve) => setTimeout(resolve, 0))
      })
      await act(async () => {
        poll()
        await new Promise((resolve) => setTimeout(resolve, 0))
      })
      await act(async () => {
        poll()
        await new Promise((resolve) => setTimeout(resolve, 0))
      })

      expect(container.textContent).toContain('Ready')
      await act(async () => {
        ;[...container.querySelectorAll('button')]
          .find((b) => b.textContent === 'Copy Scanner Client CA (PEM)')!
          .click()
      })
      expect(container.textContent).toContain('Scanner Client CA (PEM) copied to clipboard.')

      await act(async () => {
        ;[...container.querySelectorAll('button')]
          .find((b) => b.textContent === 'Copy Scanner Client CA (PEM)')!
          .click()
      })
      expect(container.textContent).toContain('Could not copy Client CA (PEM) to clipboard.')

      // Also cover error status display
      vi.stubGlobal(
        'fetch',
        vi.fn().mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            id: 'scanner-mtls-1',
            capabilities: ['micro-otter-v1', 'micro-otter-client-cert-v1'],
            microOtterClientCert: { ...pendingCert, pending: false, status: 'error' },
          }),
        }),
      )
      await renderFresh(createElement(OtterMicroOtterNotice))
      expect(container.textContent).toContain('Error')
    } finally {
      setIntervalSpy.mockRestore()
      clearIntervalSpy.mockRestore()
    }
  })
})

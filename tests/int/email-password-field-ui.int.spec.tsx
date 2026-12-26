// @vitest-environment jsdom

import { act, createElement, type ReactNode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  api: '/api',
}))

vi.mock('@payloadcms/ui', () => ({
  Banner: ({ children, type }: { children: ReactNode; type?: string }) => (
    <div data-banner-type={type}>{children}</div>
  ),
  Button: ({ children, ...props }: { children: ReactNode; [key: string]: unknown }) => {
    delete props.buttonStyle
    delete props.size
    return <button {...props}>{children}</button>
  },
  useConfig: () => ({ config: { routes: { api: mocks.api } } }),
}))

import DefaultEmailPasswordField, {
  EmailPasswordField,
} from '../../src/components/EmailPasswordField'

let container: HTMLDivElement
let root: Root

const jsonResponse = (body: unknown, ok = true, status = ok ? 200 : 500) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })

const flush = async () => {
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
  })
}

const render = async (element: ReactNode) => {
  await act(async () => {
    root.render(element)
  })
  await flush()
}

const setInputValue = async (input: HTMLInputElement, value: string) => {
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

const findButton = (label: string) =>
  [...container.querySelectorAll('button')].find((button) => button.textContent === label)

beforeEach(() => {
  ;(
    globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
  ).IS_REACT_ACT_ENVIRONMENT = true
  vi.clearAllMocks()
  mocks.api = '/api'
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
})

afterEach(async () => {
  await act(async () => root.unmount())
  document.body.replaceChildren()
  vi.unstubAllGlobals()
})

describe('EmailPasswordField', () => {
  it('exports both named and default component', () => {
    expect(DefaultEmailPasswordField).toBe(EmailPasswordField)
  })

  it('loads unconfigured status, saves password, clears input, and clears stored password', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ configured: false }))
      .mockResolvedValueOnce(jsonResponse({ configured: true }))
      .mockResolvedValueOnce(jsonResponse({ configured: false }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(EmailPasswordField, {} as never))

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/globals/application-settings/email-credentials',
      expect.objectContaining({ cache: 'no-store', credentials: 'same-origin' }),
    )
    expect(container.textContent).toContain('Not configured')
    expect(findButton('Clear password')).toBeUndefined()

    const input = container.querySelector<HTMLInputElement>('#application-settings-smtp-password')!
    expect(input.type).toBe('password')
    expect(input.autocomplete).toBe('new-password')
    expect(findButton('Save password')?.disabled).toBe(true)

    await setInputValue(input, '   ')
    expect(findButton('Save password')?.disabled).toBe(true)

    await setInputValue(input, 's3cr3t-smtp-pass')
    expect(findButton('Save password')?.disabled).toBe(false)

    await act(async () => {
      findButton('Save password')!.click()
    })
    await flush()

    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      '/api/globals/application-settings/email-credentials',
      expect.objectContaining({
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: 's3cr3t-smtp-pass' }),
      }),
    )
    expect(input.value).toBe('')
    expect(container.textContent).toContain('Configured')
    expect(container.querySelector('[data-banner-type="success"]')?.textContent).toBe(
      'SMTP password encrypted and saved.',
    )

    const clearBtn = findButton('Clear password')!
    expect(clearBtn).toBeDefined()
    await act(async () => {
      clearBtn.click()
    })
    await flush()

    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      '/api/globals/application-settings/email-credentials',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({ clear: true }),
      }),
    )
    expect(container.textContent).toContain('Not configured')
    expect(container.querySelector('[data-banner-type="success"]')?.textContent).toBe(
      'SMTP password cleared.',
    )
    expect(findButton('Clear password')).toBeUndefined()
  })

  it('displays error banner when initial status load fails (HTTP or network)', async () => {
    mocks.api = ''
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ message: 'Forbidden' }, false, 403))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(EmailPasswordField, {} as never))

    expect(container.textContent).toContain('Unavailable')
    expect(container.querySelector('[data-banner-type="error"]')?.textContent).toBe('Forbidden')

    // Network failure on fresh mount
    await act(async () => root.unmount())
    root = createRoot(container)
    fetchMock.mockRejectedValueOnce(new Error('offline'))

    await render(createElement(EmailPasswordField, {} as never))
    expect(container.textContent).toContain('Unavailable')
    expect(container.querySelector('[data-banner-type="error"]')?.textContent).toBe(
      'Could not load SMTP password status.',
    )
  })

  it('shows errors when saving password fails (HTTP and network)', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ configured: false }))
      .mockResolvedValueOnce(
        jsonResponse({ errors: [{ message: 'Encryption key missing.' }] }, false, 400),
      )
      .mockRejectedValueOnce(new Error('network'))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(EmailPasswordField, {} as never))
    const input = container.querySelector<HTMLInputElement>('#application-settings-smtp-password')!
    await setInputValue(input, 'secret')

    await act(async () => {
      findButton('Save password')!.click()
    })
    await flush()
    expect(container.querySelector('[data-banner-type="error"]')?.textContent).toBe(
      'Encryption key missing.',
    )

    await act(async () => {
      findButton('Save password')!.click()
    })
    await flush()
    expect(container.querySelector('[data-banner-type="error"]')?.textContent).toBe(
      'Network error while saving SMTP password.',
    )
  })

  it('sends test email and reports success (with and without recipient) and errors', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ configured: true }))
      .mockResolvedValueOnce(jsonResponse({ sent: true, to: 'admin@example.test' }))
      .mockResolvedValueOnce(jsonResponse({ sent: true }))
      .mockResolvedValueOnce(jsonResponse({ sent: false, error: 'SMTP connection refused.' }))
      .mockResolvedValueOnce(jsonResponse({}, false, 500))
      .mockRejectedValueOnce(new Error('timeout'))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(EmailPasswordField, {} as never))

    await act(async () => {
      findButton('Send test email')!.click()
    })
    await flush()
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      '/api/events/test-email',
      expect.objectContaining({
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    expect(container.querySelector('[data-banner-type="success"]')?.textContent).toBe(
      'Test email sent to admin@example.test.',
    )

    await act(async () => {
      findButton('Send test email')!.click()
    })
    await flush()
    expect(container.querySelector('[data-banner-type="success"]')?.textContent).toBe(
      'Test email sent.',
    )

    await act(async () => {
      findButton('Send test email')!.click()
    })
    await flush()
    expect(container.querySelector('[data-banner-type="error"]')?.textContent).toBe(
      'SMTP connection refused.',
    )

    await act(async () => {
      findButton('Send test email')!.click()
    })
    await flush()
    expect(container.querySelector('[data-banner-type="error"]')?.textContent).toBe(
      'Could not send test email.',
    )

    await act(async () => {
      findButton('Send test email')!.click()
    })
    await flush()
    expect(container.querySelector('[data-banner-type="error"]')?.textContent).toBe(
      'Network error while sending test email.',
    )
  })

  it('disables all controls when readOnly is true', async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse({ configured: true }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(EmailPasswordField, { readOnly: true } as never))

    const input = container.querySelector<HTMLInputElement>('#application-settings-smtp-password')!
    expect(input.disabled).toBe(true)
    expect(findButton('Save password')?.disabled).toBe(true)
    expect(findButton('Clear password')?.disabled).toBe(true)
    expect(findButton('Send test email')?.disabled).toBe(true)
  })

  it('handles non-JSON errors and ignores aborted initial requests after unmount', async () => {
    let resolveAborted!: (value: Response) => void
    let rejectAborted!: (reason: unknown) => void
    const pendingResolve = new Promise<Response>((resolve) => {
      resolveAborted = resolve
    })
    const pendingReject = new Promise<Response>((_, reject) => {
      rejectAborted = reject
    })

    const fetchMock = vi
      .fn()
      .mockReturnValueOnce(pendingResolve)
      .mockReturnValueOnce(pendingReject)
      .mockResolvedValueOnce(new Response('Bad Gateway', { status: 502 }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(EmailPasswordField, {} as never))
    await act(async () => root.unmount())
    resolveAborted(jsonResponse({ configured: true }))
    await flush()

    root = createRoot(container)
    await render(createElement(EmailPasswordField, {} as never))
    await act(async () => root.unmount())
    rejectAborted(new Error('aborted'))
    await flush()

    root = createRoot(container)
    await render(createElement(EmailPasswordField, {} as never))
    expect(container.querySelector('[data-banner-type="error"]')?.textContent).toBe(
      'Could not load SMTP password status.',
    )
  })
})

// @vitest-environment jsdom

import { act, createElement, type ReactNode } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  user: { id: 'user-1', email: 'operator@example.test' } as { id: string; email: string } | null,
  api: '/api',
}))

vi.mock('@payloadcms/ui', () => ({
  Button: ({ children, ...props }: { children: ReactNode; [key: string]: unknown }) => {
    delete props.buttonStyle
    delete props.size
    return <button {...props}>{children}</button>
  },
  Link: ({
    children,
    href,
    ...props
  }: {
    children: ReactNode
    href: string
    [key: string]: unknown
  }) => {
    delete props.prefetch
    return (
      <a href={href} {...props}>
        {children}
      </a>
    )
  },
  useAuth: () => ({ user: mocks.user }),
  useConfig: () => ({ config: { routes: { admin: '/admin', api: mocks.api } } }),
}))

import NotificationBell, {
  isSafeInternalLink,
  NotificationBell as NamedNotificationBell,
  type NotificationEvent,
} from '../../src/components/NotificationBell'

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

const sampleEvents: NotificationEvent[] = [
  {
    id: 'evt-1',
    eventKey: 'import.failed',
    category: 'imports',
    severity: 'critical',
    title: 'Import failed on Plant A',
    message: 'Check the PRONETA file format.',
    link: '/admin/collections/asset-imports/imp-1',
    createdAt: '2026-12-20T10:00:00.000Z',
  },
  {
    id: 'evt-2',
    category: 'vulnerabilities',
    severity: 'warning',
    title: 'New high-severity advisory',
    message: 'Two assets matched CVE-2026-0001.',
    link: 'https://evil.example/phish',
    createdAt: '2026-12-21T12:00:00.000Z',
  },
  {
    id: 'evt-3',
    category: 'system',
    severity: 'info',
    title: 'Catalog refreshed',
    message: '',
    link: '//evil.example/protocol-relative',
    createdAt: '2026-12-19T08:00:00.000Z',
  },
]

beforeEach(() => {
  ;(
    globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }
  ).IS_REACT_ACT_ENVIRONMENT = true
  vi.clearAllMocks()
  mocks.user = { id: 'user-1', email: 'operator@example.test' }
  mocks.api = '/api'
  Object.defineProperty(document, 'hidden', { configurable: true, value: false })
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' })
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
})

afterEach(async () => {
  await act(async () => root.unmount())
  document.body.replaceChildren()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('NotificationBell', () => {
  it('exports default and named components and validates internal links', () => {
    expect(NotificationBell).toBe(NamedNotificationBell)
    expect(isSafeInternalLink('/admin/collections/assets/1')).toBe(true)
    expect(isSafeInternalLink('//evil.example/x')).toBe(false)
    expect(isSafeInternalLink('/\\evil.example/x')).toBe(false)
    expect(isSafeInternalLink('/admin\r\n/evil')).toBe(false)
    expect(isSafeInternalLink('/admin\u0000/evil')).toBe(false)
    expect(isSafeInternalLink('https://evil.example/x')).toBe(false)
    expect(isSafeInternalLink('javascript:alert(1)')).toBe(false)
    expect(isSafeInternalLink(null)).toBe(false)
    expect(isSafeInternalLink(undefined)).toBe(false)
  })

  it('renders nothing and does not fetch when unauthenticated', async () => {
    mocks.user = null
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))

    expect(container.innerHTML).toBe('')
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('renders empty state when there are no unread notifications and uses /api fallback', async () => {
    mocks.api = ''
    const fetchMock = vi
      .fn()
      .mockImplementation(async () => jsonResponse({ unreadCount: 0, events: [] }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/events/inbox?limit=25',
      expect.objectContaining({ cache: 'no-store', credentials: 'same-origin' }),
    )
    const trigger = container.querySelector<HTMLButtonElement>('.notification-bell__trigger')!
    expect(trigger.getAttribute('aria-label')).toBe('Notifications')
    expect(trigger.getAttribute('aria-expanded')).toBe('false')
    expect(container.querySelector('.notification-bell__badge')).toBeNull()

    await act(async () => {
      trigger.click()
    })
    await flush()

    expect(trigger.getAttribute('aria-expanded')).toBe('true')
    const dialog = container.querySelector('[role="dialog"]')!
    expect(dialog.getAttribute('aria-label')).toBe('Notifications')
    expect(dialog.textContent).toContain('No unacknowledged notifications.')
    expect(dialog.textContent).not.toContain('Acknowledge all')
  })

  it('caps badge display at 99+ and renders truncation notice, safe links, and severities', async () => {
    const fetchMock = vi
      .fn()
      .mockImplementation(async () => jsonResponse({ unreadCount: 140, events: sampleEvents }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))

    const trigger = container.querySelector<HTMLButtonElement>('.notification-bell__trigger')!
    expect(trigger.getAttribute('aria-label')).toBe('Notifications (140 unread)')
    expect(container.querySelector('.notification-bell__badge')?.textContent).toBe('99+')

    await act(async () => {
      trigger.click()
    })
    await flush()

    const items = container.querySelectorAll('.notification-bell__item')
    expect(items).toHaveLength(3)
    expect(items[0].textContent).toContain('Critical')
    expect(items[0].querySelector('a')?.getAttribute('href')).toBe(
      '/admin/collections/asset-imports/imp-1',
    )
    expect(items[1].textContent).toContain('Warning')
    expect(items[1].querySelector('a')).toBeNull()
    expect(items[1].textContent).toContain('New high-severity advisory')
    expect(items[2].textContent).toContain('Info')
    expect(items[2].querySelector('a')).toBeNull()
    expect(container.textContent).toContain('Showing latest 3 of 140 unread notifications.')

    // Clicking a safe internal link closes the popover
    await act(async () => {
      items[0].querySelector<HTMLAnchorElement>('a')!.click()
    })
    expect(container.querySelector('[role="dialog"]')).toBeNull()
  })

  it('acknowledges a single notification, updates count, and reloads when list empties with more unread', async () => {
    let resolveAck!: (response: Response) => void
    const pendingAck = new Promise<Response>((resolve) => {
      resolveAck = resolve
    })

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ unreadCount: 2, events: [sampleEvents[0]] }))
      .mockResolvedValueOnce(jsonResponse({ unreadCount: 2, events: [sampleEvents[0]] }))
      .mockReturnValueOnce(pendingAck)
      .mockResolvedValueOnce(jsonResponse({ unreadCount: 1, events: [sampleEvents[1]] }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))
    const trigger = container.querySelector<HTMLButtonElement>('.notification-bell__trigger')!

    await act(async () => {
      trigger.click()
    })
    await flush()

    const confirmBtn = container.querySelector<HTMLButtonElement>(
      'button[aria-label="Acknowledge notification: Import failed on Plant A"]',
    )!
    await act(async () => {
      confirmBtn.click()
    })
    expect(confirmBtn.textContent).toBe('Confirming…')
    expect(confirmBtn.disabled).toBe(true)

    await act(async () => {
      resolveAck(jsonResponse({ acknowledged: true, id: 'evt-1', unreadCount: 1 }))
    })
    await flush()

    expect(fetchMock).toHaveBeenCalledWith(
      '/api/events/evt-1/acknowledge',
      expect.objectContaining({
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    expect(container.querySelector('.notification-bell__badge')?.textContent).toBe('1')
    expect(container.querySelector('[role="status"]')?.textContent).toContain(
      'Acknowledged notification: Import failed on Plant A.',
    )
    expect(container.textContent).toContain('New high-severity advisory')
  })

  it('handles single acknowledge HTTP errors and network failures without dropping the item', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ unreadCount: 1, events: [sampleEvents[0]] }))
      .mockResolvedValueOnce(jsonResponse({ unreadCount: 1, events: [sampleEvents[0]] }))
      .mockResolvedValueOnce(
        jsonResponse({ errors: [{ message: 'Permission denied.' }] }, false, 403),
      )
      .mockRejectedValueOnce(new Error('offline'))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))
    await act(async () => {
      container.querySelector<HTMLButtonElement>('.notification-bell__trigger')!.click()
    })
    await flush()

    const confirmBtn = container.querySelector<HTMLButtonElement>(
      'button[aria-label="Acknowledge notification: Import failed on Plant A"]',
    )!
    await act(async () => {
      confirmBtn.click()
    })
    await flush()

    expect(container.querySelector('[role="alert"]')?.textContent).toBe('Permission denied.')
    expect(container.querySelectorAll('.notification-bell__item')).toHaveLength(1)

    await act(async () => {
      confirmBtn.click()
    })
    await flush()

    expect(container.querySelector('[role="alert"]')?.textContent).toBe(
      'Could not acknowledge notification.',
    )
    expect(container.querySelectorAll('.notification-bell__item')).toHaveLength(1)
  })

  it('acknowledges all displayed events using newest createdAt as before and handles remaining unread or errors', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ unreadCount: 3, events: sampleEvents }))
      .mockResolvedValueOnce(jsonResponse({ unreadCount: 3, events: sampleEvents }))
      .mockResolvedValueOnce(jsonResponse({ message: 'Conflict' }, false, 409))
      .mockRejectedValueOnce(new Error('network'))
      .mockResolvedValueOnce(jsonResponse({ acknowledgedCount: 3, unreadCount: 1 }))
      .mockResolvedValueOnce(
        jsonResponse({
          unreadCount: 1,
          events: [
            {
              id: 'evt-4',
              category: 'system',
              severity: 'info',
              title: 'Newer event arrived',
              message: 'Just created.',
              createdAt: '2026-12-22T00:00:00.000Z',
            },
          ],
        }),
      )
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))
    await act(async () => {
      container.querySelector<HTMLButtonElement>('.notification-bell__trigger')!.click()
    })
    await flush()

    const ackAllButton = () =>
      [...container.querySelectorAll('button')].find((b) => b.textContent === 'Acknowledge all')!

    // HTTP error
    await act(async () => {
      ackAllButton().click()
    })
    await flush()
    expect(container.querySelector('[role="alert"]')?.textContent).toBe('Conflict')

    // Network error
    await act(async () => {
      ackAllButton().click()
    })
    await flush()
    expect(container.querySelector('[role="alert"]')?.textContent).toBe(
      'Could not acknowledge notifications.',
    )

    // Success with remaining unread triggers reload
    await act(async () => {
      ackAllButton().click()
    })
    await flush()

    const ackAllCall = fetchMock.mock.calls.find(([url]) => url === '/api/events/acknowledge-all')!
    expect(JSON.parse(ackAllCall[1].body as string)).toEqual({
      before: '2026-12-21T12:00:00.000Z',
    })
    expect(container.querySelector('[role="status"]')?.textContent).toContain(
      'All displayed notifications acknowledged.',
    )
    expect(container.textContent).toContain('Newer event arrived')
  })

  it('shows load error state and recovers on Retry', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ message: 'Server unavailable' }, false, 503))
      .mockRejectedValueOnce(new Error('still down'))
      .mockResolvedValueOnce(jsonResponse({ unreadCount: 1, events: [sampleEvents[0]] }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))
    await act(async () => {
      container.querySelector<HTMLButtonElement>('.notification-bell__trigger')!.click()
    })
    await flush()

    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Could not load notifications.',
    )

    const retryBtn = [...container.querySelectorAll('button')].find(
      (b) => b.textContent === 'Retry',
    )!
    await act(async () => {
      retryBtn.click()
    })
    await flush()

    expect(container.querySelector('[role="alert"]')).toBeNull()
    expect(container.textContent).toContain('Import failed on Plant A')
  })

  it('closes on Escape returning focus to trigger and closes on outside pointerdown only', async () => {
    const fetchMock = vi
      .fn()
      .mockImplementation(async () => jsonResponse({ unreadCount: 1, events: [sampleEvents[0]] }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))
    const trigger = container.querySelector<HTMLButtonElement>('.notification-bell__trigger')!

    await act(async () => {
      trigger.click()
    })
    await flush()

    const panel = container.querySelector<HTMLDivElement>('#notification-bell-panel')!
    expect(document.activeElement).toBe(panel)

    // Pointerdown inside panel keeps it open
    await act(async () => {
      panel.dispatchEvent(new Event('pointerdown', { bubbles: true }))
    })
    expect(container.querySelector('#notification-bell-panel')).not.toBeNull()

    // Escape closes and returns focus to trigger
    await act(async () => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    })
    expect(container.querySelector('#notification-bell-panel')).toBeNull()
    expect(document.activeElement).toBe(trigger)

    // Reopen and click outside to close
    await act(async () => {
      trigger.click()
    })
    await flush()
    expect(container.querySelector('#notification-bell-panel')).not.toBeNull()

    await act(async () => {
      document.body.dispatchEvent(new Event('pointerdown', { bubbles: true }))
    })
    expect(container.querySelector('#notification-bell-panel')).toBeNull()
  })

  it('polls every 30s, refreshes on focus and visibilitychange, and pauses while hidden', async () => {
    vi.useFakeTimers()
    const fetchMock = vi
      .fn()
      .mockImplementation(async () => jsonResponse({ unreadCount: 0, events: [] }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))
    expect(fetchMock).toHaveBeenCalledTimes(1)

    // Visible poll after 30s
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000)
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)

    // Window focus refreshes
    await act(async () => {
      window.dispatchEvent(new Event('focus'))
      await Promise.resolve()
    })
    expect(fetchMock).toHaveBeenCalledTimes(3)

    // Hidden tab pauses polling and visibilitychange
    Object.defineProperty(document, 'hidden', { configurable: true, value: true })
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' })
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000)
      document.dispatchEvent(new Event('visibilitychange'))
      await Promise.resolve()
    })
    expect(fetchMock).toHaveBeenCalledTimes(3)

    // Returning to visible triggers refresh
    Object.defineProperty(document, 'hidden', { configurable: true, value: false })
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' })
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'))
      await Promise.resolve()
    })
    expect(fetchMock).toHaveBeenCalledTimes(4)
  })

  it('handles non-JSON errors, omitted unreadCount fallbacks, and aborted fetches on unmount', async () => {
    let resolveAborted!: (value: Response) => void
    let rejectAborted!: (reason: unknown) => void
    const pendingResolve = new Promise<Response>((resolve) => {
      resolveAborted = resolve
    })
    const pendingReject = new Promise<Response>((_, reject) => {
      rejectAborted = reject
    })

    // Unmount before fetch resolves
    const abortFetch = vi.fn().mockReturnValueOnce(pendingResolve)
    vi.stubGlobal('fetch', abortFetch)
    await render(createElement(NotificationBell))
    await act(async () => root.unmount())
    resolveAborted(jsonResponse({ unreadCount: 5, events: sampleEvents }))
    await flush()

    // Unmount before fetch rejects
    root = createRoot(container)
    abortFetch.mockReturnValueOnce(pendingReject)
    await render(createElement(NotificationBell))
    await act(async () => root.unmount())
    rejectAborted(new Error('aborted'))
    await flush()

    // Non-JSON response + omitted unreadCount + invalid createdAt fallback + acknowledge-all without unreadCount
    root = createRoot(container)
    const oddEvent = {
      id: 'evt-odd',
      category: 'system',
      severity: 'info' as const,
      title: 'Odd timestamp',
      message: 'Body',
      createdAt: '',
    }
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response('Bad Gateway', { status: 502 }))
      .mockResolvedValueOnce(jsonResponse({ events: [oddEvent, sampleEvents[0]] }))
      .mockResolvedValueOnce(jsonResponse({ acknowledged: true, id: 'evt-odd' }))
      .mockResolvedValueOnce(jsonResponse({ acknowledgedCount: 1 }))
    vi.stubGlobal('fetch', fetchMock)

    await render(createElement(NotificationBell))
    await act(async () => {
      container.querySelector<HTMLButtonElement>('.notification-bell__trigger')!.click()
    })
    await flush()
    expect(container.querySelector('.notification-bell__badge')?.textContent).toBe('2')

    const confirmOdd = container.querySelector<HTMLButtonElement>(
      'button[aria-label="Acknowledge notification: Odd timestamp"]',
    )!
    await act(async () => {
      confirmOdd.click()
    })
    await flush()
    expect(container.querySelector('.notification-bell__badge')?.textContent).toBe('1')

    const ackAllBtn = [...container.querySelectorAll('button')].find(
      (b) => b.textContent === 'Acknowledge all',
    )!
    await act(async () => {
      ackAllBtn.click()
    })
    await flush()
    expect(container.querySelector('.notification-bell__badge')).toBeNull()
  })
})

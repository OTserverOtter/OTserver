'use client'

import { Button, Link, useAuth, useConfig } from '@payloadcms/ui'
import { useCallback, useEffect, useRef, useState } from 'react'
import { formatDateTime } from '@/components/labels'

import './index.scss'

export type NotificationSeverity = 'info' | 'warning' | 'critical'

export type NotificationEvent = {
  id: string
  eventKey?: string | null
  category: string
  severity: NotificationSeverity
  title: string
  message: string
  link?: string | null
  createdAt: string
}

type InboxResponse = {
  unreadCount?: number
  events?: NotificationEvent[]
  errors?: Array<{ message?: string }>
  message?: string
}

type AcknowledgeResponse = {
  acknowledged?: boolean
  id?: string
  unreadCount?: number
  errors?: Array<{ message?: string }>
  message?: string
}

type AcknowledgeAllResponse = {
  acknowledgedCount?: number
  unreadCount?: number
  errors?: Array<{ message?: string }>
  message?: string
}

const POLL_INTERVAL_MS = 30_000
const INBOX_LIMIT = 25

const severityLabels: Record<NotificationSeverity, string> = {
  info: 'Info',
  warning: 'Warning',
  critical: 'Critical',
}

export const isSafeInternalLink = (link?: string | null): link is string =>
  typeof link === 'string' &&
  link.startsWith('/') &&
  !link.startsWith('//') &&
  !link.startsWith('/\\') &&
  !/[\u0000-\u001f\u007f]/.test(link)

const newestCreatedAt = (events: NotificationEvent[]): string | undefined => {
  let newest: string | undefined
  let newestTime = -Infinity
  for (const event of events) {
    const parsed = Date.parse(event.createdAt)
    if (!Number.isNaN(parsed) && parsed > newestTime) {
      newestTime = parsed
      newest = event.createdAt
    }
  }
  return newest ?? events[0]?.createdAt
}

const extractError = (
  payload: { errors?: Array<{ message?: string }>; message?: string } | null,
  fallback: string,
) => payload?.errors?.[0]?.message || payload?.message || fallback

type InboxFetchResult =
  | { aborted: true }
  | { aborted: false; ok: true; events: NotificationEvent[]; unreadCount: number }
  | { aborted: false; ok: false; error: string }

const readJSON = async <T,>(response: Response): Promise<T | null> => {
  try {
    return (await response.json()) as T
  } catch {
    return null
  }
}

const fetchInbox = async (api: string, signal: AbortSignal): Promise<InboxFetchResult> => {
  try {
    const response = await fetch(`${api}/events/inbox?limit=${INBOX_LIMIT}`, {
      cache: 'no-store',
      credentials: 'same-origin',
      signal,
    })
    const data = await readJSON<InboxResponse>(response)
    if (signal.aborted) return { aborted: true }
    if (!response.ok) {
      return {
        aborted: false,
        ok: false,
        error: extractError(data, 'Could not load notifications.'),
      }
    }
    const nextEvents = Array.isArray(data?.events) ? data.events : []
    const nextUnread =
      typeof data?.unreadCount === 'number' && data.unreadCount >= 0
        ? data.unreadCount
        : nextEvents.length
    return { aborted: false, ok: true, events: nextEvents, unreadCount: nextUnread }
  } catch {
    if (signal.aborted) return { aborted: true }
    return { aborted: false, ok: false, error: 'Could not load notifications.' }
  }
}

export function NotificationBell() {
  const { user } = useAuth()
  if (!user) return null
  return <NotificationBellMenu />
}

function NotificationBellMenu() {
  const { config } = useConfig()
  const api = config?.routes?.api || '/api'

  const [open, setOpen] = useState(false)
  const [events, setEvents] = useState<NotificationEvent[]>([])
  const [unreadCount, setUnreadCount] = useState(0)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [actionError, setActionError] = useState('')
  const [statusMessage, setStatusMessage] = useState('')
  const [acknowledgingIds, setAcknowledgingIds] = useState<Record<string, boolean>>({})
  const [acknowledgingAll, setAcknowledgingAll] = useState(false)

  const containerRef = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const activeFetchRef = useRef<AbortController | null>(null)

  const applyInboxResult = useCallback((result: InboxFetchResult) => {
    if (result.aborted) return
    if (!result.ok) {
      setLoadError(result.error)
      setLoading(false)
      return
    }
    setEvents(result.events)
    setUnreadCount(result.unreadCount)
    setLoadError('')
    setLoading(false)
  }, [])

  const loadInbox = useCallback(() => {
    activeFetchRef.current?.abort()
    const controller = new AbortController()
    activeFetchRef.current = controller
    void fetchInbox(api, controller.signal).then(applyInboxResult)
  }, [api, applyInboxResult])

  useEffect(() => {
    const startFetch = () => {
      activeFetchRef.current?.abort()
      const controller = new AbortController()
      activeFetchRef.current = controller
      void fetchInbox(api, controller.signal).then(applyInboxResult)
    }

    startFetch()

    const refreshIfVisible = () => {
      if (document.hidden || document.visibilityState === 'hidden') return
      startFetch()
    }

    const timer = window.setInterval(refreshIfVisible, POLL_INTERVAL_MS)
    window.addEventListener('focus', refreshIfVisible)
    document.addEventListener('visibilitychange', refreshIfVisible)

    return () => {
      window.clearInterval(timer)
      window.removeEventListener('focus', refreshIfVisible)
      document.removeEventListener('visibilitychange', refreshIfVisible)
      activeFetchRef.current?.abort()
    }
  }, [api, applyInboxResult])

  useEffect(() => {
    if (!open) return

    panelRef.current?.focus()

    const handleOutside = (event: PointerEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false)
      }
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault()
        setOpen(false)
        triggerRef.current?.focus()
      }
    }

    document.addEventListener('pointerdown', handleOutside)
    document.addEventListener('keydown', handleKeyDown)
    return () => {
      document.removeEventListener('pointerdown', handleOutside)
      document.removeEventListener('keydown', handleKeyDown)
    }
  }, [open])

  const acknowledge = async (event: NotificationEvent) => {
    setAcknowledgingIds((current) => ({ ...current, [event.id]: true }))
    setActionError('')
    setStatusMessage('')
    try {
      const response = await fetch(`${api}/events/${encodeURIComponent(event.id)}/acknowledge`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      })
      const data = await readJSON<AcknowledgeResponse>(response)
      if (!response.ok) {
        setActionError(extractError(data, 'Could not acknowledge notification.'))
        return
      }

      const remainingCount = events.filter((item) => item.id !== event.id).length
      setEvents((current) => current.filter((item) => item.id !== event.id))
      const nextUnread =
        typeof data?.unreadCount === 'number' && data.unreadCount >= 0
          ? data.unreadCount
          : Math.max(0, unreadCount - 1)
      setUnreadCount(nextUnread)
      setStatusMessage(`Acknowledged notification: ${event.title}.`)

      if (remainingCount === 0 && nextUnread > 0) {
        loadInbox()
      }
    } catch {
      setActionError('Could not acknowledge notification.')
    } finally {
      setAcknowledgingIds((current) => {
        const next = { ...current }
        delete next[event.id]
        return next
      })
    }
  }

  const acknowledgeAll = async () => {
    setAcknowledgingAll(true)
    setActionError('')
    setStatusMessage('')
    const before = newestCreatedAt(events)
    try {
      const response = await fetch(`${api}/events/acknowledge-all`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(before ? { before } : {}),
      })
      const data = await readJSON<AcknowledgeAllResponse>(response)
      if (!response.ok) {
        setActionError(extractError(data, 'Could not acknowledge notifications.'))
        return
      }

      const nextUnread =
        typeof data?.unreadCount === 'number' && data.unreadCount >= 0 ? data.unreadCount : 0
      setUnreadCount(nextUnread)
      setEvents([])
      setStatusMessage('All displayed notifications acknowledged.')

      if (nextUnread > 0) {
        void loadInbox()
      }
    } catch {
      setActionError('Could not acknowledge notifications.')
    } finally {
      setAcknowledgingAll(false)
    }
  }

  const bellLabel = unreadCount > 0 ? `Notifications (${unreadCount} unread)` : 'Notifications'
  const badgeText = unreadCount > 99 ? '99+' : String(unreadCount)

  return (
    <div className="notification-bell" ref={containerRef}>
      <button
        ref={triggerRef}
        type="button"
        className="notification-bell__trigger"
        aria-label={bellLabel}
        title={bellLabel}
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-controls="notification-bell-panel"
        onClick={() => {
          setActionError('')
          setOpen((current) => {
            const next = !current
            if (next) void loadInbox()
            return next
          })
        }}
      >
        <svg
          aria-hidden="true"
          className="notification-bell__icon"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
          <path d="M13.73 21a2 2 0 0 1-3.46 0" />
        </svg>
        {unreadCount > 0 && (
          <span className="notification-bell__badge" aria-hidden="true">
            {badgeText}
          </span>
        )}
      </button>

      {open && (
        <div
          id="notification-bell-panel"
          ref={panelRef}
          className="notification-bell__panel"
          role="dialog"
          aria-label="Notifications"
          tabIndex={-1}
        >
          <div className="notification-bell__header">
            <div className="notification-bell__heading">
              <h2>Notifications</h2>
              {unreadCount > 0 && (
                <span className="notification-bell__count">{unreadCount} unread</span>
              )}
            </div>
            {events.length > 0 && (
              <Button
                type="button"
                buttonStyle="secondary"
                size="small"
                disabled={acknowledgingAll}
                onClick={() => void acknowledgeAll()}
              >
                {acknowledgingAll ? 'Acknowledging…' : 'Acknowledge all'}
              </Button>
            )}
          </div>

          <div className="notification-bell__status" role="status" aria-live="polite">
            {loading ? 'Loading notifications…' : statusMessage}
          </div>

          {actionError && (
            <div className="notification-bell__action-error" role="alert">
              {actionError}
            </div>
          )}

          {loadError ? (
            <div className="notification-bell__error" role="alert">
              <p>{loadError}</p>
              <Button
                type="button"
                buttonStyle="secondary"
                size="small"
                onClick={() => {
                  setLoading(true)
                  void loadInbox()
                }}
              >
                Retry
              </Button>
            </div>
          ) : !loading && events.length === 0 ? (
            <p className="notification-bell__empty">No unacknowledged notifications.</p>
          ) : events.length > 0 ? (
            <ul className="notification-bell__list" aria-label="Unacknowledged notifications">
              {events.map((event) => {
                const isConfirming = Boolean(acknowledgingIds[event.id])
                const busy = isConfirming || acknowledgingAll
                const severity: NotificationSeverity =
                  event.severity === 'critical' || event.severity === 'warning'
                    ? event.severity
                    : 'info'
                const safeLink = isSafeInternalLink(event.link) ? event.link : null

                return (
                  <li key={event.id} className="notification-bell__item">
                    <div className="notification-bell__meta">
                      <span
                        className={`notification-bell__severity notification-bell__severity--${severity}`}
                      >
                        {severityLabels[severity]}
                      </span>
                      <time dateTime={event.createdAt}>{formatDateTime(event.createdAt)}</time>
                    </div>
                    <div className="notification-bell__body">
                      <strong>
                        {safeLink ? (
                          <Link href={safeLink} prefetch={false} onClick={() => setOpen(false)}>
                            {event.title}
                          </Link>
                        ) : (
                          event.title
                        )}
                      </strong>
                      {event.message && <p>{event.message}</p>}
                    </div>
                    <div className="notification-bell__item-actions">
                      <Button
                        type="button"
                        buttonStyle="secondary"
                        size="small"
                        disabled={busy}
                        aria-label={`Acknowledge notification: ${event.title}`}
                        onClick={() => void acknowledge(event)}
                      >
                        {isConfirming ? 'Confirming…' : 'Confirm'}
                      </Button>
                    </div>
                  </li>
                )
              })}
            </ul>
          ) : null}

          {!loadError && unreadCount > events.length && events.length > 0 && (
            <p className="notification-bell__truncated">
              Showing latest {events.length} of {unreadCount} unread notifications.
            </p>
          )}
        </div>
      )}
    </div>
  )
}

export default NotificationBell

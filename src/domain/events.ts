export const EVENT_CATEGORIES = [
  'system',
  'security',
  'inventory',
  'import',
  'otter',
  'change',
] as const

export type EventCategory = (typeof EVENT_CATEGORIES)[number]

export const EVENT_SEVERITIES = ['info', 'warning', 'critical'] as const

export type EventSeverity = (typeof EVENT_SEVERITIES)[number]

export const EVENT_AUDIENCES = ['roles', 'admins', 'all'] as const

export type EventAudience = (typeof EVENT_AUDIENCES)[number]

export const DEFAULT_EVENT_RETENTION_DAYS = 14
export const MIN_EVENT_RETENTION_DAYS = 1
export const MAX_EVENT_RETENTION_DAYS = 3650

export const EVENT_CATEGORY_OPTIONS: { label: string; value: EventCategory }[] = [
  { label: 'System', value: 'system' },
  { label: 'Security', value: 'security' },
  { label: 'Inventory', value: 'inventory' },
  { label: 'Import', value: 'import' },
  { label: 'Otter', value: 'otter' },
  { label: 'Change', value: 'change' },
]

export const EVENT_SEVERITY_OPTIONS: { label: string; value: EventSeverity }[] = [
  { label: 'Info', value: 'info' },
  { label: 'Warning', value: 'warning' },
  { label: 'Critical', value: 'critical' },
]

export const EVENT_AUDIENCE_OPTIONS: { label: string; value: EventAudience }[] = [
  { label: 'Selected roles', value: 'roles' },
  { label: 'Administrators', value: 'admins' },
  { label: 'All users', value: 'all' },
]

export type FormattableEvent = {
  category?: string | null
  createdAt?: string | null
  link?: string | null
  message: string
  severity?: string | null
  title: string
}

export const buildAckKey = (eventID: string, userID: string): string => `${eventID}:${userID}`

export const validateEventLink = (value: unknown): true | string => {
  if (value == null || value === '') return true
  if (typeof value !== 'string') return 'Enter a relative path starting with /.'
  const trimmed = value.trim()
  if (!trimmed) return true
  if (trimmed.length > 1024) return 'Event links must be at most 1,024 characters.'
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\'))
    return 'Event links must be a relative path starting with /.'
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return 'Event links cannot contain control characters.'
  return true
}

export const normalizeRetentionDays = (value: unknown): number => {
  if (value == null) return DEFAULT_EVENT_RETENTION_DAYS
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < MIN_EVENT_RETENTION_DAYS ||
    value > MAX_EVENT_RETENTION_DAYS
  )
    throw new Error(
      `Event retention must be a whole number from ${MIN_EVENT_RETENTION_DAYS} to ${MAX_EVENT_RETENTION_DAYS} days.`,
    )
  return value
}

const escapeHTML = (value: string): string =>
  value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')

const sanitizeSubject = (value: string): string =>
  value
    .replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()

const resolvePublicLink = (link?: string | null, publicURL?: string): string | undefined => {
  if (!link || validateEventLink(link) !== true || !publicURL?.trim()) return undefined
  try {
    const base = new URL(publicURL.trim())
    if (base.protocol !== 'http:' && base.protocol !== 'https:') return undefined
    return new URL(link.trim(), base).toString()
  } catch {
    return undefined
  }
}

export const formatEventEmail = (
  event: FormattableEvent,
  publicURL?: string,
): { html: string; subject: string; text: string } => {
  const severity = (event.severity || 'info').toUpperCase()
  const category = event.category || 'system'
  const title = sanitizeSubject(event.title)
  const subject = `[OTserver ${severity}] ${title}`
  const absoluteLink = resolvePublicLink(event.link, publicURL)
  const safeRelativeLink =
    event.link && validateEventLink(event.link) === true ? event.link.trim() : undefined

  const textLines = [
    title,
    `Severity: ${severity}`,
    `Category: ${category}`,
    ...(event.createdAt ? [`Time: ${event.createdAt}`] : []),
    '',
    event.message,
    ...(absoluteLink ? ['', `Open in OTserver: ${absoluteLink}`] : []),
    ...(!absoluteLink && safeRelativeLink ? ['', `Path: ${safeRelativeLink}`] : []),
  ]

  const htmlParts = [
    `<h2 style="margin:0 0 12px">${escapeHTML(title)}</h2>`,
    `<p style="margin:0 0 12px;color:#555"><strong>Severity:</strong> ${escapeHTML(severity)} &middot; <strong>Category:</strong> ${escapeHTML(category)}${event.createdAt ? ` &middot; <strong>Time:</strong> ${escapeHTML(event.createdAt)}` : ''}</p>`,
    `<p style="margin:0 0 16px;white-space:pre-line">${escapeHTML(event.message)}</p>`,
    ...(absoluteLink
      ? [`<p style="margin:0"><a href="${escapeHTML(absoluteLink)}">Open in OTserver</a></p>`]
      : safeRelativeLink
        ? [`<p style="margin:0;color:#555">Path: ${escapeHTML(safeRelativeLink)}</p>`]
        : []),
  ]

  return {
    subject,
    text: textLines.join('\n'),
    html: `<div style="font-family:sans-serif;line-height:1.5">${htmlParts.join('')}</div>`,
  }
}

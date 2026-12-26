import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto'
import { APIError, type Payload, type PayloadRequest } from 'payload'
import { normalizeCustomCsafFeeds, type CustomCsafFeed } from '../vulnerabilities/sources'

export type ApplicationSettings = {
  events?: {
    retentionDays?: number | null
    serverReleaseNotifications?: boolean | null
  } | null
  serverReleaseCheck?: {
    requestedAt?: string | null
    lastCheckedAt?: string | null
    latestVersion?: string | null
    lastNotifiedVersion?: string | null
    lastNotifiedAt?: string | null
    error?: string | null
    jobID?: string | null
  } | null
  email?: {
    enabled?: boolean | null
    fromName?: string | null
    fromAddress?: string | null
    host?: string | null
    port?: number | null
    secure?: boolean | null
    requireTLS?: boolean | null
    username?: string | null
    smtpPasswordCredential?: string | null
    smtpPasswordConfigured?: boolean | null
  } | null
  vulnerabilityFeeds?: {
    automaticUpdates?: boolean | null
    pullIntervalDays?: number | null
    customCsafFeeds?: CustomCsafFeed[] | null
  } | null
  assetImportCleanup?: {
    enabled?: boolean | null
    maxFiles?: number | null
    maxAgeDays?: number | null
  } | null
  metadataImports?: boolean | null
  metadataSync?: {
    requestedAt?: string | null
    lastCheckedAt?: string | null
    lastSyncedAt?: string | null
    commitSHA?: string | null
    error?: string | null
    jobID?: string | null
  } | null
  otterReleaseImports?: boolean | null
  otterReleaseSync?: {
    requestedAt?: string | null
    lastCheckedAt?: string | null
    lastSyncedAt?: string | null
    version?: string | null
    error?: string | null
    jobID?: string | null
  } | null
  controllerURL?: string | null
  mcpEnabled?: boolean | null
  changeManagementEnabled?: boolean | null
  queuedImports?: 'deployment' | 'enabled' | 'disabled' | null
  queuePassiveStatus?: boolean | null
}

export type EmailSettings = {
  enabled: boolean
  fromName: string
  fromAddress: string
  host: string
  port: number
  secure: boolean
  requireTLS: boolean
  username: string
  password: string | null
  configured: boolean
}

export const DEFAULT_VULNERABILITY_FEED_INTERVAL_DAYS = 7
export const DEFAULT_ASSET_IMPORT_CLEANUP_MAX_FILES = 1000
export const DEFAULT_ASSET_IMPORT_CLEANUP_MAX_AGE_DAYS = 90
export const MAX_ASSET_IMPORT_CLEANUP_FILES = 100_000
export const MAX_ASSET_IMPORT_CLEANUP_AGE_DAYS = 3650

export const DEFAULT_EVENT_RETENTION_DAYS = 14
export const MIN_EVENT_RETENTION_DAYS = 1
export const MAX_EVENT_RETENTION_DAYS = 3650

export const DEFAULT_EMAIL_FROM_NAME = 'OTserver'
export const DEFAULT_EMAIL_PORT = 587
export const MIN_EMAIL_PORT = 1
export const MAX_EMAIL_PORT = 65535

const EMAIL_KEY_SALT = 'otserver-email-smtp-v1'
const EMAIL_KEY_INFO = 'aes-256-gcm'
const EMAIL_KEY_PREFIX_CUSTOM = 'v1:email'
const EMAIL_KEY_PREFIX_SECRET = 'v1:secret'
const HEADER_CONTROL_CHARS = /[\r\n\0]/
const SIMPLE_EMAIL_PATTERN = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/

const deriveEmailKey = (keySource: 'email' | 'secret'): Buffer => {
  if (keySource === 'email') {
    const raw = process.env.OTSERVER_EMAIL_ENCRYPTION_KEY?.trim()
    if (!raw || !/^[\da-f]{64}$/i.test(raw))
      throw new APIError('Email credential encryption key is invalid or not configured.', 503)
    return Buffer.from(
      hkdfSync('sha256', Buffer.from(raw, 'hex'), EMAIL_KEY_SALT, EMAIL_KEY_INFO, 32),
    )
  }
  const secret = process.env.OTSERVER_SECRET?.trim()
  if (!secret) throw new APIError('Email credential encryption is not configured.', 503)
  return Buffer.from(
    hkdfSync('sha256', Buffer.from(secret, 'utf8'), EMAIL_KEY_SALT, EMAIL_KEY_INFO, 32),
  )
}

export const encryptEmailPassword = (password: string): string => {
  if (!password || HEADER_CONTROL_CHARS.test(password) || password.length > 512)
    throw new APIError('Enter a valid SMTP password (at most 512 characters).', 400)
  const useCustomKey = Boolean(process.env.OTSERVER_EMAIL_ENCRYPTION_KEY?.trim())
  const prefix = useCustomKey ? EMAIL_KEY_PREFIX_CUSTOM : EMAIL_KEY_PREFIX_SECRET
  const key = deriveEmailKey(useCustomKey ? 'email' : 'secret')
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify({ password }), 'utf8'),
    cipher.final(),
  ])
  return [
    prefix,
    iv.toString('base64url'),
    cipher.getAuthTag().toString('base64url'),
    encrypted.toString('base64url'),
  ].join('.')
}

export const decryptEmailPassword = (value?: string | null): string | null => {
  if (!value) return null
  const parts = value.split('.')
  if (parts.length !== 4)
    throw new APIError('Stored email credentials have an unsupported format.', 500)
  const [prefix, iv, tag, encrypted] = parts
  if (
    (prefix !== EMAIL_KEY_PREFIX_CUSTOM && prefix !== EMAIL_KEY_PREFIX_SECRET) ||
    !iv ||
    !tag ||
    !encrypted
  )
    throw new APIError('Stored email credentials have an unsupported format.', 500)
  const key = deriveEmailKey(prefix === EMAIL_KEY_PREFIX_CUSTOM ? 'email' : 'secret')
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'))
    decipher.setAuthTag(Buffer.from(tag, 'base64url'))
    const parsed = JSON.parse(
      Buffer.concat([
        decipher.update(Buffer.from(encrypted, 'base64url')),
        decipher.final(),
      ]).toString('utf8'),
    ) as { password?: unknown }
    if (typeof parsed.password !== 'string')
      throw new APIError('Stored email credentials have an unsupported format.', 500)
    return parsed.password
  } catch (error) {
    if (error instanceof APIError) throw error
    throw new APIError('Stored email credentials could not be decrypted.', 500)
  }
}

export const validateEventRetentionDays = (value: unknown): true | string =>
  (typeof value === 'number' &&
    Number.isInteger(value) &&
    value >= MIN_EVENT_RETENTION_DAYS &&
    value <= MAX_EVENT_RETENTION_DAYS) ||
  `Enter a whole number from ${MIN_EVENT_RETENTION_DAYS} to ${MAX_EVENT_RETENTION_DAYS}.`

export const validateEmailPort = (value: unknown): true | string => {
  if (value == null) return true
  return (
    (typeof value === 'number' &&
      Number.isInteger(value) &&
      value >= MIN_EMAIL_PORT &&
      value <= MAX_EMAIL_PORT) ||
    `Enter a whole number from ${MIN_EMAIL_PORT} to ${MAX_EMAIL_PORT}.`
  )
}

export const validateEmailAddress = (value: unknown): true | string => {
  if (value == null || (typeof value === 'string' && !value.trim())) return true
  if (typeof value !== 'string') return 'Enter a valid email address.'
  if (HEADER_CONTROL_CHARS.test(value))
    return 'Email address cannot contain line breaks or control characters.'
  const trimmed = value.trim()
  if (trimmed.length > 254 || !SIMPLE_EMAIL_PATTERN.test(trimmed))
    return 'Enter a valid email address.'
  return true
}

export const validateSmtpHost = (value: unknown): true | string => {
  if (value == null || (typeof value === 'string' && !value.trim())) return true
  if (typeof value !== 'string') return 'Enter a valid SMTP host.'
  if (HEADER_CONTROL_CHARS.test(value))
    return 'SMTP host cannot contain line breaks or control characters.'
  const trimmed = value.trim()
  if (trimmed.length > 255 || /\s/.test(trimmed))
    return 'Enter a valid SMTP host without spaces (at most 255 characters).'
  return true
}

export const validateEmailHeaderText =
  (label: string, maxLength: number) =>
  (value: unknown): true | string => {
    if (value == null || value === '') return true
    if (typeof value !== 'string') return `${label} must be text.`
    if (HEADER_CONTROL_CHARS.test(value))
      return `${label} cannot contain line breaks or control characters.`
    if (value.trim().length > maxLength) return `${label} must be at most ${maxLength} characters.`
    return true
  }

export const isServerReleaseCheckEnvDisabled = (
  env: { OTSERVER_RELEASE_CHECKS?: string } = process.env,
): boolean => env.OTSERVER_RELEASE_CHECKS?.trim().toLowerCase() === 'off'

export const readServerReleaseNotificationsEnabled = async (
  payload: Payload,
  req?: PayloadRequest,
  env: { OTSERVER_RELEASE_CHECKS?: string } = process.env,
): Promise<boolean> => {
  if (isServerReleaseCheckEnvDisabled(env)) return false
  return (await readApplicationSettings(payload, req)).events?.serverReleaseNotifications !== false
}

export const readEventRetentionDays = async (
  payload: Payload,
  req?: PayloadRequest,
): Promise<number> => {
  const retentionDays =
    (await readApplicationSettings(payload, req)).events?.retentionDays ??
    DEFAULT_EVENT_RETENTION_DAYS
  const check = validateEventRetentionDays(retentionDays)
  if (check !== true)
    throw new Error(
      `Event retention must be a whole number from ${MIN_EVENT_RETENTION_DAYS} to ${MAX_EVENT_RETENTION_DAYS} days.`,
    )
  return retentionDays
}

export const readEmailSettings = async (
  payload: Payload,
  req?: PayloadRequest,
): Promise<EmailSettings> => {
  const email = (await readApplicationSettings(payload, req)).email
  const enabled = email?.enabled === true
  const rawFromName = typeof email?.fromName === 'string' ? email.fromName.trim() : ''
  const fromAddress = typeof email?.fromAddress === 'string' ? email.fromAddress.trim() : ''
  const host = typeof email?.host === 'string' ? email.host.trim() : ''
  const port = email?.port ?? DEFAULT_EMAIL_PORT
  const portCheck = validateEmailPort(port)
  if (portCheck !== true)
    throw new Error(`SMTP port must be a whole number from ${MIN_EMAIL_PORT} to ${MAX_EMAIL_PORT}.`)
  const secure = email?.secure === true
  const requireTLS = email?.requireTLS !== false
  const username = typeof email?.username === 'string' ? email.username.trim() : ''
  const password = decryptEmailPassword(email?.smtpPasswordCredential)
  const configured = Boolean(email?.smtpPasswordConfigured && password !== null)

  return {
    enabled,
    fromName: rawFromName || DEFAULT_EMAIL_FROM_NAME,
    fromAddress,
    host,
    port,
    secure,
    requireTLS,
    username,
    password,
    configured,
  }
}

export const readAssetImportCleanupSettings = async (payload: Payload, req?: PayloadRequest) => {
  const settings = (await readApplicationSettings(payload, req)).assetImportCleanup
  const enabled = settings?.enabled ?? false
  const maxFiles = settings?.maxFiles ?? DEFAULT_ASSET_IMPORT_CLEANUP_MAX_FILES
  const maxAgeDays = settings?.maxAgeDays ?? DEFAULT_ASSET_IMPORT_CLEANUP_MAX_AGE_DAYS

  if (typeof enabled !== 'boolean')
    throw new Error('Asset import cleanup enabled must be a boolean.')
  if (!Number.isInteger(maxFiles) || maxFiles < 1 || maxFiles > MAX_ASSET_IMPORT_CLEANUP_FILES)
    throw new Error(
      `Asset import cleanup file limit must be from 1 to ${MAX_ASSET_IMPORT_CLEANUP_FILES}.`,
    )
  if (
    !Number.isInteger(maxAgeDays) ||
    maxAgeDays < 1 ||
    maxAgeDays > MAX_ASSET_IMPORT_CLEANUP_AGE_DAYS
  )
    throw new Error(
      `Asset import cleanup age must be from 1 to ${MAX_ASSET_IMPORT_CLEANUP_AGE_DAYS} days.`,
    )

  return { enabled, maxFiles, maxAgeDays }
}

export const readVulnerabilityFeedSettings = async (payload: Payload, req?: PayloadRequest) => {
  const settings = (await readApplicationSettings(payload, req)).vulnerabilityFeeds
  const pullIntervalDays = settings?.pullIntervalDays ?? DEFAULT_VULNERABILITY_FEED_INTERVAL_DAYS
  if (!Number.isInteger(pullIntervalDays) || pullIntervalDays < 1 || pullIntervalDays > 365)
    throw new Error('The vulnerability feed interval must be a whole number from 1 to 365 days.')
  return {
    automaticUpdates: settings?.automaticUpdates !== false,
    pullIntervalDays,
    customCsafFeeds: normalizeCustomCsafFeeds(settings?.customCsafFeeds),
  }
}

export const readApplicationSettings = async (
  payload: Payload,
  req?: PayloadRequest,
): Promise<ApplicationSettings> =>
  (await payload.findGlobal({
    slug: 'application-settings',
    depth: 0,
    overrideAccess: true,
    ...(req ? { req } : {}),
  })) as ApplicationSettings

export const changeManagementEnabled = async (req: PayloadRequest) =>
  (await readApplicationSettings(req.payload, req)).changeManagementEnabled === true

export const configuredControllerURL = async (payload: Payload, req?: PayloadRequest) => {
  const saved = (await readApplicationSettings(payload, req)).controllerURL?.trim()
  return saved || process.env.OTSERVER_PUBLIC_URL?.trim() || ''
}

export const queuedImportsEnabled = async (payload: Payload, req?: PayloadRequest) => {
  const setting = (await readApplicationSettings(payload, req)).queuedImports
  return (
    setting === 'enabled' ||
    (setting !== 'disabled' && process.env.OTSERVER_QUEUED_IMPORTS === 'on')
  )
}

// Independent of queued scan imports: missing or unset means enabled so a batch
// is queued rather than silently discarded when the setting has never been saved.
export const passiveStatusQueued = async (payload: Payload, req?: PayloadRequest) =>
  (await readApplicationSettings(payload, req)).queuePassiveStatus !== false

export const isLoopbackControllerURL = (url: URL) =>
  ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)

export const validateControllerURL = (value: unknown): true | string => {
  if (value == null || (typeof value === 'string' && !value.trim())) return true
  if (typeof value !== 'string' || value.length > 2048)
    return 'Enter a valid controller URL of at most 2,048 characters.'

  let url: URL
  try {
    url = new URL(value.trim())
  } catch {
    return 'Enter a valid controller URL.'
  }
  if (url.username || url.password || url.search || url.hash)
    return 'The controller URL cannot contain credentials, a query, or a fragment.'
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackControllerURL(url)))
    return 'Use HTTPS for remote controller URLs. HTTP is allowed only on localhost or loopback.'
  return true
}

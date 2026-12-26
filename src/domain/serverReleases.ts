import type { EventAudience, EventCategory, EventSeverity } from './events'

export const OTSERVER_GHCR_HOST = 'ghcr.io'
export const OTSERVER_GHCR_REPOSITORY = 'otserverotter/otserver'
export const OTSERVER_GHCR_IMAGE = `${OTSERVER_GHCR_HOST}/${OTSERVER_GHCR_REPOSITORY}`
export const OTSERVER_GHCR_TAGS_PATH = `/v2/${OTSERVER_GHCR_REPOSITORY}/tags/list`
export const OTSERVER_PACKAGE_URL =
  'https://github.com/otserverotter/OTserver/pkgs/container/otserver'
export const OTSERVER_RELEASE_EVENT_KEY_PREFIX = 'otserver.release.available:'

const STABLE_VERSION_PATTERN = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/
const MAX_VERSION_LENGTH = 64

export type ParsedServerVersion = {
  major: number
  minor: number
  normalized: string
  patch: number
  raw: string
}

export type ServerReleaseEventPayload = {
  audience: EventAudience
  category: EventCategory
  eventKey: string
  message: string
  metadata: {
    currentVersion: string
    image: string
    latestVersion: string
    packageUrl: string
  }
  severity: EventSeverity
  sourceCollection: string
  title: string
}

export const parseServerReleaseVersion = (value: unknown): ParsedServerVersion | null => {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > MAX_VERSION_LENGTH) return null
  const match = STABLE_VERSION_PATTERN.exec(trimmed)
  if (!match) return null
  const major = Number(match[1])
  const minor = Number(match[2])
  const patch = Number(match[3])
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch))
    return null
  return {
    major,
    minor,
    normalized: `${major}.${minor}.${patch}`,
    patch,
    raw: trimmed,
  }
}

export type ServerReleaseEnv = {
  OTSERVER_RELEASE_CHECKS?: string
  OTSERVER_VERSION?: string
}

export const readCurrentServerVersion = (
  env: ServerReleaseEnv = process.env,
): ParsedServerVersion | null => parseServerReleaseVersion(env.OTSERVER_VERSION)

const requireParsedVersion = (value: ParsedServerVersion | string): ParsedServerVersion => {
  if (typeof value !== 'string') return value
  const parsed = parseServerReleaseVersion(value)
  if (!parsed) throw new Error(`Invalid OTserver release version: ${value}`)
  return parsed
}

export const compareServerVersions = (
  left: ParsedServerVersion | string,
  right: ParsedServerVersion | string,
): -1 | 0 | 1 => {
  const a = requireParsedVersion(left)
  const b = requireParsedVersion(right)
  if (a.major !== b.major) return a.major < b.major ? -1 : 1
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1
  return 0
}

export const findHighestServerVersion = (tags: readonly unknown[]): ParsedServerVersion | null => {
  let highest: ParsedServerVersion | null = null
  for (const tag of tags) {
    const parsed = parseServerReleaseVersion(tag)
    if (!parsed) continue
    if (!highest || compareServerVersions(parsed, highest) > 0) highest = parsed
  }
  return highest
}

export const findLatestServerRelease = (
  currentVersion: ParsedServerVersion | string,
  tags: readonly unknown[],
): ParsedServerVersion | null => {
  const current =
    typeof currentVersion === 'string' ? parseServerReleaseVersion(currentVersion) : currentVersion
  if (!current) return null
  const highest = findHighestServerVersion(tags)
  if (!highest) return null
  return compareServerVersions(highest, current) > 0 ? highest : null
}

export const shouldNotifyServerRelease = (
  latestVersion: ParsedServerVersion | string,
  lastNotifiedVersion?: string | null,
): boolean => {
  const latest =
    typeof latestVersion === 'string' ? parseServerReleaseVersion(latestVersion) : latestVersion
  if (!latest) return false
  const previous = parseServerReleaseVersion(lastNotifiedVersion)
  if (!previous) return true
  return compareServerVersions(latest, previous) > 0
}

export const assertAllowedGhcrURL = (
  rawURL: string,
  expectedPath: string,
  baseURL = `https://${OTSERVER_GHCR_HOST}`,
): string => {
  let parsed: URL
  try {
    parsed = new URL(rawURL, baseURL)
  } catch {
    throw new Error('GHCR returned an invalid URL.')
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname !== OTSERVER_GHCR_HOST ||
    (parsed.port !== '' && parsed.port !== '443') ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== expectedPath
  ) {
    throw new Error('GHCR returned an unsupported URL.')
  }
  return parsed.toString()
}

export const parseNextLinkURL = (
  linkHeader: string | null | undefined,
  baseURL = `https://${OTSERVER_GHCR_HOST}`,
): string | null => {
  if (!linkHeader || !linkHeader.trim()) return null
  for (const rawEntry of linkHeader.split(',')) {
    const entry = rawEntry.trim()
    if (!entry || !entry.startsWith('<')) continue
    const closeIndex = entry.indexOf('>')
    if (closeIndex <= 1) continue
    const target = entry.slice(1, closeIndex).trim()
    const params = entry.slice(closeIndex + 1)
    if (params && !/^\s*;/.test(params)) continue
    let isNext = false
    for (const rawParam of params.split(';').slice(1)) {
      const [key, ...rest] = rawParam.split('=')
      if (!key || !rest.length) continue
      if (key.trim().toLowerCase() !== 'rel') continue
      const value = rest
        .join('=')
        .trim()
        .replace(/^"(.*)"$/, '$1')
      const tokens = value
        .split(/\s+/)
        .map((token) => token.toLowerCase())
        .filter(Boolean)
      if (tokens.includes('next')) {
        isNext = true
        break
      }
    }
    if (isNext) return assertAllowedGhcrURL(target, OTSERVER_GHCR_TAGS_PATH, baseURL)
  }
  return null
}

export const buildServerReleaseEventInput = (
  currentVersion: string,
  latestVersion: string,
): ServerReleaseEventPayload => ({
  audience: 'roles',
  category: 'system',
  eventKey: `${OTSERVER_RELEASE_EVENT_KEY_PREFIX}${latestVersion}`,
  message: `A new OTserver container image (${latestVersion}) is available (currently running ${currentVersion}). Review the package at ${OTSERVER_PACKAGE_URL}.`,
  metadata: {
    currentVersion,
    image: OTSERVER_GHCR_IMAGE,
    latestVersion,
    packageUrl: OTSERVER_PACKAGE_URL,
  },
  severity: 'info',
  sourceCollection: 'application-settings',
  title: `OTserver ${latestVersion} is available`,
})

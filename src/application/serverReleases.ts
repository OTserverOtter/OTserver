import { APIError, type Payload, type PayloadHandler, type PayloadRequest } from 'payload'
import { getAuthorization } from '../access/authorization'
import { writeAudit } from '../collections/AuditLogs'
import {
  assertAllowedGhcrURL,
  buildServerReleaseEventInput,
  findHighestServerVersion,
  findLatestServerRelease,
  OTSERVER_GHCR_HOST,
  OTSERVER_GHCR_REPOSITORY,
  OTSERVER_GHCR_TAGS_PATH,
  OTSERVER_PACKAGE_URL,
  parseNextLinkURL,
  readCurrentServerVersion,
  shouldNotifyServerRelease,
  type ServerReleaseEnv,
} from '../domain/serverReleases'
import { systemRequest } from '../integrations/payload/requests'
import { inTransaction } from '../integrations/payload/transactions'
import { safeFailure } from '../jobs/errors'
import { dispatchEventEmail, emitEvent, type EventDocument } from './events'
import {
  isServerReleaseCheckEnvDisabled,
  readApplicationSettings,
  type ApplicationSettings,
} from './settings'

export const SERVER_RELEASE_CHECK_TASK = 'server-release-check-v1' as const
export const SERVER_RELEASE_CHECK_INTERVAL_MS = 86_400_000

const TOKEN_URL = `https://${OTSERVER_GHCR_HOST}/token?service=${OTSERVER_GHCR_HOST}&scope=repository:${OTSERVER_GHCR_REPOSITORY}:pull`
const INITIAL_TAGS_URL = `https://${OTSERVER_GHCR_HOST}${OTSERVER_GHCR_TAGS_PATH}?n=100`
const REQUEST_TIMEOUT_MS = 30_000
const MAX_TOKEN_RESPONSE_BYTES = 64 * 1024
const MAX_TOKEN_LENGTH = 16 * 1024
const MAX_TAGS_PAGE_BYTES = 1024 * 1024
const MAX_TAG_PAGES = 20
const MAX_COLLECTED_TAGS = 10_000
const USER_AGENT = 'OTserver release check'

export type ServerReleaseCheckOptions = {
  env?: ServerReleaseEnv
  fetchImpl?: typeof fetch
  now?: () => number
}

export type ServerReleaseCheckResult = {
  currentVersion: string | null
  latestVersion: string | null
  status: 'checked' | 'notified' | 'skipped'
  updateAvailable: boolean
}

const safeURL = (value: string): string => {
  try {
    const url = new URL(value)
    url.username = ''
    url.password = ''
    url.search = ''
    url.hash = ''
    return url.toString()
  } catch {
    return '[invalid URL]'
  }
}

const requireAdmin = async (req: PayloadRequest) => {
  if (!req.user) throw new APIError('Authentication is required.', 401)
  if (!(await getAuthorization(req)).isAdmin)
    throw new APIError('Administrator access required.', 403)
}

const saveState = async (
  req: PayloadRequest,
  state: NonNullable<ApplicationSettings['serverReleaseCheck']>,
) => {
  const settings = await readApplicationSettings(req.payload, req)
  await req.payload.updateGlobal({
    slug: 'application-settings',
    data: {
      serverReleaseCheck: {
        ...(settings.serverReleaseCheck || {}),
        ...state,
      },
    } as Record<string, unknown>,
    overrideAccess: true,
    req,
  })
}

const limitedFetch = async (
  url: string,
  expectedPath: string,
  limit: number,
  options: {
    fetchImpl: typeof fetch
    headers?: Record<string, string>
    logger: Payload['logger']
    signal: AbortSignal
  },
): Promise<{ body: Buffer; headers: Headers }> => {
  let validatedURL: string
  try {
    validatedURL = assertAllowedGhcrURL(url, expectedPath)
  } catch {
    throw new APIError('GHCR returned an unsupported release endpoint.', 400)
  }

  let response: Response
  try {
    response = await options.fetchImpl(validatedURL, {
      headers: {
        Accept: 'application/json',
        'User-Agent': USER_AGENT,
        ...(options.headers || {}),
      },
      redirect: 'error',
      signal: options.signal,
    })
  } catch (error) {
    options.logger.warn({
      event: 'server-release-check.request-failed',
      url: safeURL(validatedURL),
      error: safeFailure(error),
    })
    throw new APIError('GHCR could not be reached. The release check will be retried.', 503)
  }

  if (!response.ok || !response.body) {
    await response.body?.cancel()
    const retryable =
      response.status === 429 ||
      response.status >= 500 ||
      (response.status === 403 && response.headers.get('x-ratelimit-remaining') === '0')
    options.logger.warn({
      event: 'server-release-check.http-error',
      status: response.status,
      url: safeURL(validatedURL),
    })
    throw new APIError(
      `GHCR release check request failed (HTTP ${response.status}).`,
      retryable ? 503 : 400,
    )
  }

  if (Number(response.headers.get('content-length')) > limit) {
    await response.body.cancel()
    throw new APIError('A GHCR release response exceeds its size limit.', 400)
  }

  const chunks: Buffer[] = []
  let size = 0
  try {
    for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
      size += chunk.length
      if (size > limit) throw new APIError('A GHCR release response exceeds its size limit.', 400)
      chunks.push(Buffer.from(chunk))
    }
  } catch (error) {
    if (error instanceof APIError) throw error
    options.logger.warn({
      event: 'server-release-check.download-interrupted',
      url: safeURL(validatedURL),
      error: safeFailure(error),
    })
    throw new APIError('The GHCR release response was interrupted. It will be retried.', 503)
  }

  return { body: Buffer.concat(chunks), headers: response.headers }
}

const parseJSON = <T>(body: Buffer, message: string): T => {
  try {
    return JSON.parse(body.toString('utf8')) as T
  } catch {
    throw new APIError(message, 400)
  }
}

export const fetchGhcrTags = async (options: {
  fetchImpl?: typeof fetch
  logger: Payload['logger']
  signal?: AbortSignal
}): Promise<string[]> => {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch
  const signal = options.signal ?? AbortSignal.timeout(REQUEST_TIMEOUT_MS)

  const tokenResult = await limitedFetch(TOKEN_URL, '/token', MAX_TOKEN_RESPONSE_BYTES, {
    fetchImpl,
    logger: options.logger,
    signal,
  })
  const tokenPayload = parseJSON<{ access_token?: unknown; token?: unknown }>(
    tokenResult.body,
    'GHCR returned an invalid token response.',
  )
  const rawToken =
    typeof tokenPayload?.token === 'string'
      ? tokenPayload.token
      : typeof tokenPayload?.access_token === 'string'
        ? tokenPayload.access_token
        : ''
  const token = rawToken.trim()
  if (!token || token.length > MAX_TOKEN_LENGTH || /\s|[\u0000-\u001f\u007f]/.test(token))
    throw new APIError('GHCR returned an invalid authentication token.', 400)

  const tags: string[] = []
  const visited = new Set<string>()
  let nextURL: string | null = INITIAL_TAGS_URL

  for (let page = 0; nextURL && page < MAX_TAG_PAGES; page++) {
    if (visited.has(nextURL)) throw new APIError('GHCR returned a pagination loop.', 400)
    visited.add(nextURL)

    const pageResult = await limitedFetch(nextURL, OTSERVER_GHCR_TAGS_PATH, MAX_TAGS_PAGE_BYTES, {
      fetchImpl,
      headers: { Authorization: `Bearer ${token}` },
      logger: options.logger,
      signal,
    })
    const payload = parseJSON<{ tags?: unknown }>(
      pageResult.body,
      'GHCR returned an invalid tag list response.',
    )
    if (!payload || typeof payload !== 'object' || Array.isArray(payload))
      throw new APIError('GHCR returned an invalid tag list response.', 400)
    if (payload.tags !== null && payload.tags !== undefined) {
      if (!Array.isArray(payload.tags))
        throw new APIError('GHCR returned an invalid tag list response.', 400)
      for (const entry of payload.tags) {
        if (typeof entry !== 'string') continue
        tags.push(entry)
        if (tags.length > MAX_COLLECTED_TAGS)
          throw new APIError('GHCR returned too many tags.', 400)
      }
    }

    try {
      nextURL = parseNextLinkURL(pageResult.headers.get('link'))
    } catch {
      throw new APIError('GHCR returned an unsupported pagination link.', 400)
    }
  }

  if (nextURL) throw new APIError('GHCR returned too many tag pages.', 400)
  return tags
}

export const queueServerReleaseCheck = async (
  req: PayloadRequest,
  scheduled = false,
  options: { env?: ServerReleaseEnv; now?: () => number } = {},
) => {
  const env = options.env ?? process.env
  const now = options.now ?? Date.now
  if (!scheduled) await requireAdmin(req)

  if (isServerReleaseCheckEnvDisabled(env)) {
    if (scheduled) return undefined
    throw new APIError('OTserver release checks are disabled by OTSERVER_RELEASE_CHECKS=off.', 400)
  }

  const current = readCurrentServerVersion(env)
  if (!current) {
    if (scheduled) return undefined
    throw new APIError(
      'OTSERVER_VERSION is not set to a stable release version for this deployment.',
      400,
    )
  }

  try {
    return await inTransaction(req, async () => {
      const settings = await readApplicationSettings(req.payload, req)
      if (settings.events?.serverReleaseNotifications === false) {
        if (scheduled) return undefined
        throw new APIError(
          'OTserver release notifications are disabled in Application settings.',
          400,
        )
      }
      if (
        scheduled &&
        Date.parse(settings.serverReleaseCheck?.requestedAt || '') >
          now() - SERVER_RELEASE_CHECK_INTERVAL_MS
      )
        return undefined

      const pending = await req.payload.find({
        collection: 'payload-jobs',
        depth: 0,
        limit: 1,
        req,
        where: {
          and: [
            { taskSlug: { equals: SERVER_RELEASE_CHECK_TASK } },
            { completedAt: { exists: false } },
            { hasError: { not_equals: true } },
          ],
        },
      })
      if (pending.docs[0]) return pending.docs[0]

      await saveState(req, { requestedAt: new Date(now()).toISOString(), error: null })
      const job = await req.payload.jobs.queue({
        task: SERVER_RELEASE_CHECK_TASK,
        queue: 'maintenance',
        input: { version: 1 },
        req,
      })
      await saveState(req, { jobID: String(job.id) })
      await writeAudit({
        action: 'custom',
        req,
        targetCollection: 'application-settings',
        after: {
          id: 'server-release-check',
          name: 'OTserver release check requested',
          jobID: String(job.id),
          scheduled,
        },
      })
      return job
    })
  } catch (error) {
    if ([11000, 112].includes((error as { code?: number }).code || 0))
      throw new APIError(
        'Another release check was requested at the same time. Refresh the status and try again.',
        409,
      )
    throw error
  }
}

export const scheduleServerReleaseCheck = async (
  payload: Payload,
  options: { env?: ServerReleaseEnv; now?: () => number } = {},
) => queueServerReleaseCheck(await systemRequest(payload), true, options)

export const executeServerReleaseCheck = async (
  payload: Payload,
  options: ServerReleaseCheckOptions = {},
): Promise<ServerReleaseCheckResult> => {
  const env = options.env ?? process.env
  const now = options.now ?? Date.now
  const current = readCurrentServerVersion(env)

  if (isServerReleaseCheckEnvDisabled(env) || !current) {
    return {
      currentVersion: current?.normalized ?? null,
      latestVersion: null,
      status: 'skipped',
      updateAvailable: false,
    }
  }

  const req = await systemRequest(payload)
  const initial = await readApplicationSettings(payload, req)
  if (initial.events?.serverReleaseNotifications === false) {
    return {
      currentVersion: current.normalized,
      latestVersion: null,
      status: 'skipped',
      updateAvailable: false,
    }
  }

  const checkedAt = new Date(now()).toISOString()
  try {
    const tags = await fetchGhcrTags({
      fetchImpl: options.fetchImpl,
      logger: payload.logger,
    })
    const newer = findLatestServerRelease(current, tags)
    const highest = findHighestServerVersion(tags)
    const latestVersion = newer?.normalized ?? highest?.normalized ?? null

    const committed = await inTransaction(req, async () => {
      const settings = await readApplicationSettings(payload, req)
      if (settings.events?.serverReleaseNotifications === false) {
        return {
          createdEvent: undefined as EventDocument | undefined,
          result: {
            currentVersion: current.normalized,
            latestVersion: null,
            status: 'skipped' as const,
            updateAvailable: false,
          },
        }
      }

      if (
        newer &&
        shouldNotifyServerRelease(newer, settings.serverReleaseCheck?.lastNotifiedVersion)
      ) {
        const eventInput = buildServerReleaseEventInput(current.normalized, newer.normalized)
        const createdEvent = await emitEvent(payload, { ...eventInput, sendEmail: false }, req)
        await saveState(req, {
          lastCheckedAt: checkedAt,
          latestVersion: newer.normalized,
          lastNotifiedVersion: newer.normalized,
          lastNotifiedAt: checkedAt,
          error: null,
        })
        return {
          createdEvent,
          result: {
            currentVersion: current.normalized,
            latestVersion: newer.normalized,
            status: 'notified' as const,
            updateAvailable: true,
          },
        }
      }

      await saveState(req, {
        lastCheckedAt: checkedAt,
        latestVersion,
        error: null,
      })
      return {
        createdEvent: undefined as EventDocument | undefined,
        result: {
          currentVersion: current.normalized,
          latestVersion,
          status: 'checked' as const,
          updateAvailable: Boolean(newer),
        },
      }
    })

    if (committed.createdEvent) {
      try {
        await dispatchEventEmail(payload, committed.createdEvent)
      } catch (error) {
        payload.logger.warn({
          event: 'server-release-check.email-dispatch-failed',
          eventID: committed.createdEvent.id,
          error: safeFailure(error),
        })
      }
    }

    return committed.result
  } catch (error) {
    const failure = [11000, 112].includes((error as { code?: number }).code || 0)
      ? new APIError(
          'Application settings changed during the release check. The check will be retried.',
          503,
        )
      : error
    const message =
      failure instanceof APIError
        ? failure.message.slice(0, 1000)
        : 'OTserver release check failed. Check application logs.'
    await inTransaction(req, async () => {
      const settings = await readApplicationSettings(payload, req)
      if (settings.events?.serverReleaseNotifications !== false)
        await saveState(req, { lastCheckedAt: checkedAt, error: message })
    }).catch((stateError) =>
      payload.logger.warn({
        event: 'server-release-check.status-write-failed',
        error: safeFailure(stateError),
      }),
    )
    payload.logger.warn({
      event: 'server-release-check.failed',
      error: safeFailure(failure),
    })
    throw failure
  }
}

export const getServerReleaseStatus: PayloadHandler = async (req) => {
  await requireAdmin(req)
  const settings = await readApplicationSettings(req.payload, req)
  const job = settings.serverReleaseCheck?.jobID
    ? await req.payload.findByID({
        collection: 'payload-jobs',
        id: settings.serverReleaseCheck.jobID,
        depth: 0,
        overrideAccess: false,
        disableErrors: true,
        req,
      })
    : undefined
  const envDisabled = isServerReleaseCheckEnvDisabled()
  return Response.json(
    {
      currentVersion: readCurrentServerVersion()?.normalized ?? null,
      enabled: !envDisabled && settings.events?.serverReleaseNotifications !== false,
      envDisabled,
      packageURL: OTSERVER_PACKAGE_URL,
      ...(settings.serverReleaseCheck || {}),
      active: Boolean(job && !job.completedAt && !job.hasError),
      processing: Boolean(job?.processing),
    },
    { headers: { 'Cache-Control': 'private, no-store' } },
  )
}

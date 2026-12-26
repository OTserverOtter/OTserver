import { randomBytes, randomUUID } from 'node:crypto'
import net from 'node:net'
import tls from 'node:tls'
import type { EmailAdapter, SendEmailOptions } from 'payload'
import { DEFAULT_EMAIL_FROM_NAME, readEmailSettings } from '../../application/settings'

export type SmtpConfig = {
  host: string
  port: number
  secure: boolean
  requireTLS: boolean
  username?: string
  password?: string | null
  timeoutMs?: number
  tlsOptions?: tls.ConnectionOptions
  ehloHost?: string
}

export type SmtpSendResult = {
  messageId: string
  accepted: string[]
}

export type EmailSendResult =
  | { sent: false; skipped: true; reason: 'disabled' }
  | { sent: true; skipped: false; messageId: string; accepted: string[] }

export type SettingsEmailAdapterOptions = {
  sendSmtp?: (config: SmtpConfig, message: SendEmailOptions) => Promise<SmtpSendResult>
  tlsOptions?: tls.ConnectionOptions
  timeoutMs?: number
}

type Mailbox = {
  address: string
  name?: string
}

const DEFAULT_SMTP_TIMEOUT_MS = 15_000
const MAX_RESPONSE_BYTES = 64 * 1024
const HEADER_CONTROL_CHARS = /[\r\n\0]/
const NON_ASCII = /[^\x20-\x7e]/

const assertNoControlChars = (value: string, label: string) => {
  if (HEADER_CONTROL_CHARS.test(value))
    throw new Error(`${label} cannot contain line breaks or control characters.`)
}

const parseMailboxString = (raw: string, label: string): Mailbox[] => {
  assertNoControlChars(raw, label)
  const parts = raw
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
  return parts.map((part) => {
    const angleMatch = /^(.*)<([^<>]+)>$/.exec(part)
    if (angleMatch) {
      const name = angleMatch[1].trim().replace(/^"(.*)"$/, '$1')
      const address = angleMatch[2].trim()
      return validateMailbox({ address, ...(name ? { name } : {}) }, label)
    }
    return validateMailbox({ address: part }, label)
  })
}

const validateMailbox = (mailbox: Mailbox, label: string): Mailbox => {
  assertNoControlChars(mailbox.address, label)
  if (mailbox.name !== undefined) assertNoControlChars(mailbox.name, label)
  const address = mailbox.address.trim()
  if (!address || /[\s<>]/.test(address) || !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(address))
    throw new Error(`Invalid ${label} email address.`)
  const name = mailbox.name?.trim()
  return name ? { address, name } : { address }
}

const normalizeAddressList = (input: unknown, label: string): Mailbox[] => {
  if (input == null) return []
  if (typeof input === 'string') return parseMailboxString(input, label)
  if (Array.isArray(input)) return input.flatMap((item) => normalizeAddressList(item, label))
  if (typeof input === 'object' && 'address' in input && typeof input.address === 'string') {
    const name = 'name' in input && typeof input.name === 'string' ? input.name : undefined
    return [validateMailbox({ address: input.address, name }, label)]
  }
  throw new Error(`Unsupported ${label} address format.`)
}

const encodeHeaderValue = (value: string): string => {
  if (!NON_ASCII.test(value)) return value
  return `=?UTF-8?B?${Buffer.from(value, 'utf8').toString('base64')}?=`
}

const formatMailbox = ({ address, name }: Mailbox): string => {
  if (!name) return `<${address}>`
  if (NON_ASCII.test(name)) return `${encodeHeaderValue(name)} <${address}>`
  const escaped = name.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
  return `"${escaped}" <${address}>`
}

const toUtf8String = (value: unknown): string | undefined => {
  if (value == null) return undefined
  if (typeof value === 'string') return value
  if (Buffer.isBuffer(value)) return value.toString('utf8')
  if (value instanceof Uint8Array) return Buffer.from(value).toString('utf8')
  return String(value)
}

const encodeBase64Body = (content: string): string => {
  const normalized = content.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\n/g, '\r\n')
  const encoded = Buffer.from(normalized, 'utf8').toString('base64')
  const lines: string[] = []
  for (let offset = 0; offset < encoded.length; offset += 76)
    lines.push(encoded.slice(offset, offset + 76))
  return lines.join('\r\n')
}

export const dotStuffSmtpPayload = (payload: string): string =>
  payload.replace(/(^|\r\n)\./g, '$1..')

export const buildMimeMessage = (
  message: SendEmailOptions,
  defaultFrom: Mailbox,
  ehloHost: string,
): { from: Mailbox; recipients: Mailbox[]; messageId: string; raw: string } => {
  const fromList = normalizeAddressList(message.from, 'From')
  const from = fromList[0] ?? validateMailbox(defaultFrom, 'From')
  const to = normalizeAddressList(message.to, 'To')
  const cc = normalizeAddressList(message.cc, 'Cc')
  const bcc = normalizeAddressList(message.bcc, 'Bcc')
  const replyTo = normalizeAddressList(message.replyTo, 'Reply-To')

  const seen = new Set<string>()
  const recipients: Mailbox[] = []
  for (const mailbox of [...to, ...cc, ...bcc]) {
    const key = mailbox.address.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    recipients.push(mailbox)
  }
  if (!recipients.length) throw new Error('At least one email recipient is required.')

  const subject = message.subject == null ? '' : String(message.subject)
  assertNoControlChars(subject, 'Subject')

  const domain = ehloHost || from.address.split('@')[1] || 'otserver.local'
  const messageId = `<${randomUUID()}@${domain}>`
  const headers: string[] = [
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: ${messageId}`,
    `From: ${formatMailbox(from)}`,
  ]
  if (to.length) headers.push(`To: ${to.map(formatMailbox).join(', ')}`)
  if (cc.length) headers.push(`Cc: ${cc.map(formatMailbox).join(', ')}`)
  if (replyTo.length) headers.push(`Reply-To: ${replyTo.map(formatMailbox).join(', ')}`)
  headers.push(`Subject: ${encodeHeaderValue(subject)}`)
  headers.push('MIME-Version: 1.0')

  const text = toUtf8String(message.text)
  const html = toUtf8String(message.html)
  let body: string

  if (text !== undefined && html !== undefined) {
    const boundary = `----=_OTserver_${randomBytes(12).toString('hex')}`
    headers.push(`Content-Type: multipart/alternative; boundary="${boundary}"`)
    body = [
      `--${boundary}`,
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      encodeBase64Body(text),
      `--${boundary}`,
      'Content-Type: text/html; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      encodeBase64Body(html),
      `--${boundary}--`,
    ].join('\r\n')
  } else if (html !== undefined) {
    headers.push('Content-Type: text/html; charset=utf-8')
    headers.push('Content-Transfer-Encoding: base64')
    body = encodeBase64Body(html)
  } else {
    headers.push('Content-Type: text/plain; charset=utf-8')
    headers.push('Content-Transfer-Encoding: base64')
    body = encodeBase64Body(text ?? '')
  }

  return {
    from,
    recipients,
    messageId,
    raw: `${headers.join('\r\n')}\r\n\r\n${body}`,
  }
}

type SmtpReply = {
  code: number
  lines: string[]
}

const waitForSocket = (
  socket: net.Socket | tls.TLSSocket,
  readyEvent: 'connect' | 'secureConnect',
  timeoutMs: number,
  timeoutMessage: string,
) =>
  new Promise<void>((resolve, reject) => {
    const onReady = () => {
      cleanup()
      resolve()
    }
    const onError = (error: Error) => {
      cleanup()
      socket.destroy()
      reject(error)
    }
    const onTimeout = () => {
      cleanup()
      socket.destroy()
      reject(new Error(timeoutMessage))
    }
    const cleanup = () => {
      socket.off(readyEvent, onReady)
      socket.off('error', onError)
      socket.off('timeout', onTimeout)
    }
    socket.setTimeout(timeoutMs)
    socket.once(readyEvent, onReady)
    socket.once('error', onError)
    socket.once('timeout', onTimeout)
  })

class SmtpConnection {
  private socket: net.Socket | tls.TLSSocket
  private buffer = ''
  private pendingLines: string[] = []
  private waiter: { resolve: (reply: SmtpReply) => void; reject: (error: Error) => void } | null =
    null
  private closedError: Error | null = null
  private readonly timeoutMs: number

  constructor(socket: net.Socket | tls.TLSSocket, timeoutMs: number) {
    this.socket = socket
    this.timeoutMs = timeoutMs
    this.attach(socket)
  }

  private onData = (chunk: Buffer | string) => {
    this.buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8')
    if (Buffer.byteLength(this.buffer, 'utf8') > MAX_RESPONSE_BYTES) {
      this.fail(new Error('SMTP server response exceeded the maximum size limit.'))
      return
    }
    this.drainBuffer()
  }

  private onError = (error: Error) => {
    this.fail(error)
  }

  private onTimeout = () => {
    this.fail(new Error('SMTP connection timed out.'))
  }

  private onClose = () => {
    this.fail(new Error('SMTP connection closed unexpectedly.'))
  }

  private attach(socket: net.Socket | tls.TLSSocket) {
    socket.setTimeout(this.timeoutMs)
    socket.on('data', this.onData)
    socket.on('error', this.onError)
    socket.on('timeout', this.onTimeout)
    socket.on('close', this.onClose)
  }

  private detach(socket: net.Socket | tls.TLSSocket) {
    socket.off('data', this.onData)
    socket.off('error', this.onError)
    socket.off('timeout', this.onTimeout)
    socket.off('close', this.onClose)
  }

  private fail(error: Error) {
    if (!this.closedError) this.closedError = error
    if (this.waiter) {
      const { reject } = this.waiter
      this.waiter = null
      reject(error)
    }
    if (!this.socket.destroyed) this.socket.destroy()
  }

  private drainBuffer() {
    for (;;) {
      const idx = this.buffer.indexOf('\n')
      if (idx === -1) return
      const line = this.buffer.slice(0, idx).replace(/\r$/, '')
      this.buffer = this.buffer.slice(idx + 1)
      if (!line) continue
      this.pendingLines.push(line)
      if (this.waiter) {
        try {
          const reply = this.tryConsumeReply()
          if (reply) {
            const { resolve } = this.waiter
            this.waiter = null
            resolve(reply)
            return
          }
        } catch (error) {
          this.fail(error instanceof Error ? error : new Error(String(error)))
          return
        }
      }
    }
  }

  private tryConsumeReply(): SmtpReply | null {
    const collected: string[] = []
    for (let index = 0; index < this.pendingLines.length; index++) {
      const line = this.pendingLines[index]
      const match = /^(\d{3})([ -]?)(.*)$/.exec(line)
      if (!match) {
        this.pendingLines.splice(0, index + 1)
        throw new Error(`Malformed SMTP server response: ${line.slice(0, 120)}`)
      }
      const code = Number(match[1])
      const sep = match[2]
      collected.push(match[3])
      if (sep !== '-') {
        this.pendingLines.splice(0, index + 1)
        return { code, lines: collected }
      }
    }
    return null
  }

  readReply(): Promise<SmtpReply> {
    if (this.pendingLines.length) {
      try {
        const reply = this.tryConsumeReply()
        if (reply) return Promise.resolve(reply)
      } catch (error) {
        return Promise.reject(error)
      }
    }
    if (this.closedError) return Promise.reject(this.closedError)
    return new Promise<SmtpReply>((resolve, reject) => {
      this.waiter = { resolve, reject }
    })
  }

  async write(data: string): Promise<void> {
    if (this.closedError) throw this.closedError
    await new Promise<void>((resolve, reject) => {
      this.socket.write(data, 'utf8', (error) => {
        if (error) reject(error)
        else resolve()
      })
    })
  }

  async command(line: string, expectedCodes: number[], label: string): Promise<SmtpReply> {
    await this.write(`${line}\r\n`)
    const reply = await this.readReply()
    if (!expectedCodes.includes(reply.code))
      throw new Error(`SMTP ${label} failed with status ${reply.code}.`)
    return reply
  }

  async upgradeToTls(host: string, tlsOptions?: tls.ConnectionOptions): Promise<void> {
    const plain = this.socket
    this.detach(plain)
    const secureSocket = tls.connect({
      ...tlsOptions,
      socket: plain,
      servername: net.isIP(host) ? undefined : host,
    })
    await waitForSocket(
      secureSocket,
      'secureConnect',
      this.timeoutMs,
      'SMTP STARTTLS handshake timed out.',
    )
    this.socket = secureSocket
    this.attach(secureSocket)
  }

  close() {
    this.detach(this.socket)
    if (!this.socket.destroyed) this.socket.destroy()
  }
}

const openSocket = async (
  config: SmtpConfig,
  timeoutMs: number,
): Promise<net.Socket | tls.TLSSocket> => {
  const socket = config.secure
    ? tls.connect({
        ...config.tlsOptions,
        host: config.host,
        port: config.port,
        servername: net.isIP(config.host) ? undefined : config.host,
      })
    : net.createConnection({ host: config.host, port: config.port })

  await waitForSocket(
    socket,
    config.secure ? 'secureConnect' : 'connect',
    timeoutMs,
    'SMTP connection timed out.',
  )
  return socket
}

const parseCapabilities = (lines: string[]) => {
  let startTls = false
  const authMethods = new Set<string>()
  for (const line of lines.slice(1)) {
    const upper = line.trim().toUpperCase()
    if (upper === 'STARTTLS') startTls = true
    const authMatch = /^AUTH[ =](.+)$/.exec(upper)
    if (authMatch) {
      for (const method of authMatch[1].split(/\s+/)) if (method) authMethods.add(method)
    }
  }
  return { startTls, authMethods }
}

export const sendSmtpMessage = async (
  config: SmtpConfig,
  message: SendEmailOptions,
): Promise<SmtpSendResult> => {
  assertNoControlChars(config.host, 'SMTP host')
  if (!config.host.trim()) throw new Error('SMTP host is required.')
  if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535)
    throw new Error('SMTP port must be a valid TCP port.')
  if (config.username !== undefined) assertNoControlChars(config.username, 'SMTP username')
  if (config.password) assertNoControlChars(config.password, 'SMTP password')

  const ehloHost = config.ehloHost?.trim() || 'otserver.local'
  assertNoControlChars(ehloHost, 'EHLO host')

  const fallbackFrom: Mailbox = {
    address: 'noreply@otserver.local',
    name: DEFAULT_EMAIL_FROM_NAME,
  }
  const defaultFrom =
    typeof message.from === 'string'
      ? (parseMailboxString(message.from, 'From')[0] ?? fallbackFrom)
      : message.from && typeof message.from === 'object' && 'address' in message.from
        ? validateMailbox(message.from, 'From')
        : fallbackFrom
  const mime = buildMimeMessage(message, defaultFrom, ehloHost)

  const timeoutMs = config.timeoutMs ?? DEFAULT_SMTP_TIMEOUT_MS
  const socket = await openSocket(config, timeoutMs)
  const conn = new SmtpConnection(socket, timeoutMs)

  try {
    const greeting = await conn.readReply()
    if (greeting.code !== 220) throw new Error(`SMTP greeting failed with status ${greeting.code}.`)

    let ehlo = await conn.command(`EHLO ${ehloHost}`, [250], 'EHLO')
    let caps = parseCapabilities(ehlo.lines)

    if (!config.secure) {
      if (caps.startTls) {
        await conn.command('STARTTLS', [220], 'STARTTLS')
        await conn.upgradeToTls(config.host, config.tlsOptions)
        ehlo = await conn.command(`EHLO ${ehloHost}`, [250], 'EHLO')
        caps = parseCapabilities(ehlo.lines)
      } else if (config.requireTLS) {
        throw new Error('SMTP server does not support STARTTLS.')
      }
    }

    if (config.username) {
      if (!config.password) throw new Error('SMTP password is not configured.')
      if (caps.authMethods.has('PLAIN') || caps.authMethods.size === 0) {
        const token = Buffer.from(`\0${config.username}\0${config.password}`, 'utf8').toString(
          'base64',
        )
        await conn.command(`AUTH PLAIN ${token}`, [235], 'AUTH PLAIN')
      } else if (caps.authMethods.has('LOGIN')) {
        await conn.command('AUTH LOGIN', [334], 'AUTH LOGIN')
        await conn.command(
          Buffer.from(config.username, 'utf8').toString('base64'),
          [334],
          'AUTH LOGIN username',
        )
        await conn.command(
          Buffer.from(config.password, 'utf8').toString('base64'),
          [235],
          'AUTH LOGIN password',
        )
      } else {
        throw new Error('SMTP server does not support PLAIN or LOGIN authentication.')
      }
    }

    await conn.command(`MAIL FROM:<${mime.from.address}>`, [250], 'MAIL FROM')
    for (const recipient of mime.recipients)
      await conn.command(`RCPT TO:<${recipient.address}>`, [250, 251], 'RCPT TO')

    await conn.command('DATA', [354], 'DATA')
    await conn.write(`${dotStuffSmtpPayload(mime.raw)}\r\n.\r\n`)
    const dataReply = await conn.readReply()
    if (dataReply.code !== 250) throw new Error(`SMTP DATA failed with status ${dataReply.code}.`)

    await conn.command('QUIT', [221], 'QUIT').catch(() => {})
    return {
      messageId: mime.messageId,
      accepted: mime.recipients.map((recipient) => recipient.address),
    }
  } finally {
    conn.close()
  }
}

export const createSettingsEmailAdapter =
  (options: SettingsEmailAdapterOptions = {}): EmailAdapter<EmailSendResult> =>
  ({ payload }) => ({
    name: 'otserver-settings-smtp',
    defaultFromAddress: 'noreply@otserver.local',
    defaultFromName: DEFAULT_EMAIL_FROM_NAME,
    sendEmail: async (message: SendEmailOptions): Promise<EmailSendResult> => {
      const settings = await readEmailSettings(payload)
      if (!settings.enabled) {
        payload.logger.info({
          event: 'email.skipped',
          reason: 'disabled',
          subject: typeof message.subject === 'string' ? message.subject : undefined,
        })
        return { sent: false, skipped: true, reason: 'disabled' }
      }
      if (!settings.host || !settings.fromAddress) {
        throw new Error(
          'Email delivery is enabled, but SMTP host or From address is not configured.',
        )
      }
      const transport = options.sendSmtp ?? sendSmtpMessage
      const result = await transport(
        {
          host: settings.host,
          port: settings.port,
          secure: settings.secure,
          requireTLS: settings.requireTLS,
          username: settings.username || undefined,
          password: settings.password,
          timeoutMs: options.timeoutMs,
          tlsOptions: options.tlsOptions,
        },
        {
          ...message,
          from: message.from ?? {
            name: settings.fromName || DEFAULT_EMAIL_FROM_NAME,
            address: settings.fromAddress,
          },
        },
      )
      return { sent: true, skipped: false, ...result }
    },
  })

export const settingsEmailAdapter = createSettingsEmailAdapter()

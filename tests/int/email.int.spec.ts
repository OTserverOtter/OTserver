import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import tls from 'node:tls'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  decryptEmailPassword,
  encryptEmailPassword,
  readEmailSettings,
  readEventRetentionDays,
  validateEmailAddress,
  validateEmailHeaderText,
  validateEmailPort,
  validateEventRetentionDays,
  validateSmtpHost,
} from '../../src/application/settings'
import {
  buildMimeMessage,
  createSettingsEmailAdapter,
  dotStuffSmtpPayload,
  sendSmtpMessage,
  settingsEmailAdapter,
} from '../../src/integrations/payload/email'

type MockSmtpOptions = {
  greeting?: string
  ehloCapabilities?: string[]
  ehloCapabilitiesAfterTls?: string[]
  tlsCert?: { key: Buffer; cert: Buffer }
  implicitTls?: boolean
  rejectCommand?: { prefix: string; response: string }
  rejectData?: string
  malformedGreeting?: string
  oversizedGreeting?: boolean
  dropAfterConnect?: boolean
  stallAfterConnect?: boolean
  stallStartTls?: boolean
  authRejectCode?: number
}

type CapturedSession = {
  commands: string[]
  data: string
  upgradedToTls: boolean
}

const startMockSmtpServer = async (options: MockSmtpOptions = {}) => {
  const sessions: CapturedSession[] = []

  const attachSession = (rawSocket: net.Socket | tls.TLSSocket, alreadyTls: boolean) => {
    const session: CapturedSession = { commands: [], data: '', upgradedToTls: alreadyTls }
    sessions.push(session)

    if (options.dropAfterConnect) {
      rawSocket.destroy()
      return
    }
    if (options.stallAfterConnect) return
    if (options.oversizedGreeting) {
      rawSocket.write(`220 ${'A'.repeat(70 * 1024)}\r\n`)
      return
    }
    if (options.malformedGreeting) {
      rawSocket.write(`${options.malformedGreeting}\r\n`)
      return
    }

    let socket: net.Socket | tls.TLSSocket = rawSocket
    let buffer = ''
    let inData = false
    let authLoginStep = 0
    let dataBuffer = ''

    const write = (line: string) => {
      if (!socket.destroyed) socket.write(`${line}\r\n`)
    }

    const handleLine = (line: string) => {
      if (inData) {
        if (line === '.') {
          inData = false
          session.data = dataBuffer
          dataBuffer = ''
          write(options.rejectData ?? '250 2.0.0 OK queued')
        } else {
          const unstuffed = line.startsWith('..') ? line.slice(1) : line
          dataBuffer += (dataBuffer ? '\r\n' : '') + unstuffed
        }
        return
      }

      session.commands.push(line)

      if (authLoginStep === 1) {
        authLoginStep = 2
        write('334 UGFzc3dvcmQ6')
        return
      }
      if (authLoginStep === 2) {
        authLoginStep = 0
        write(options.authRejectCode ? `${options.authRejectCode} Auth failed` : '235 2.7.0 OK')
        return
      }

      const upper = line.toUpperCase()
      if (options.rejectCommand && upper.startsWith(options.rejectCommand.prefix.toUpperCase())) {
        write(options.rejectCommand.response)
        return
      }

      if (upper.startsWith('EHLO ')) {
        const caps = session.upgradedToTls
          ? (options.ehloCapabilitiesAfterTls ?? options.ehloCapabilities ?? ['SIZE 10485760'])
          : (options.ehloCapabilities ?? ['SIZE 10485760'])
        if (caps.length === 0) {
          write('250 localhost')
        } else {
          write('250-localhost')
          for (let i = 0; i < caps.length; i++) {
            const prefix = i === caps.length - 1 ? '250 ' : '250-'
            write(`${prefix}${caps[i]}`)
          }
        }
        return
      }

      if (upper === 'STARTTLS') {
        if (!options.tlsCert) {
          write('454 TLS unavailable')
          return
        }
        write('220 2.0.0 Ready to start TLS')
        socket.removeListener('data', onData)
        if (options.stallStartTls) return
        const tlsSocket = new tls.TLSSocket(socket as net.Socket, {
          isServer: true,
          key: options.tlsCert.key,
          cert: options.tlsCert.cert,
        })
        socket = tlsSocket
        session.upgradedToTls = true
        tlsSocket.on('data', onData)
        tlsSocket.on('error', () => {})
        return
      }

      if (upper.startsWith('AUTH PLAIN ')) {
        write(options.authRejectCode ? `${options.authRejectCode} Auth failed` : '235 2.7.0 OK')
        return
      }
      if (upper === 'AUTH LOGIN') {
        authLoginStep = 1
        write('334 VXNlcm5hbWU6')
        return
      }
      if (upper.startsWith('MAIL FROM:')) {
        write('250 2.1.0 OK')
        return
      }
      if (upper.startsWith('RCPT TO:')) {
        write('250 2.1.5 OK')
        return
      }
      if (upper === 'DATA') {
        inData = true
        write('354 End data with <CR><LF>.<CR><LF>')
        return
      }
      if (upper === 'QUIT') {
        write('221 2.0.0 Bye')
        socket.end()
        return
      }
      write('500 Unknown command')
    }

    const onData = (chunk: Buffer) => {
      buffer += chunk.toString('utf8')
      for (;;) {
        const idx = buffer.indexOf('\n')
        if (idx === -1) break
        const line = buffer.slice(0, idx).replace(/\r$/, '')
        buffer = buffer.slice(idx + 1)
        handleLine(line)
      }
    }

    socket.on('data', onData)
    socket.on('error', () => {})
    write(options.greeting ?? '220 localhost ESMTP ready')
  }

  const server = options.implicitTls
    ? tls.createServer({ key: options.tlsCert!.key, cert: options.tlsCert!.cert }, (socket) =>
        attachSession(socket, true),
      )
    : net.createServer((socket) => attachSession(socket, false))

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const address = server.address() as net.AddressInfo
  return {
    port: address.port,
    sessions,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  }
}

describe('email encryption, validation, SMTP transport, and Payload email adapter', () => {
  let certDir = ''
  let tlsCert: { key: Buffer; cert: Buffer }

  beforeAll(() => {
    certDir = mkdtempSync(path.join(os.tmpdir(), 'otserver-smtp-test-'))
    const keyPath = path.join(certDir, 'key.pem')
    const certPath = path.join(certDir, 'cert.pem')
    execFileSync('openssl', [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=DNS:localhost,IP:127.0.0.1',
    ])
    tlsCert = {
      key: readFileSync(keyPath),
      cert: readFileSync(certPath),
    }
  })

  afterAll(() => {
    if (certDir) rmSync(certDir, { recursive: true, force: true })
  })

  beforeEach(() => {
    vi.stubEnv('OTSERVER_SECRET', 'test-secret-material-for-email-encryption')
    vi.stubEnv('OTSERVER_EMAIL_ENCRYPTION_KEY', '')
  })

  afterEach(() => {
    vi.unstubAllEnvs()
  })

  it('encrypts and decrypts SMTP passwords using OTSERVER_SECRET and optional OTSERVER_EMAIL_ENCRYPTION_KEY', () => {
    expect(decryptEmailPassword(null)).toBeNull()
    expect(decryptEmailPassword(undefined)).toBeNull()
    expect(decryptEmailPassword('')).toBeNull()

    const fromSecret = encryptEmailPassword('s3cr3t-pass!')
    expect(fromSecret.startsWith('v1:secret.')).toBe(true)
    expect(fromSecret).not.toContain('s3cr3t-pass!')
    expect(decryptEmailPassword(fromSecret)).toBe('s3cr3t-pass!')

    const customHex = 'a'.repeat(64)
    vi.stubEnv('OTSERVER_EMAIL_ENCRYPTION_KEY', customHex)
    const fromCustom = encryptEmailPassword('custom-key-pass')
    expect(fromCustom.startsWith('v1:email.')).toBe(true)
    expect(decryptEmailPassword(fromCustom)).toBe('custom-key-pass')
    // Older ciphertexts encrypted under OTSERVER_SECRET remain readable after setting the custom key.
    expect(decryptEmailPassword(fromSecret)).toBe('s3cr3t-pass!')

    // Reject invalid encryption inputs and missing/invalid keys.
    expect(() => encryptEmailPassword('')).toThrow(/valid SMTP password/i)
    expect(() => encryptEmailPassword('bad\r\npass')).toThrow(/valid SMTP password/i)
    expect(() => encryptEmailPassword('x'.repeat(513))).toThrow(/valid SMTP password/i)

    vi.stubEnv('OTSERVER_EMAIL_ENCRYPTION_KEY', 'not-64-hex')
    expect(() => encryptEmailPassword('ok')).toThrow(/invalid or not configured/i)
    expect(() => decryptEmailPassword(fromCustom)).toThrow(/invalid or not configured/i)

    vi.stubEnv('OTSERVER_EMAIL_ENCRYPTION_KEY', '')
    vi.stubEnv('OTSERVER_SECRET', '')
    expect(() => encryptEmailPassword('ok')).toThrow(/not configured/i)

    vi.stubEnv('OTSERVER_SECRET', 'test-secret-material-for-email-encryption')
    expect(() => decryptEmailPassword('broken')).toThrow(/unsupported format/i)
    expect(() => decryptEmailPassword('v2:secret.aa.bb.cc')).toThrow(/unsupported format/i)
    expect(() => decryptEmailPassword('v1:secret..bb.cc')).toThrow(/unsupported format/i)

    // Tampered ciphertext fails authentication tag check.
    const parts = fromSecret.split('.')
    const tampered = [parts[0], parts[1], parts[2], 'AAAA'].join('.')
    expect(() => decryptEmailPassword(tampered)).toThrow(/could not be decrypted/i)
  })

  it('validates event retention and email settings inputs cleanly', async () => {
    expect(validateEventRetentionDays(1)).toBe(true)
    expect(validateEventRetentionDays(14)).toBe(true)
    expect(validateEventRetentionDays(3650)).toBe(true)
    for (const bad of [0, -1, 1.5, 3651, '14', null])
      expect(validateEventRetentionDays(bad)).not.toBe(true)

    expect(validateEmailPort(null)).toBe(true)
    expect(validateEmailPort(undefined)).toBe(true)
    expect(validateEmailPort(587)).toBe(true)
    for (const bad of [0, 65536, 25.5, '587']) expect(validateEmailPort(bad)).not.toBe(true)

    expect(validateEmailAddress(null)).toBe(true)
    expect(validateEmailAddress('')).toBe(true)
    expect(validateEmailAddress('alerts@otserver.org')).toBe(true)
    for (const bad of [123, 'bad@host\r\n', 'not-an-email', `${'a'.repeat(250)}@x.io`])
      expect(validateEmailAddress(bad)).not.toBe(true)

    expect(validateSmtpHost(null)).toBe(true)
    expect(validateSmtpHost('')).toBe(true)
    expect(validateSmtpHost('smtp.otserver.org')).toBe(true)
    for (const bad of [123, 'smtp.example\n', 'smtp host', 'a'.repeat(256)])
      expect(validateSmtpHost(bad)).not.toBe(true)

    const checkName = validateEmailHeaderText('From name', 20)
    expect(checkName(null)).toBe(true)
    expect(checkName('')).toBe(true)
    expect(checkName('OTserver Alerts')).toBe(true)
    expect(checkName(42)).not.toBe(true)
    expect(checkName('Bad\r\nHeader')).not.toBe(true)
    expect(checkName('x'.repeat(21))).not.toBe(true)

    // Readers
    let saved: Record<string, unknown> = {}
    const payload = { findGlobal: vi.fn(async () => saved) }
    await expect(readEventRetentionDays(payload as never)).resolves.toBe(14)
    saved = { events: { retentionDays: 30 } }
    await expect(readEventRetentionDays(payload as never)).resolves.toBe(30)
    saved = { events: { retentionDays: 0 } }
    await expect(readEventRetentionDays(payload as never)).rejects.toThrow(/Event retention/i)

    saved = {}
    await expect(readEmailSettings(payload as never)).resolves.toEqual({
      enabled: false,
      fromName: 'OTserver',
      fromAddress: '',
      host: '',
      port: 587,
      secure: false,
      requireTLS: true,
      username: '',
      password: null,
      configured: false,
    })

    const encrypted = encryptEmailPassword('smtp-secret')
    saved = {
      email: {
        enabled: true,
        fromName: ' Plant Alerts ',
        fromAddress: ' alerts@plant.local ',
        host: ' mail.plant.local ',
        port: 465,
        secure: true,
        requireTLS: false,
        username: ' notifier ',
        smtpPasswordCredential: encrypted,
        smtpPasswordConfigured: true,
      },
    }
    await expect(readEmailSettings(payload as never)).resolves.toEqual({
      enabled: true,
      fromName: 'Plant Alerts',
      fromAddress: 'alerts@plant.local',
      host: 'mail.plant.local',
      port: 465,
      secure: true,
      requireTLS: false,
      username: 'notifier',
      password: 'smtp-secret',
      configured: true,
    })

    saved = { email: { port: 70000 } }
    await expect(readEmailSettings(payload as never)).rejects.toThrow(/SMTP port/i)
  })

  it('builds RFC-compliant MIME messages, dot-stuffs payloads, and rejects header injection', () => {
    expect(dotStuffSmtpPayload('.leading\r\n.second\r\nnormal')).toBe(
      '..leading\r\n..second\r\nnormal',
    )

    const multipart = buildMimeMessage(
      {
        from: { name: 'OT "Alert" \\ Bot', address: 'alerts@otserver.org' },
        to: ['Alice <alice@example.test>, bob@example.test'],
        cc: { name: 'Üser', address: 'cc@example.test' },
        bcc: ['secret@example.test', 'ALICE@example.test'],
        replyTo: 'reply@example.test',
        subject: 'Alärm: PLC offline',
        text: Buffer.from('Line 1\nLine 2'),
        html: new Uint8Array(Buffer.from('<p>Line 1</p>')),
      },
      { name: 'Default', address: 'default@otserver.org' },
      'otserver.org',
    )

    expect(multipart.recipients.map((r) => r.address)).toEqual([
      'alice@example.test',
      'bob@example.test',
      'cc@example.test',
      'secret@example.test',
    ])
    expect(multipart.raw).toContain('From: "OT \\"Alert\\" \\\\ Bot" <alerts@otserver.org>')
    expect(multipart.raw).toContain('Subject: =?UTF-8?B?')
    expect(multipart.raw).toContain('Reply-To: <reply@example.test>')
    expect(multipart.raw).toContain('Content-Type: multipart/alternative; boundary=')
    expect(multipart.raw).not.toContain('secret@example.test')

    const htmlOnly = buildMimeMessage(
      { to: 'ops@example.test', subject: 'HTML only', html: '<b>Hello</b>' },
      { address: 'noreply@otserver.org' },
      'otserver.org',
    )
    expect(htmlOnly.raw).toContain('Content-Type: text/html; charset=utf-8')

    const textOnly = buildMimeMessage(
      { to: 'ops@example.test', text: 'Plain text' },
      { address: 'noreply@otserver.org' },
      '',
    )
    expect(textOnly.raw).toContain('Content-Type: text/plain; charset=utf-8')
    expect(textOnly.messageId).toContain('@otserver.org>')

    const emptyBody = buildMimeMessage(
      { to: 'ops@example.test', subject: 'Empty' },
      { address: 'noreply@otserver.org' },
      'otserver.org',
    )
    expect(emptyBody.raw).toContain('Content-Type: text/plain; charset=utf-8')

    const numericBody = buildMimeMessage(
      { to: 'ops@example.test', text: 12345 as never },
      { address: 'noreply@otserver.org' },
      'otserver.org',
    )
    expect(Buffer.from(numericBody.raw.split('\r\n\r\n')[1], 'base64').toString('utf8')).toBe(
      '12345',
    )

    expect(() =>
      buildMimeMessage({ subject: 'No recipients' }, { address: 'a@b.co' }, 'b.co'),
    ).toThrow(/recipient is required/i)
    expect(() =>
      buildMimeMessage(
        { to: 'ops@example.test', subject: 'Inject\r\nBcc: evil@attacker.test' },
        { address: 'a@b.co' },
        'b.co',
      ),
    ).toThrow(/control characters/i)
    expect(() =>
      buildMimeMessage(
        { to: 'bad\r\n@example.test', subject: 'Hi' },
        { address: 'a@b.co' },
        'b.co',
      ),
    ).toThrow(/control characters/i)
    expect(() =>
      buildMimeMessage({ to: 'not-an-email', subject: 'Hi' }, { address: 'a@b.co' }, 'b.co'),
    ).toThrow(/Invalid To email address/i)
    expect(() =>
      buildMimeMessage(
        { to: { invalid: true } as never, subject: 'Hi' },
        { address: 'a@b.co' },
        'b.co',
      ),
    ).toThrow(/Unsupported To address format/i)
  })

  it('delivers plain SMTP with AUTH PLAIN and dot-stuffing against a local mock server', async () => {
    const server = await startMockSmtpServer({
      ehloCapabilities: ['SIZE 10485760', 'AUTH PLAIN LOGIN'],
    })
    try {
      const result = await sendSmtpMessage(
        {
          host: '127.0.0.1',
          port: server.port,
          secure: false,
          requireTLS: false,
          username: 'otuser',
          password: 'otpassword',
          ehloHost: 'otserver.test',
        },
        {
          from: 'OTserver <noreply@otserver.test>',
          to: 'operator@plant.test',
          subject: 'PLC Alert',
          text: '.starts-with-dot\nnormal line',
        },
      )

      expect(result.accepted).toEqual(['operator@plant.test'])
      expect(result.messageId).toMatch(/^<.+@otserver\.test>$/)
      const session = server.sessions[0]
      expect(session.upgradedToTls).toBe(false)
      expect(session.commands[0]).toBe('EHLO otserver.test')
      const expectedToken = Buffer.from('\0otuser\0otpassword', 'utf8').toString('base64')
      expect(session.commands).toContain(`AUTH PLAIN ${expectedToken}`)
      expect(session.commands).toContain('MAIL FROM:<noreply@otserver.test>')
      expect(session.commands).toContain('RCPT TO:<operator@plant.test>')
      expect(session.commands).toContain('DATA')
      expect(session.commands).toContain('QUIT')
      const bodyBase64 = session.data.split('\r\n\r\n')[1]
      expect(Buffer.from(bodyBase64, 'base64').toString('utf8')).toBe(
        '.starts-with-dot\r\nnormal line',
      )

      const fallbackResult = await sendSmtpMessage(
        {
          host: '127.0.0.1',
          port: server.port,
          secure: false,
          requireTLS: false,
          ehloHost: 'otserver.test',
        },
        {
          from: '   ',
          to: 'operator@plant.test',
          subject: 'Fallback from',
          text: 'Hello',
        },
      )
      expect(fallbackResult.accepted).toEqual(['operator@plant.test'])
      expect(server.sessions[1].commands).toContain('MAIL FROM:<noreply@otserver.local>')
    } finally {
      await server.close()
    }
  })

  it('supports AUTH LOGIN when server advertises LOGIN only', async () => {
    const server = await startMockSmtpServer({
      ehloCapabilities: ['AUTH LOGIN'],
    })
    try {
      const result = await sendSmtpMessage(
        {
          host: '127.0.0.1',
          port: server.port,
          secure: false,
          requireTLS: false,
          username: 'loginuser',
          password: 'loginpass',
        },
        {
          from: { address: 'noreply@otserver.test' },
          to: 'operator@plant.test',
          subject: 'Login test',
          text: 'Hello',
        },
      )
      expect(result.accepted).toEqual(['operator@plant.test'])
      expect(server.sessions[0].commands).toContain('AUTH LOGIN')
      expect(server.sessions[0].commands).toContain(Buffer.from('loginuser').toString('base64'))
      expect(server.sessions[0].commands).toContain(Buffer.from('loginpass').toString('base64'))
    } finally {
      await server.close()
    }
  })

  it('upgrades to TLS via STARTTLS when advertised and required, and rejects when unavailable', async () => {
    const tlsServer = await startMockSmtpServer({
      tlsCert,
      ehloCapabilities: ['STARTTLS'],
      ehloCapabilitiesAfterTls: ['AUTH PLAIN'],
    })
    const plainOnlyServer = await startMockSmtpServer({
      ehloCapabilities: ['SIZE 1024'],
    })
    try {
      const result = await sendSmtpMessage(
        {
          host: 'localhost',
          port: tlsServer.port,
          secure: false,
          requireTLS: true,
          username: 'tlsuser',
          password: 'tlspassword',
          tlsOptions: { ca: tlsCert.cert },
        },
        {
          from: { name: 'OTserver', address: 'noreply@otserver.test' },
          to: 'admin@plant.test',
          subject: 'STARTTLS alert',
          text: 'Encrypted in transit',
        },
      )
      expect(result.accepted).toEqual(['admin@plant.test'])
      expect(tlsServer.sessions[0].upgradedToTls).toBe(true)
      // Must re-issue EHLO after STARTTLS per RFC 3207.
      expect(tlsServer.sessions[0].commands.filter((cmd) => cmd.startsWith('EHLO ')).length).toBe(2)

      // Untrusted self-signed cert fails TLS verification during STARTTLS.
      await expect(
        sendSmtpMessage(
          {
            host: 'localhost',
            port: tlsServer.port,
            secure: false,
            requireTLS: true,
            tlsOptions: { rejectUnauthorized: true },
          },
          {
            from: 'noreply@otserver.test',
            to: 'admin@plant.test',
            subject: 'Untrusted cert',
            text: 'Should fail cert validation',
          },
        ),
      ).rejects.toThrow()

      await expect(
        sendSmtpMessage(
          {
            host: '127.0.0.1',
            port: plainOnlyServer.port,
            secure: false,
            requireTLS: true,
          },
          {
            from: 'noreply@otserver.test',
            to: 'admin@plant.test',
            subject: 'Should fail',
            text: 'No STARTTLS',
          },
        ),
      ).rejects.toThrow(/does not support STARTTLS/i)
    } finally {
      await tlsServer.close()
      await plainOnlyServer.close()
    }
  })

  it('supports implicit TLS (SMTPS) with certificate verification', async () => {
    const smtpsServer = await startMockSmtpServer({
      tlsCert,
      implicitTls: true,
      ehloCapabilities: [],
    })
    try {
      const result = await sendSmtpMessage(
        {
          host: 'localhost',
          port: smtpsServer.port,
          secure: true,
          requireTLS: false,
          tlsOptions: { ca: tlsCert.cert },
        },
        {
          from: 'noreply@otserver.test',
          to: 'admin@plant.test',
          subject: 'SMTPS test',
          text: 'Implicit TLS',
        },
      )
      expect(result.accepted).toEqual(['admin@plant.test'])
      expect(smtpsServer.sessions[0].upgradedToTls).toBe(true)
    } finally {
      await smtpsServer.close()
    }
    // Connecting to a closed port rejects cleanly via socket error handling.
    await expect(
      sendSmtpMessage(
        { host: '127.0.0.1', port: smtpsServer.port, secure: false, requireTLS: false },
        { from: 'noreply@otserver.test', to: 'admin@plant.test', text: 'Closed' },
      ),
    ).rejects.toThrow()
  })

  it('handles SMTP protocol errors, auth errors, timeouts, disconnects, and invalid config safely', async () => {
    await expect(
      sendSmtpMessage(
        { host: '', port: 587, secure: false, requireTLS: false },
        { to: 'a@b.co', text: 'x' },
      ),
    ).rejects.toThrow(/SMTP host is required/i)
    await expect(
      sendSmtpMessage(
        { host: 'smtp.test', port: 0, secure: false, requireTLS: false },
        { to: 'a@b.co', text: 'x' },
      ),
    ).rejects.toThrow(/valid TCP port/i)

    // Missing password when username set
    const authServer = await startMockSmtpServer({ ehloCapabilities: ['AUTH XOAUTH2'] })
    try {
      await expect(
        sendSmtpMessage(
          {
            host: '127.0.0.1',
            port: authServer.port,
            secure: false,
            requireTLS: false,
            username: 'user',
            password: null,
          },
          { to: 'a@b.co', text: 'x' },
        ),
      ).rejects.toThrow(/password is not configured/i)

      await expect(
        sendSmtpMessage(
          {
            host: '127.0.0.1',
            port: authServer.port,
            secure: false,
            requireTLS: false,
            username: 'user',
            password: 'secret-value-must-not-leak',
          },
          { to: 'a@b.co', text: 'x' },
        ),
      ).rejects.toThrow(/does not support PLAIN or LOGIN/i)
    } finally {
      await authServer.close()
    }

    // Auth rejection must not leak the password in the error message.
    const rejectAuthServer = await startMockSmtpServer({
      ehloCapabilities: ['AUTH PLAIN'],
      authRejectCode: 535,
    })
    try {
      const secret = 'super-secret-password-999'
      await expect(
        sendSmtpMessage(
          {
            host: '127.0.0.1',
            port: rejectAuthServer.port,
            secure: false,
            requireTLS: false,
            username: 'user',
            password: secret,
          },
          { to: 'a@b.co', text: 'x' },
        ),
      ).rejects.toSatisfy((error: Error) => {
        expect(error.message).toContain('535')
        expect(error.message).not.toContain(secret)
        return true
      })
    } finally {
      await rejectAuthServer.close()
    }

    // Bad greeting, DATA failure, malformed line, oversized response, disconnect, timeout
    const badGreeting = await startMockSmtpServer({ greeting: '554 Service unavailable' })
    const badData = await startMockSmtpServer({ rejectData: '550 Message rejected' })
    const malformed = await startMockSmtpServer({ malformedGreeting: 'NOT-SMTP' })
    const oversized = await startMockSmtpServer({ oversizedGreeting: true })
    const drop = await startMockSmtpServer({ dropAfterConnect: true })
    const stall = await startMockSmtpServer({ stallAfterConnect: true })
    const stallTls = await startMockSmtpServer({
      tlsCert,
      ehloCapabilities: ['STARTTLS'],
      stallStartTls: true,
    })
    try {
      const msg = { from: 'a@b.co', to: 'c@d.co', text: 'x' }
      await expect(
        sendSmtpMessage(
          { host: '127.0.0.1', port: badGreeting.port, secure: false, requireTLS: false },
          msg,
        ),
      ).rejects.toThrow(/greeting failed with status 554/i)
      await expect(
        sendSmtpMessage(
          { host: '127.0.0.1', port: badData.port, secure: false, requireTLS: false },
          msg,
        ),
      ).rejects.toThrow(/DATA failed with status 550/i)
      await expect(
        sendSmtpMessage(
          { host: '127.0.0.1', port: malformed.port, secure: false, requireTLS: false },
          msg,
        ),
      ).rejects.toThrow(/Malformed SMTP/i)
      await expect(
        sendSmtpMessage(
          { host: '127.0.0.1', port: oversized.port, secure: false, requireTLS: false },
          msg,
        ),
      ).rejects.toThrow(/maximum size limit/i)
      await expect(
        sendSmtpMessage(
          { host: '127.0.0.1', port: drop.port, secure: false, requireTLS: false },
          msg,
        ),
      ).rejects.toThrow(/closed unexpectedly/i)
      await expect(
        sendSmtpMessage(
          {
            host: '127.0.0.1',
            port: stall.port,
            secure: false,
            requireTLS: false,
            timeoutMs: 100,
          },
          msg,
        ),
      ).rejects.toThrow(/timed out/i)
      await expect(
        sendSmtpMessage(
          {
            host: '127.0.0.1',
            port: stallTls.port,
            secure: false,
            requireTLS: true,
            timeoutMs: 150,
            tlsOptions: { ca: tlsCert.cert },
          },
          msg,
        ),
      ).rejects.toThrow(/STARTTLS handshake timed out/i)
    } finally {
      await Promise.all([
        badGreeting.close(),
        badData.close(),
        malformed.close(),
        oversized.close(),
        drop.close(),
        stall.close(),
        stallTls.close(),
      ])
    }
  })

  it('dynamically reads ApplicationSettings in settingsEmailAdapter and no-ops when disabled', async () => {
    let storedSettings: Record<string, unknown> = { email: { enabled: false } }
    const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() }
    const payload = {
      findGlobal: vi.fn(async () => storedSettings),
      logger,
    }
    const sendSmtp = vi.fn(async () => ({
      messageId: '<test@otserver.local>',
      accepted: ['user@example.test'],
    }))

    const defaultInitialized = settingsEmailAdapter({ payload: payload as never })
    expect(defaultInitialized.name).toBe('otserver-settings-smtp')
    await expect(
      defaultInitialized.sendEmail({ to: 'user@example.test', subject: 'Disabled test' }),
    ).resolves.toEqual({ sent: false, skipped: true, reason: 'disabled' })
    expect(logger.info).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'email.skipped', reason: 'disabled' }),
    )

    const adapter = createSettingsEmailAdapter({ sendSmtp })({ payload: payload as never })
    await expect(adapter.sendEmail({ to: 'user@example.test' })).resolves.toEqual({
      sent: false,
      skipped: true,
      reason: 'disabled',
    })
    expect(sendSmtp).not.toHaveBeenCalled()

    // Enabled without required host/fromAddress throws clearly.
    storedSettings = { email: { enabled: true, host: '', fromAddress: '' } }
    await expect(
      adapter.sendEmail({ to: 'user@example.test', subject: 'Misconfigured' }),
    ).rejects.toThrow(/SMTP host or From address/i)

    // Live toggle to enabled dispatches using saved settings & decrypted password without restart.
    storedSettings = {
      email: {
        enabled: true,
        fromName: '',
        fromAddress: 'alerts@otserver.test',
        host: 'smtp.otserver.test',
        port: 587,
        secure: false,
        requireTLS: true,
        username: '',
        smtpPasswordCredential: null,
        smtpPasswordConfigured: false,
      },
    }
    await expect(
      adapter.sendEmail({
        from: 'override@otserver.test',
        to: 'user@example.test',
        subject: 'Override from',
        text: 'Body',
      }),
    ).resolves.toEqual({
      sent: true,
      skipped: false,
      messageId: '<test@otserver.local>',
      accepted: ['user@example.test'],
    })
    expect(sendSmtp).toHaveBeenLastCalledWith(
      expect.objectContaining({ username: undefined, password: null }),
      expect.objectContaining({ from: 'override@otserver.test' }),
    )

    storedSettings = {
      email: {
        enabled: true,
        fromName: 'OTserver Ops',
        fromAddress: 'alerts@otserver.test',
        host: 'smtp.otserver.test',
        port: 587,
        secure: false,
        requireTLS: true,
        username: 'relay',
        smtpPasswordCredential: encryptEmailPassword('live-secret'),
        smtpPasswordConfigured: true,
      },
    }
    await expect(
      adapter.sendEmail({ to: 'user@example.test', subject: 'Live alert', text: 'Body' }),
    ).resolves.toEqual({
      sent: true,
      skipped: false,
      messageId: '<test@otserver.local>',
      accepted: ['user@example.test'],
    })
    expect(sendSmtp).toHaveBeenCalledWith(
      expect.objectContaining({
        host: 'smtp.otserver.test',
        port: 587,
        secure: false,
        requireTLS: true,
        username: 'relay',
        password: 'live-secret',
      }),
      expect.objectContaining({
        from: { name: 'OTserver Ops', address: 'alerts@otserver.test' },
        to: 'user@example.test',
        subject: 'Live alert',
      }),
    )
  })
})

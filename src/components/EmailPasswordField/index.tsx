'use client'

import { Banner, Button, useConfig } from '@payloadcms/ui'
import { useEffect, useState } from 'react'
import type { UIFieldClientComponent } from 'payload'

import './index.scss'

type CredentialsResponse = {
  configured?: boolean
  error?: string
  message?: string
  errors?: Array<{ message?: string }>
}

type TestEmailResponse = {
  sent?: boolean
  to?: string
  error?: string
  message?: string
  errors?: Array<{ message?: string }>
}

type BusyAction = 'save' | 'clear' | 'test' | null

const readJSON = async <T,>(response: Response): Promise<T | null> => {
  try {
    return (await response.json()) as T
  } catch {
    return null
  }
}

const extractError = (
  payload: { error?: string; message?: string; errors?: Array<{ message?: string }> } | null,
  fallback: string,
) => payload?.error || payload?.errors?.[0]?.message || payload?.message || fallback

export const EmailPasswordField: UIFieldClientComponent = ({ readOnly }) => {
  const { config } = useConfig()
  const api = config?.routes?.api || '/api'

  const credentialsEndpoint = `${api}/globals/application-settings/email-credentials`
  const testEmailEndpoint = `${api}/events/test-email`

  const [configured, setConfigured] = useState<boolean | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState<BusyAction>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    void fetch(credentialsEndpoint, {
      cache: 'no-store',
      credentials: 'same-origin',
      signal: controller.signal,
    })
      .then(async (res) => {
        const data = await readJSON<CredentialsResponse>(res)
        if (controller.signal.aborted) return
        if (!res.ok) {
          setLoadError(extractError(data, 'Could not load SMTP password status.'))
          return
        }
        setConfigured(Boolean(data?.configured))
        setLoadError(null)
      })
      .catch(() => {
        if (controller.signal.aborted) return
        setLoadError('Could not load SMTP password status.')
      })

    return () => {
      controller.abort()
    }
  }, [credentialsEndpoint])

  const submitPassword = async (clear: boolean) => {
    setBusy(clear ? 'clear' : 'save')
    setError(null)
    setMessage(null)
    try {
      const res = await fetch(credentialsEndpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(clear ? { clear: true } : { password }),
      })
      const payload = await readJSON<CredentialsResponse>(res)
      if (!res.ok) {
        setError(extractError(payload, 'Could not update SMTP password.'))
        return
      }
      setConfigured(Boolean(payload?.configured))
      setLoadError(null)
      setPassword('')
      setMessage(clear ? 'SMTP password cleared.' : 'SMTP password encrypted and saved.')
    } catch {
      setError('Network error while saving SMTP password.')
    } finally {
      setBusy(null)
    }
  }

  const sendTestEmail = async () => {
    setBusy('test')
    setError(null)
    setMessage(null)
    try {
      const res = await fetch(testEmailEndpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      })
      const payload = await readJSON<TestEmailResponse>(res)
      if (!res.ok || payload?.sent === false) {
        setError(extractError(payload, 'Could not send test email.'))
        return
      }
      setMessage(payload?.to ? `Test email sent to ${payload.to}.` : 'Test email sent.')
    } catch {
      setError('Network error while sending test email.')
    } finally {
      setBusy(null)
    }
  }

  const statusLabel = loadError
    ? 'Unavailable'
    : configured === null
      ? 'Loading…'
      : configured
        ? 'Configured'
        : 'Not configured'

  return (
    <div className="email-password-field">
      <div className="email-password-field__section">
        <label className="field-label" htmlFor="application-settings-smtp-password">
          SMTP password (write-only)
        </label>
        <p className="field-description">
          Encrypted at rest and never displayed after saving. Current status:{' '}
          <strong>{statusLabel}</strong>.
        </p>
        <div className="email-password-field__controls">
          <input
            id="application-settings-smtp-password"
            className="email-password-field__input"
            type="password"
            autoComplete="new-password"
            value={password}
            disabled={Boolean(readOnly) || busy !== null}
            placeholder="Enter SMTP password"
            onChange={(event) => setPassword(event.target.value)}
          />
          <Button
            buttonStyle="secondary"
            disabled={Boolean(readOnly) || busy !== null || !password.trim()}
            onClick={() => void submitPassword(false)}
            size="small"
            type="button"
          >
            {busy === 'save' ? 'Saving…' : 'Save password'}
          </Button>
          {configured ? (
            <Button
              buttonStyle="secondary"
              disabled={Boolean(readOnly) || busy !== null}
              onClick={() => void submitPassword(true)}
              size="small"
              type="button"
            >
              {busy === 'clear' ? 'Clearing…' : 'Clear password'}
            </Button>
          ) : null}
        </div>
      </div>

      <div className="email-password-field__section email-password-field__test">
        <p className="field-description">
          Save Application settings before testing to verify the stored SMTP configuration.
        </p>
        <div className="email-password-field__controls">
          <Button
            buttonStyle="secondary"
            disabled={Boolean(readOnly) || busy !== null}
            onClick={() => void sendTestEmail()}
            size="small"
            type="button"
          >
            {busy === 'test' ? 'Sending test email…' : 'Send test email'}
          </Button>
        </div>
      </div>

      {loadError ? (
        <div role="alert">
          <Banner type="error">{loadError}</Banner>
        </div>
      ) : null}
      {message ? (
        <div role="status" aria-live="polite">
          <Banner type="success">{message}</Banner>
        </div>
      ) : null}
      {error ? (
        <div role="alert">
          <Banner type="error">{error}</Banner>
        </div>
      ) : null}
    </div>
  )
}

export default EmailPasswordField

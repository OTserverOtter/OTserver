'use client'

import { Banner, Button, useConfig, useDocumentInfo } from '@payloadcms/ui'
import { useEffect, useState } from 'react'
import type { UIFieldClientComponent } from 'payload'

type StatusResponse = {
  configured: boolean
}

const OtterInternalMicroOtterPasswordField: UIFieldClientComponent = () => {
  const {
    config: {
      routes: { api },
    },
  } = useConfig()
  const { id } = useDocumentInfo()
  const scannerID = id ? String(id) : ''

  const [configured, setConfigured] = useState<boolean | null>(null)
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const endpoint = `${api}/otter/v1/scanners/${encodeURIComponent(scannerID)}/internal-micro-otter-credentials`

  useEffect(() => {
    if (!scannerID) return
    let active = true
    void fetch(endpoint, { cache: 'no-store' })
      .then(async (res) => {
        if (!res.ok) return
        const data = (await res.json()) as StatusResponse
        if (active) setConfigured(Boolean(data.configured))
      })
      .catch(() => {
        // Ignore transient load errors.
      })
    return () => {
      active = false
    }
  }, [endpoint, scannerID])

  if (!scannerID) {
    return (
      <p className="field-description">
        Save this scanner before configuring an internal Micro-Otter password.
      </p>
    )
  }

  const submit = async (clear: boolean) => {
    setBusy(true)
    setError(null)
    setMessage(null)
    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(clear ? { clear: true } : { password }),
      })
      const payload = (await res.json().catch(() => ({}))) as {
        configured?: boolean
        error?: string
        message?: string
      }
      if (!res.ok) {
        setError(
          payload.message || payload.error || 'Could not update internal Micro-Otter password.',
        )
        return
      }
      setConfigured(Boolean(payload.configured))
      setPassword('')
      setMessage(
        clear
          ? 'Internal Micro-Otter password cleared.'
          : 'Internal Micro-Otter password encrypted and saved.',
      )
    } catch {
      setError('Network error while saving internal Micro-Otter password.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div style={{ marginBottom: '1rem' }}>
      <label className="field-label" htmlFor="internal-micro-otter-password">
        Internal Micro-Otter password (write-only)
      </label>
      <p className="field-description">
        Encrypted at rest and pushed only to this scanner during authenticated controller polling.
        Current status:{' '}
        <strong>
          {configured === null ? 'Loading...' : configured ? 'Configured' : 'Not configured'}
        </strong>
        .
      </p>
      <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
        <input
          id="internal-micro-otter-password"
          type="password"
          autoComplete="new-password"
          value={password}
          disabled={busy}
          placeholder="Enter a strong password"
          onChange={(event) => setPassword(event.target.value)}
          style={{ minWidth: '16rem', padding: '0.45rem 0.6rem' }}
        />
        <Button
          buttonStyle="secondary"
          disabled={busy || !password.trim()}
          onClick={() => void submit(false)}
          size="small"
          type="button"
        >
          Save password
        </Button>
        {configured ? (
          <Button
            buttonStyle="secondary"
            disabled={busy}
            onClick={() => void submit(true)}
            size="small"
            type="button"
          >
            Clear password
          </Button>
        ) : null}
      </div>
      {message ? <Banner type="success">{message}</Banner> : null}
      {error ? <Banner type="error">{error}</Banner> : null}
    </div>
  )
}

export default OtterInternalMicroOtterPasswordField

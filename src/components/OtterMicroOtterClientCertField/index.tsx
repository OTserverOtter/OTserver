'use client'

import { Banner, Button, useConfig, useDocumentInfo } from '@payloadcms/ui'
import { useCallback, useEffect, useState } from 'react'
import type { UIFieldClientComponent } from 'payload'

type ClientCertState = {
  caCertPem: string | null
  caFingerprint: string | null
  clientCertPem: string | null
  clientFingerprint: string | null
  error: string | null
  expiresAt: string | null
  pending: boolean
  status: 'uninitialized' | 'pending' | 'ready' | 'error'
}

type ScannerResponse = {
  capabilities?: string[]
  microOtterClientCert?: ClientCertState
}

const downloadPem = (filename: string, pem: string) => {
  const blob = new Blob([pem], { type: 'application/x-pem-file' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  URL.revokeObjectURL(url)
}

const OtterMicroOtterClientCertField: UIFieldClientComponent = () => {
  const {
    config: {
      routes: { api },
    },
  } = useConfig()
  const { id } = useDocumentInfo()
  const scannerID = id ? String(id) : ''

  const [capabilities, setCapabilities] = useState<string[]>([])
  const [cert, setCert] = useState<ClientCertState | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const scannerEndpoint = `${api}/otter/v1/scanners/${encodeURIComponent(scannerID)}`
  const requestEndpoint = `${scannerEndpoint}/micro-otter-client-cert`

  const loadScanner = useCallback(
    async (signal?: AbortSignal) => {
      if (!scannerID) return
      const res = await fetch(scannerEndpoint, { cache: 'no-store', signal })
      if (!res.ok) return
      const data = (await res.json()) as ScannerResponse
      setCapabilities(Array.isArray(data.capabilities) ? data.capabilities : [])
      if (data.microOtterClientCert) setCert(data.microOtterClientCert)
    },
    [scannerEndpoint, scannerID],
  )

  useEffect(() => {
    if (!scannerID) return
    const abort = new AbortController()
    void fetch(scannerEndpoint, { cache: 'no-store', signal: abort.signal })
      .then((res) => (res.ok ? (res.json() as Promise<ScannerResponse>) : undefined))
      .then((data) => {
        if (!abort.signal.aborted && data) {
          setCapabilities(Array.isArray(data.capabilities) ? data.capabilities : [])
          if (data.microOtterClientCert) setCert(data.microOtterClientCert)
        }
      })
      .catch(() => {
        // Ignore transient load errors.
      })
    return () => abort.abort()
  }, [scannerEndpoint, scannerID])

  useEffect(() => {
    if (!scannerID || !cert?.pending) return
    const timer = window.setInterval(() => {
      void loadScanner().catch(() => {
        // Ignore transient poll errors.
      })
    }, 3000)
    return () => window.clearInterval(timer)
  }, [cert?.pending, loadScanner, scannerID])

  if (!scannerID) {
    return (
      <p className="field-description">
        Save and enroll this scanner before generating Micro-Otter mTLS client certificates.
      </p>
    )
  }

  const supported = capabilities.includes('micro-otter-client-cert-v1')

  const triggerGeneration = async (action: 'ensure' | 'regenerate') => {
    setBusy(true)
    setError(null)
    setMessage(null)
    try {
      const res = await fetch(requestEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      })
      const payload = (await res.json().catch(() => ({}))) as {
        error?: string
        message?: string
        microOtterClientCert?: ClientCertState
      }
      if (!res.ok) {
        setError(
          payload.message || payload.error || 'Could not request scanner certificate generation.',
        )
        return
      }
      if (payload.microOtterClientCert) setCert(payload.microOtterClientCert)
      setMessage(
        action === 'regenerate'
          ? 'Regeneration requested. The scanner will generate fresh ML-DSA-65 certificates on its next poll.'
          : 'Certificate initialization requested. The scanner will generate its ML-DSA-65 certificates on its next poll.',
      )
    } catch {
      setError('Network error while requesting scanner certificate generation.')
    } finally {
      setBusy(false)
    }
  }

  const copyPem = async (label: string, pem: string) => {
    try {
      await navigator.clipboard.writeText(pem)
      setMessage(`${label} copied to clipboard.`)
      setError(null)
    } catch {
      setError(`Could not copy ${label} to clipboard.`)
    }
  }

  const statusLabel = cert?.pending
    ? 'Pending scanner generation...'
    : cert?.status === 'ready'
      ? 'Ready'
      : cert?.status === 'error'
        ? 'Error'
        : 'Not initialized'

  return (
    <div style={{ marginBottom: '1rem' }}>
      <label className="field-label">
        Micro-Otter mTLS client certificates (scanner-generated)
      </label>
      <p className="field-description">
        For Mutual PQ-TLS (<code>mtls_pq</code>) Micro-Otter scanning, the scanner can generate its
        own ML-DSA-65 Client CA and client certificate locally. Private keys never leave the
        scanner. Deploy the Client CA PEM to target Micro-Otter agents as{' '}
        <code>tls.client_ca_file</code>. Current status: <strong>{statusLabel}</strong>.
      </p>
      {!supported ? (
        <Banner type="info">
          This scanner has not advertised the <code>micro-otter-client-cert-v1</code> capability.
          Upgrade Otter to generate client certificates over the network.
        </Banner>
      ) : (
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
          <Button
            buttonStyle="secondary"
            disabled={busy || Boolean(cert?.pending)}
            onClick={() =>
              void triggerGeneration(cert?.status === 'ready' ? 'regenerate' : 'ensure')
            }
            size="small"
            type="button"
          >
            {cert?.status === 'ready'
              ? 'Regenerate client certificates'
              : 'Generate client certificates'}
          </Button>
          {cert?.caCertPem ? (
            <>
              <Button
                buttonStyle="secondary"
                onClick={() => void copyPem('Client CA PEM', cert.caCertPem!)}
                size="small"
                type="button"
              >
                Copy Client CA (PEM)
              </Button>
              <Button
                buttonStyle="secondary"
                onClick={() => downloadPem(`otter-${scannerID}-client-ca.pem`, cert.caCertPem!)}
                size="small"
                type="button"
              >
                Download Client CA (.pem)
              </Button>
            </>
          ) : null}
          {cert?.clientCertPem ? (
            <Button
              buttonStyle="secondary"
              onClick={() => void copyPem('Client certificate PEM', cert.clientCertPem!)}
              size="small"
              type="button"
            >
              Copy Client Cert (PEM)
            </Button>
          ) : null}
        </div>
      )}
      {cert?.caFingerprint ? (
        <p className="field-description" style={{ marginTop: '0.5rem' }}>
          CA SHA-256: <code>{cert.caFingerprint}</code>
          {cert.clientFingerprint ? (
            <>
              <br />
              Client SHA-256: <code>{cert.clientFingerprint}</code>
            </>
          ) : null}
          {cert.expiresAt ? (
            <>
              <br />
              Expires: <code>{cert.expiresAt}</code>
            </>
          ) : null}
        </p>
      ) : null}
      {cert?.error ? (
        <div style={{ marginTop: '0.5rem' }}>
          <Banner type="error">{cert.error}</Banner>
        </div>
      ) : null}
      {message ? (
        <div style={{ marginTop: '0.5rem' }}>
          <Banner type="success">{message}</Banner>
        </div>
      ) : null}
      {error ? (
        <div style={{ marginTop: '0.5rem' }}>
          <Banner type="error">{error}</Banner>
        </div>
      ) : null}
    </div>
  )
}

export default OtterMicroOtterClientCertField

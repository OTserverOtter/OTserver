'use client'

import { Banner, Button, useConfig, useDocumentInfo, useFormFields } from '@payloadcms/ui'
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

type ScannerInfo = {
  capabilities?: string[]
  id: string
  microOtterClientCert?: ClientCertState
  version?: string | null
}

const OtterMicroOtterNotice: UIFieldClientComponent = () => {
  const {
    config: {
      routes: { api },
    },
  } = useConfig()
  const { id, collectionSlug } = useDocumentInfo()
  const [scannerValue, microOtterEnabled, authModeValue] = useFormFields(([fields]) => [
    fields.scanner?.value,
    Boolean(fields['configuration.microOtter']?.value),
    String(fields['configuration.microOtterAuthMode']?.value || 'auto'),
  ])
  const scannerID =
    collectionSlug === 'otter-scanners'
      ? String(id || '')
      : typeof scannerValue === 'string'
        ? scannerValue
        : scannerValue && typeof scannerValue === 'object' && 'value' in scannerValue
          ? String(scannerValue.value)
          : ''
  const [loaded, setLoaded] = useState<{
    capabilities: string[]
    microOtterClientCert?: ClientCertState
    scannerID: string
  }>()
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState<string | null>(null)
  const [feedbackError, setFeedbackError] = useState<string | null>(null)

  const loadScanner = useCallback(
    async (signal?: AbortSignal) => {
      if (!scannerID) return
      const response = await fetch(`${api}/otter/v1/scanners/${encodeURIComponent(scannerID)}`, {
        cache: 'no-store',
        signal,
      })
      if (!response.ok) return
      const scanner = (await response.json()) as ScannerInfo
      if (!signal?.aborted && scanner) {
        setLoaded({
          scannerID,
          capabilities: Array.isArray(scanner.capabilities) ? scanner.capabilities : [],
          microOtterClientCert: scanner.microOtterClientCert,
        })
      }
    },
    [api, scannerID],
  )

  useEffect(() => {
    if (!scannerID) return
    const abort = new AbortController()
    void fetch(`${api}/otter/v1/scanners/${encodeURIComponent(scannerID)}`, {
      cache: 'no-store',
      signal: abort.signal,
    })
      .then((response) => (response.ok ? (response.json() as Promise<ScannerInfo>) : undefined))
      .then((scanner) => {
        if (!abort.signal.aborted && scanner) {
          setLoaded({
            scannerID,
            capabilities: Array.isArray(scanner.capabilities) ? scanner.capabilities : [],
            microOtterClientCert: scanner.microOtterClientCert,
          })
        }
      })
      .catch(() => {
        // Capability checks are also enforced server-side when queueing runs.
      })
    return () => abort.abort()
  }, [api, scannerID])

  useEffect(() => {
    if (!scannerID || !loaded?.microOtterClientCert?.pending) return
    const timer = window.setInterval(() => {
      void loadScanner().catch(() => {
        // Ignore transient poll errors.
      })
    }, 3000)
    return () => window.clearInterval(timer)
  }, [loadScanner, loaded?.microOtterClientCert?.pending, scannerID])

  if (!scannerID || loaded?.scannerID !== scannerID) return null
  const supportsMicroOtter = loaded.capabilities.includes('micro-otter-v1')
  const supportsSelfReportV2 = loaded.capabilities.includes('self-report-v2')
  const supportsClientCert = loaded.capabilities.includes('micro-otter-client-cert-v1')
  const cert = loaded.microOtterClientCert

  const requestCert = async () => {
    setBusy(true)
    setFeedback(null)
    setFeedbackError(null)
    try {
      const res = await fetch(
        `${api}/otter/v1/scanners/${encodeURIComponent(scannerID)}/micro-otter-client-cert`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'ensure' }),
        },
      )
      const payload = (await res.json().catch(() => ({}))) as {
        error?: string
        message?: string
        microOtterClientCert?: ClientCertState
      }
      if (!res.ok) {
        setFeedbackError(
          payload.message || payload.error || 'Could not request scanner certificate generation.',
        )
        return
      }
      if (payload.microOtterClientCert) {
        setLoaded((current) =>
          current ? { ...current, microOtterClientCert: payload.microOtterClientCert } : current,
        )
      }
      setFeedback('Scanner will generate its ML-DSA-65 client certificates on the next poll.')
    } catch {
      setFeedbackError('Network error while requesting scanner certificate generation.')
    } finally {
      setBusy(false)
    }
  }

  const copyCa = async () => {
    if (!cert?.caCertPem) return
    try {
      await navigator.clipboard.writeText(cert.caCertPem)
      setFeedback('Scanner Client CA (PEM) copied to clipboard.')
      setFeedbackError(null)
    } catch {
      setFeedbackError('Could not copy Client CA (PEM) to clipboard.')
    }
  }

  if (supportsMicroOtter) {
    return (
      <div style={{ marginBottom: '0.75rem' }}>
        <p className="field-description" role="status">
          Selected scanner advertises <code>micro-otter-v1</code>
          {supportsSelfReportV2 ? (
            <>
              , <code>self-report-v2</code>
            </>
          ) : null}
          {supportsClientCert ? (
            <>
              , and <code>micro-otter-client-cert-v1</code>
            </>
          ) : null}
          . CA certificates and pinned fingerprints are optional; when omitted, Otter uses mandatory
          PQ-TLS 1.3 with any valid ML-DSA-65 server certificate.
        </p>
        {authModeValue === 'mtls_pq' && supportsClientCert ? (
          <div style={{ marginTop: '0.5rem' }}>
            <p className="field-description">
              Scanner-managed mTLS client certificate:{' '}
              <strong>
                {cert?.pending
                  ? 'Pending generation on next poll...'
                  : cert?.status === 'ready'
                    ? 'Ready'
                    : cert?.status === 'error'
                      ? 'Error'
                      : 'Not initialized'}
              </strong>
              . When no custom mTLS credential is stored on the Credentials tab, runs use the
              scanner&apos;s generated ML-DSA-65 client certificate.
            </p>
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              {cert?.status !== 'ready' ? (
                <Button
                  buttonStyle="secondary"
                  disabled={busy || Boolean(cert?.pending)}
                  onClick={() => void requestCert()}
                  size="small"
                  type="button"
                >
                  Generate certificates on scanner
                </Button>
              ) : null}
              {cert?.caCertPem ? (
                <Button
                  buttonStyle="secondary"
                  onClick={() => void copyCa()}
                  size="small"
                  type="button"
                >
                  Copy Scanner Client CA (PEM)
                </Button>
              ) : null}
            </div>
            {feedback ? (
              <div style={{ marginTop: '0.5rem' }}>
                <Banner type="success">{feedback}</Banner>
              </div>
            ) : null}
            {feedbackError ? (
              <div style={{ marginTop: '0.5rem' }}>
                <Banner type="error">{feedbackError}</Banner>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    )
  }

  return (
    <div role={microOtterEnabled ? 'alert' : 'status'}>
      <Banner type={microOtterEnabled ? 'error' : 'info'}>
        The selected scanner has not advertised the <code>micro-otter-v1</code> capability. Upgrade
        the Otter scanner before starting a run with Micro-Otter enabled.
      </Banner>
    </div>
  )
}

export default OtterMicroOtterNotice

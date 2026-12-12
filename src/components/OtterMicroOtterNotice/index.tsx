'use client'

import { Banner, useConfig, useDocumentInfo, useFormFields } from '@payloadcms/ui'
import { useEffect, useState } from 'react'
import type { UIFieldClientComponent } from 'payload'

type ScannerInfo = {
  capabilities?: string[]
  id: string
  version?: string | null
}

const OtterMicroOtterNotice: UIFieldClientComponent = () => {
  const {
    config: {
      routes: { api },
    },
  } = useConfig()
  const { id, collectionSlug } = useDocumentInfo()
  const [scannerValue, microOtterEnabled] = useFormFields(([fields]) => [
    fields.scanner?.value,
    Boolean(fields['configuration.microOtter']?.value),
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
    scannerID: string
  }>()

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
          })
        }
      })
      .catch(() => {
        // Capability checks are also enforced server-side when queueing runs.
      })
    return () => abort.abort()
  }, [api, scannerID])

  if (!scannerID || loaded?.scannerID !== scannerID) return null
  const supportsMicroOtter = loaded.capabilities.includes('micro-otter-v1')
  const supportsSelfReportV2 = loaded.capabilities.includes('self-report-v2')

  if (supportsMicroOtter) {
    return (
      <p className="field-description" role="status">
        Selected scanner advertises <code>micro-otter-v1</code>
        {supportsSelfReportV2 ? (
          <>
            {' '}
            and <code>self-report-v2</code>
          </>
        ) : null}
        . Provide a CA certificate (PEM) or pinned SHA-256 fingerprints when enabling Micro-Otter.
      </p>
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

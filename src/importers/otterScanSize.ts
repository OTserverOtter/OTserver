import limits from '../../otserver-otter/contracts/scan-size-limits.json'
import { getAuditChanges } from '../collections/AuditLogs'

export const MAX_OTTER_IMPORT_FILE_SIZE = limits.scanFileBytes

export const inventorySizeBudget = () => {
  let retainedBytes = 0
  return (inventory: unknown, path: string) => {
    assertOtterEvidenceFits(inventory, path)
    const bytes = Buffer.byteLength(JSON.stringify(inventory), 'utf8')
    if (bytes > limits.hostInventoryBytes)
      throw new Error(
        `${path} exceeds the ${limits.hostInventoryBytes}-byte per-host inventory limit.`,
      )
    retainedBytes += bytes
    if (retainedBytes > limits.scanFileBytes)
      throw new Error(`Otter JSON exceeds the ${limits.scanFileBytes}-byte scan inventory budget.`)
  }
}

// BSON arrays include a key for each element. Reserve room for document and audit metadata.
export const assertOtterEvidenceFits = (
  evidence: unknown,
  path: string,
  maxDepth = limits.evidenceDepth,
) => {
  const maxBytes = limits.evidenceBsonBytes
  let bytes = 0
  const visit = (value: unknown, depth: number) => {
    if (depth > maxDepth) throw new Error(`${path} exceeds the evidence storage nesting limit.`)
    if (typeof value === 'string') bytes += 5 + Buffer.byteLength(value)
    else if (typeof value === 'number') bytes += 8
    else if (typeof value === 'boolean') bytes++
    else if (value && typeof value === 'object') {
      bytes += 5
      const entries = value as Record<string, unknown>
      for (const key in entries) {
        if (!Object.hasOwn(entries, key)) continue
        if (key.includes('\0'))
          throw new Error(`${path} contains a key that cannot be stored as evidence.`)
        bytes += 2 + Buffer.byteLength(key)
        visit(entries[key], depth + 1)
      }
    }
    if (bytes > maxBytes)
      throw new Error(`${path} exceeds the ${maxBytes}-byte evidence storage limit.`)
  }
  visit(evidence, 0)
}

export const assertOtterObservationFits = (evidence: unknown, path: string) => {
  assertOtterEvidenceFits(evidence, path)
  // Observation creates have no before snapshot. Each audit field wraps the redacted value in after.
  assertOtterEvidenceFits(
    getAuditChanges(undefined, evidence),
    `${path} audit snapshot`,
    limits.evidenceDepth + 1,
  )
}

export const unresolvedOtterObservation = (value: Record<string, unknown>) => {
  const { fields, observedAt, raw, source, warnings, ...unresolvedContext } = value
  return { fields, observedAt, raw, source, unresolvedContext, warnings }
}

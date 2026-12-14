import { X509Certificate } from 'node:crypto'
import { readFileSync } from 'node:fs'

export const testMicroOtterCertificate = new X509Certificate(
  readFileSync(new URL('./micro-otter-test-certificate.der', import.meta.url)),
).toString()

export const testMicroOtterKey = (seedByte = 'ab') => {
  // Public test seed for the fixture's ML-DSA-65 key, encoded in seed-only PKCS#8.
  const der = Buffer.from(
    `3034020100300b060960864801650304031204228020${seedByte.repeat(32)}`,
    'hex',
  )
  const base64 = der
    .toString('base64')
    .match(/.{1,64}/g)!
    .join('\n')
  return `-----BEGIN PRIVATE KEY-----\n${base64}\n-----END PRIVATE KEY-----\n`
}

// SMB challenge bytes and OPC UA policy metadata are exported as discovery evidence.
const protocolEvidenceKeys = new Set(['sessionResponseHex', 'userTokenPolicies', 'userTokenTypes'])
const secretField =
  /apikey|clientkey|community|credential|hash|password|privatekey|salt|secret|session|token/i

export const isSensitiveField = (key: string) => secretField.test(key.replace(/[-_. ]/g, ''))

export const isSecretField = (key: string) =>
  !protocolEvidenceKeys.has(key) && isSensitiveField(key)

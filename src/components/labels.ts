export const statusLabels: Record<string, string> = {
  maintenance: 'Maintenance',
  offline: 'Offline',
  online: 'Online',
  unknown: 'Unknown',
}

export const protocolLabels: Record<string, string> = {
  bacnet: 'BACnet',
  'beckhoff-ads': 'Beckhoff ADS',
  cdp: 'CDP',
  coap: 'CoAP',
  dnp3: 'DNP3',
  dpws: 'DPWS',
  'ethernet-ip': 'EtherNet/IP',
  http: 'HTTP',
  https: 'HTTPS',
  iec61850: 'IEC 61850',
  ipp: 'IPP',
  lldp: 'LLDP',
  mdns: 'mDNS',
  melsec: 'MELSEC',
  'micro-otter': 'Micro-Otter',
  'modbus-tcp': 'Modbus TCP',
  mqtt: 'MQTT',
  netbios: 'NetBIOS',
  'niagara-fox': 'Niagara Fox',
  'omron-fins': 'Omron FINS',
  'opc-ua': 'OPC UA',
  other: 'Other',
  profinet: 'PROFINET',
  'profinet-pnio': 'PROFINET PNIO',
  rtsp: 'RTSP',
  s7: 'S7',
  'self-report': 'Self-report',
  smb: 'SMB',
  ssh: 'SSH',
}

const dateFormatter = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'short' })
const dateOnlyFormatter = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeZone: 'UTC' })

export const formatDateTime = (value?: null | string) =>
  value
    ? (/^\d{4}-\d{2}-\d{2}$/.test(value) ? dateOnlyFormatter : dateFormatter).format(
        new Date(value),
      )
    : '—'

import type { ReactNode } from 'react'
import { formatDateTime } from '@/components/labels'
import type { MicroOtterInventoryV1, MicroOtterLastSuccess } from '@/importers/microOtter'
import HostSoftwareTable from './HostSoftwareTable'

export type HostInventorySnapshot = {
  inventory: MicroOtterInventoryV1
  lastSuccess?: MicroOtterLastSuccess
  observedAt: string
  source: string
}

type MicroOtterHardware = NonNullable<MicroOtterInventoryV1['hardware']>
type MicroOtterSecurity = NonNullable<MicroOtterInventoryV1['security']>
type MicroOtterTpm = MicroOtterHardware['tpm']
type InventorySection = keyof MicroOtterLastSuccess

const sectionLabels: Record<InventorySection, string> = {
  identity: 'Host identity',
  hardware: 'Hardware',
  os: 'Operating system',
  network: 'Network',
  software: 'Installed software',
  security: 'Security',
  custom: 'Custom inventory',
}

const statusLabels = {
  disabled: 'Disabled',
  error: 'Collection failed',
  ok: 'Collected',
  partial: 'Partially collected',
  pending: 'Pending',
  stale: 'Stale (retained values)',
  unsupported: 'Unsupported',
}

export const hostSectionFreshness = (
  snapshot: HostInventorySnapshot,
  section: InventorySection,
) => {
  const state = snapshot.inventory.status?.[section]
  const lastSuccess = snapshot.lastSuccess?.[section]
  const label = state ? statusLabels[state] : 'Collection status unknown'
  return lastSuccess
    ? `${label} · Last successful collection: ${formatDateTime(lastSuccess)}`
    : label
}

const cell = (value?: ReactNode) => value || '—'

const formatBytes = (bytes?: number) => {
  if (bytes === undefined) return undefined
  if (bytes === 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']
  let value = bytes
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  const formatted = value >= 100 || unit === 0 ? Math.round(value).toString() : value.toFixed(1)
  return `${formatted} ${units[unit]}`
}

const formatBool = (value?: boolean) =>
  value === true ? 'Yes' : value === false ? 'No' : undefined

const formatTpm = (tpm?: MicroOtterTpm) => {
  if (!tpm) return undefined
  const parts = [
    tpm.present === true ? 'Present' : tpm.present === false ? 'Not present' : undefined,
    tpm.enabled === true ? 'Enabled' : tpm.enabled === false ? 'Disabled' : undefined,
    tpm.version ? `v${tpm.version}` : undefined,
    tpm.manufacturer,
  ].filter(Boolean)
  return parts.length ? parts.join(' · ') : undefined
}

const formatEntryList = (items?: Array<Record<string, unknown> | string>) => {
  if (!items?.length) return undefined
  return items
    .map((item) => {
      if (typeof item === 'string') return item
      const pairs = Object.entries(item)
        .filter(([, value]) => value !== undefined && value !== null && value !== '')
        .map(
          ([key, value]) =>
            `${key}: ${typeof value === 'object' ? JSON.stringify(value) : String(value)}`,
        )
      return pairs.join(', ')
    })
    .filter(Boolean)
    .join('; ')
}

const DetailList = ({
  details,
}: {
  details: Array<{ label: string; value?: ReactNode; wide?: boolean }>
}) => {
  const visible = details.filter(
    ({ value }) => value !== undefined && value !== null && value !== '',
  )
  if (!visible.length) return <p className="asset-view__muted">No details reported.</p>
  return (
    <dl className="asset-view__details">
      {visible.map(({ label, value, wide }) => (
        <div className={`asset-view__detail${wide ? ' asset-view__detail--wide' : ''}`} key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  )
}

export function HostHardwareSummary({
  hardware,
  source,
  observedAt,
  freshness,
}: {
  hardware?: MicroOtterHardware
  observedAt: string
  source: string
  freshness?: string
}) {
  if (!hardware) return null
  const cpuSummary = hardware.cpu
    ? [
        hardware.cpu.model || hardware.cpu.manufacturer,
        hardware.cpu.architecture,
        hardware.cpu.cores != null
          ? `${hardware.cpu.cores} core${hardware.cpu.cores === 1 ? '' : 's'}`
          : undefined,
        hardware.cpu.threads != null
          ? `${hardware.cpu.threads} thread${hardware.cpu.threads === 1 ? '' : 's'}`
          : undefined,
      ]
        .filter(Boolean)
        .join(' · ')
    : undefined
  const biosSummary = hardware.bios
    ? [
        hardware.bios.manufacturer,
        hardware.bios.version,
        hardware.bios.release_date ? `released ${hardware.bios.release_date}` : undefined,
      ]
        .filter(Boolean)
        .join(' · ')
    : undefined
  const motherboardSummary = hardware.motherboard
    ? [
        hardware.motherboard.manufacturer,
        hardware.motherboard.model,
        hardware.motherboard.serial_number
          ? `S/N ${hardware.motherboard.serial_number}`
          : undefined,
      ]
        .filter(Boolean)
        .join(' · ')
    : undefined

  return (
    <section className="asset-view__section asset-view__section--wide">
      <div className="asset-view__section-heading">
        <h2>Host hardware inventory</h2>
        <span>
          {source} · {freshness || formatDateTime(observedAt)}
        </span>
      </div>
      <DetailList
        details={[
          { label: 'CPU', value: cpuSummary, wide: true },
          { label: 'Total memory', value: formatBytes(hardware.memory_bytes) },
          {
            label: 'Memory modules',
            value: hardware.memory_modules?.length
              ? `${hardware.memory_modules.length} DIMM${hardware.memory_modules.length === 1 ? '' : 's'}`
              : undefined,
          },
          { label: 'Motherboard', value: motherboardSummary },
          { label: 'BIOS / UEFI', value: biosSummary },
          { label: 'TPM', value: formatTpm(hardware.tpm) },
          {
            label: 'Storage devices',
            value: hardware.storage?.length
              ? hardware.storage
                  .map((drive) =>
                    [
                      drive.device || drive.model,
                      drive.model && drive.device ? drive.model : undefined,
                      drive.type,
                      formatBytes(drive.capacity_bytes),
                    ]
                      .filter(Boolean)
                      .join(' · '),
                  )
                  .join('; ')
              : undefined,
            wide: true,
          },
          {
            label: 'Graphics adapters',
            value: hardware.graphics?.length
              ? hardware.graphics
                  .map((gpu) =>
                    [gpu.manufacturer, gpu.model, formatBytes(gpu.memory_bytes)]
                      .filter(Boolean)
                      .join(' · '),
                  )
                  .join('; ')
              : undefined,
            wide: true,
          },
        ]}
      />
    </section>
  )
}

export function HostSecuritySummary({
  security,
  hardwareTpm,
  source,
  observedAt,
  freshness,
  hardwareFreshness,
}: {
  hardwareTpm?: MicroOtterTpm
  observedAt: string
  security?: MicroOtterSecurity
  source: string
  freshness?: string
  hardwareFreshness?: string
}) {
  if (!security) return null
  const tpm = security.tpm || hardwareTpm
  const firewallText = security.firewall
    ? [
        security.firewall.enabled === true
          ? 'Enabled'
          : security.firewall.enabled === false
            ? 'Disabled'
            : undefined,
        security.firewall.status,
        formatEntryList(security.firewall.profiles),
      ]
        .filter(Boolean)
        .join(' · ')
    : undefined
  const diskEncryptionText = security.disk_encryption
    ? [
        security.disk_encryption.enabled === true
          ? 'Enabled'
          : security.disk_encryption.enabled === false
            ? 'Disabled'
            : undefined,
        security.disk_encryption.status,
        formatEntryList(security.disk_encryption.volumes),
      ]
        .filter(Boolean)
        .join(' · ')
    : undefined
  const osUpdatesText = security.os_updates
    ? [
        security.os_updates.pending_count != null
          ? `${security.os_updates.pending_count} pending`
          : undefined,
        security.os_updates.installed_count != null
          ? `${security.os_updates.installed_count} installed`
          : undefined,
        security.os_updates.last_checked
          ? `checked ${formatDateTime(security.os_updates.last_checked)}`
          : undefined,
      ]
        .filter(Boolean)
        .join(' · ')
    : undefined

  return (
    <section className="asset-view__section asset-view__section--wide">
      <div className="asset-view__section-heading">
        <h2>Host security posture</h2>
        <span>
          {source} · {freshness || formatDateTime(observedAt)}
        </span>
      </div>
      <DetailList
        details={[
          { label: 'UEFI Secure Boot', value: formatBool(security.secure_boot) },
          {
            label: !security.tpm && hardwareTpm ? 'TPM (from hardware inventory)' : 'TPM',
            value:
              !security.tpm && hardwareTpm && hardwareFreshness
                ? [formatTpm(tpm), hardwareFreshness].filter(Boolean).join(' · ')
                : formatTpm(tpm),
          },
          { label: 'Firewall', value: firewallText, wide: true },
          { label: 'Disk encryption', value: diskEncryptionText, wide: true },
          { label: 'OS updates', value: osUpdatesText, wide: true },
        ]}
      />
      {security.security_software?.length ? (
        <div className="asset-view__table-wrap">
          <table className="asset-view__table">
            <thead>
              <tr>
                <th scope="col">Security software</th>
                <th scope="col">Type</th>
                <th scope="col">Vendor</th>
                <th scope="col">Version</th>
                <th scope="col">Enabled</th>
                <th scope="col">Up to date</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {security.security_software.map((item, index) => (
                <tr key={`${item.name || 'security-software'}-${index}`}>
                  <td>{cell(item.name)}</td>
                  <td>{cell(item.type)}</td>
                  <td>{cell(item.vendor)}</td>
                  <td>{cell(item.version)}</td>
                  <td>{cell(formatBool(item.enabled))}</td>
                  <td>{cell(formatBool(item.up_to_date))}</td>
                  <td>{cell(item.status)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  )
}

export default function HostInventory({ snapshot }: { snapshot?: HostInventorySnapshot }) {
  if (!snapshot) {
    return (
      <section className="asset-view__section asset-view__section--wide">
        <div className="asset-view__section-heading">
          <h2>Host inventory</h2>
          <span>Unavailable</span>
        </div>
        <p className="asset-view__muted">
          No Micro-Otter host inventory observation has been recorded for this asset yet. Enable
          Micro-Otter discovery or scanner host self-reporting in an Otter configuration to collect
          software, hardware, operating system, and security posture details.
        </p>
      </section>
    )
  }

  const { inventory, observedAt, source } = snapshot
  const { agent, custom, hardware, identity, network, os, overrides, security, software, status } =
    inventory

  const sections = Object.keys(sectionLabels) as InventorySection[]
  const statusEntries = sections.filter(
    (section) =>
      status?.[section] || inventory[section] !== undefined || snapshot.lastSuccess?.[section],
  )
  const customEntries = custom ? Object.entries(custom) : []
  const overrideEntries = overrides ? Object.entries(overrides) : []

  return (
    <>
      <section className="asset-view__section asset-view__section--wide">
        <div className="asset-view__section-heading">
          <h2>Micro-Otter collection summary</h2>
          <span>
            {source} · {formatDateTime(observedAt)}
          </span>
        </div>
        <DetailList
          details={[
            {
              label: 'Source',
              value: source === 'self-report' ? 'Otter self-report' : 'Micro-Otter',
            },
            { label: 'Observed at', value: formatDateTime(observedAt) },
            { label: 'Agent version', value: agent.version },
            { label: 'Agent ID', value: <code>{agent.id}</code> },
            {
              label: 'Installed software count',
              value: software ? `${software.length}` : 'Not collected',
            },
            ...statusEntries.map((section) => ({
              label: `${sectionLabels[section]} collection`,
              value: hostSectionFreshness(snapshot, section),
              wide: true,
            })),
          ]}
        />
      </section>

      {identity ? (
        <section className="asset-view__section">
          <div className="asset-view__section-heading">
            <h2>Host identity</h2>
            <span>{hostSectionFreshness(snapshot, 'identity')}</span>
          </div>
          <DetailList
            details={[
              { label: 'Hostname', value: identity.hostname },
              { label: 'FQDN', value: identity.fqdn },
              { label: 'Manufacturer', value: identity.manufacturer },
              { label: 'Model', value: identity.model },
              { label: 'Serial number', value: identity.serial_number },
              {
                label: 'SMBIOS UUID',
                value: identity.smbios_uuid ? <code>{identity.smbios_uuid}</code> : undefined,
              },
              { label: 'SKU', value: identity.sku },
              { label: 'Asset tag', value: identity.asset_tag },
              { label: 'Asset type', value: identity.asset_type },
              { label: 'Virtualized', value: formatBool(identity.virtualized) },
              { label: 'Hypervisor', value: identity.hypervisor },
            ]}
          />
        </section>
      ) : null}

      {os ? (
        <section className="asset-view__section">
          <div className="asset-view__section-heading">
            <h2>Operating system</h2>
            <span>{hostSectionFreshness(snapshot, 'os')}</span>
          </div>
          <DetailList
            details={[
              { label: 'Family', value: os.family },
              { label: 'Name', value: os.name },
              { label: 'Distribution', value: os.distribution },
              { label: 'Edition', value: os.edition },
              { label: 'Version', value: os.version },
              { label: 'Build', value: os.build },
              { label: 'Revision', value: os.revision },
              { label: 'Kernel version', value: os.kernel_version },
              { label: 'Architecture', value: os.architecture },
              {
                label: 'Install date',
                value: os.install_date ? formatDateTime(os.install_date) : undefined,
              },
              {
                label: 'Last boot time',
                value: os.last_boot_time ? formatDateTime(os.last_boot_time) : undefined,
              },
            ]}
          />
        </section>
      ) : null}

      <HostHardwareSummary
        hardware={hardware}
        observedAt={observedAt}
        source={source}
        freshness={hostSectionFreshness(snapshot, 'hardware')}
      />

      {hardware?.memory_modules?.length ? (
        <section className="asset-view__section asset-view__section--wide">
          <div className="asset-view__section-heading">
            <h2>Memory modules</h2>
            <span>{hardware.memory_modules.length} reported</span>
          </div>
          <div className="asset-view__table-wrap">
            <table className="asset-view__table">
              <thead>
                <tr>
                  <th scope="col">Capacity</th>
                  <th scope="col">Type</th>
                  <th scope="col">Speed</th>
                  <th scope="col">Manufacturer</th>
                  <th scope="col">Part number</th>
                  <th scope="col">Serial number</th>
                </tr>
              </thead>
              <tbody>
                {hardware.memory_modules.map((dimm, index) => (
                  <tr key={`${dimm.serial_number || dimm.part_number || 'dimm'}-${index}`}>
                    <td>{cell(formatBytes(dimm.capacity_bytes))}</td>
                    <td>{cell(dimm.type)}</td>
                    <td>{cell(dimm.speed_mhz != null ? `${dimm.speed_mhz} MHz` : undefined)}</td>
                    <td>{cell(dimm.manufacturer)}</td>
                    <td>{cell(dimm.part_number)}</td>
                    <td>{cell(dimm.serial_number)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {hardware?.storage?.length ? (
        <section className="asset-view__section asset-view__section--wide">
          <div className="asset-view__section-heading">
            <h2>Storage devices</h2>
            <span>{hardware.storage.length} reported</span>
          </div>
          <div className="asset-view__table-wrap">
            <table className="asset-view__table">
              <thead>
                <tr>
                  <th scope="col">Device</th>
                  <th scope="col">Manufacturer</th>
                  <th scope="col">Model</th>
                  <th scope="col">Type</th>
                  <th scope="col">Capacity</th>
                  <th scope="col">Serial number</th>
                </tr>
              </thead>
              <tbody>
                {hardware.storage.map((drive, index) => (
                  <tr key={`${drive.device || drive.serial_number || 'drive'}-${index}`}>
                    <td>{drive.device ? <code>{drive.device}</code> : '—'}</td>
                    <td>{cell(drive.manufacturer)}</td>
                    <td>{cell(drive.model)}</td>
                    <td>{cell(drive.type)}</td>
                    <td>{cell(formatBytes(drive.capacity_bytes))}</td>
                    <td>{cell(drive.serial_number)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      <HostSecuritySummary
        hardwareTpm={hardware?.tpm}
        hardwareFreshness={hostSectionFreshness(snapshot, 'hardware')}
        freshness={hostSectionFreshness(snapshot, 'security')}
        observedAt={observedAt}
        security={security}
        source={source}
      />

      <section className="asset-view__section asset-view__section--wide">
        <div className="asset-view__section-heading">
          <h2>Installed software</h2>
          <span>{hostSectionFreshness(snapshot, 'software')}</span>
        </div>
        {software ? (
          <HostSoftwareTable items={software} />
        ) : (
          <p className="asset-view__muted">
            The software collector was not included in this Micro-Otter snapshot.
          </p>
        )}
      </section>

      {network ? (
        <section className="asset-view__section asset-view__section--wide">
          <div className="asset-view__section-heading">
            <h2>Host network configuration</h2>
            <span>{hostSectionFreshness(snapshot, 'network')}</span>
          </div>
          <DetailList
            details={[
              {
                label: 'Default gateways',
                value: network.default_gateways?.length
                  ? network.default_gateways.join(', ')
                  : undefined,
              },
              {
                label: 'DNS servers',
                value: network.dns_servers?.length ? network.dns_servers.join(', ') : undefined,
              },
            ]}
          />
          {network.interfaces?.length ? (
            <div className="asset-view__table-wrap">
              <table className="asset-view__table">
                <thead>
                  <tr>
                    <th scope="col">Interface</th>
                    <th scope="col">Type</th>
                    <th scope="col">MAC</th>
                    <th scope="col">Addresses</th>
                    <th scope="col">Status</th>
                    <th scope="col">Speed / VLAN</th>
                  </tr>
                </thead>
                <tbody>
                  {network.interfaces.map((iface, index) => (
                    <tr key={`${iface.name || iface.mac || 'iface'}-${index}`}>
                      <td>
                        <strong>{cell(iface.name)}</strong>
                        {iface.description ? (
                          <div className="asset-view__table-sub">{iface.description}</div>
                        ) : null}
                      </td>
                      <td>
                        {cell(iface.type)}
                        {iface.virtual ? ' (virtual)' : ''}
                      </td>
                      <td>{iface.mac ? <code>{iface.mac.toUpperCase()}</code> : '—'}</td>
                      <td>
                        {cell(
                          iface.addresses?.length
                            ? iface.addresses.map((addr) => `${addr.ip}/${addr.prefix}`).join(', ')
                            : undefined,
                        )}
                      </td>
                      <td>{cell(iface.status)}</td>
                      <td>
                        {cell(
                          [
                            iface.speed_mbps != null ? `${iface.speed_mbps} Mbps` : undefined,
                            iface.vlan_id != null ? `VLAN ${iface.vlan_id}` : undefined,
                          ]
                            .filter(Boolean)
                            .join(' · '),
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      ) : null}

      {customEntries.length ? (
        <section className="asset-view__section asset-view__section--wide">
          <div className="asset-view__section-heading">
            <h2>Host custom attributes</h2>
            <span>{customEntries.length} attributes</span>
          </div>
          <DetailList
            details={customEntries.map(([key, value]) => ({
              label: key,
              value:
                typeof value === 'object' && value !== null ? (
                  <code>{JSON.stringify(value)}</code>
                ) : (
                  String(value ?? '')
                ),
            }))}
          />
        </section>
      ) : null}

      {overrideEntries.length ? (
        <section className="asset-view__section asset-view__section--wide">
          <div className="asset-view__section-heading">
            <h2>Agent override provenance</h2>
            <span>{overrideEntries.length} overrides</span>
          </div>
          <DetailList
            details={overrideEntries.map(([pathKey, info]) => ({
              label: pathKey,
              value:
                info.original_value !== undefined
                  ? `${info.source} (original: ${typeof info.original_value === 'object' ? JSON.stringify(info.original_value) : String(info.original_value)})`
                  : info.source,
            }))}
          />
        </section>
      ) : null}
    </>
  )
}

// Generated from otserver-otter/micro-otter/contracts/inventory-v1.schema.json. Run pnpm generate:micro-otter-types.

export type NonNegativeInt = number
/**
 * UTC ISO 8601 / RFC 3339 date-time string.
 */
export type UtcDatetime = string
/**
 * Installed software packages and applications, ordered deterministically.
 */
export type Software = {
  /**
   * Software or package display name.
   */
  name: string
  /**
   * Installed version string.
   */
  version?: string
  /**
   * Publisher, maintainer, or vendor name.
   */
  vendor?: string
  /**
   * Native package manager identifier or MSI product code.
   */
  package_id?: string
  /**
   * Package manager or registry source (e.g., dpkg, rpm, apk, pacman, flatpak, snap, msi, registry, appx).
   */
  manager?: string
  /**
   * Target architecture of the package.
   */
  architecture?: string
  install_date?: UtcDatetime
  /**
   * Installation scope (e.g., system, user).
   */
  scope?: string
  /**
   * Package URL (purl) identifier, if derivable.
   */
  purl?: string
  /**
   * Repository, registry hive, or origin descriptor.
   */
  source?: string
}[]
/**
 * Health and freshness state of an inventory section.
 */
export type CollectorState =
  'ok' | 'partial' | 'disabled' | 'unsupported' | 'error' | 'stale' | 'pending'

/**
 * Canonical read-only endpoint inventory document returned by OTserver Micro-Otter. Uses snake_case field names, UTC ISO 8601 timestamps, non-negative integer byte counts, string software versions, and omits unavailable optional fields.
 */
export interface MicroOtterInventoryV1 {
  /**
   * Fixed schema identifier for Micro-Otter inventory payloads.
   */
  schema: 'micro-otter.inventory'
  /**
   * Major integer schema version.
   */
  schema_version: 1
  agent: Agent
  identity?: Identity
  hardware?: Hardware
  os?: Os
  network?: Network
  software?: Software
  security?: Security
  custom?: Custom
  overrides?: Overrides
  status?: Status
}
/**
 * Metadata identifying the Micro-Otter agent instance.
 */
export interface Agent {
  /**
   * Semantic version of the running Micro-Otter binary.
   */
  version: string
  /**
   * Persistent installation UUIDv4 identifying this agent instance.
   */
  id: string
}
/**
 * Host identification, chassis, and virtualization metadata.
 */
export interface Identity {
  /**
   * Short host name.
   */
  hostname?: string
  /**
   * Fully qualified domain name.
   */
  fqdn?: string
  /**
   * System or chassis manufacturer.
   */
  manufacturer?: string
  /**
   * System product model name.
   */
  model?: string
  /**
   * Hardware serial number reported by firmware.
   */
  serial_number?: string
  /**
   * SMBIOS/DMI system UUID.
   */
  smbios_uuid?: string
  /**
   * Stock keeping unit identifier.
   */
  sku?: string
  /**
   * Organization or chassis asset tag.
   */
  asset_tag?: string
  /**
   * Device classification (e.g., server, workstation, laptop, virtual_machine, container, embedded).
   */
  asset_type?: string
  /**
   * Whether the endpoint is running inside a virtual machine or container.
   */
  virtualized?: boolean
  /**
   * Detected hypervisor or virtualization platform (e.g., kvm, vmware, hyper-v, xen, aws, azure).
   */
  hypervisor?: string
}
/**
 * Physical or virtualized hardware specifications.
 */
export interface Hardware {
  cpu?: {
    manufacturer?: string
    model?: string
    /**
     * CPU instruction set architecture (e.g., x86_64, aarch64).
     */
    architecture?: string
    /**
     * Number of physical CPU cores.
     */
    cores?: number
    /**
     * Number of logical CPU threads.
     */
    threads?: number
  }
  /**
   * Total installed physical memory in bytes.
   */
  memory_bytes?: number
  /**
   * Populated physical memory modules (DIMMs).
   */
  memory_modules?: {
    capacity_bytes?: NonNegativeInt
    manufacturer?: string
    part_number?: string
    serial_number?: string
    speed_mhz?: NonNegativeInt
    /**
     * Memory technology (e.g., DDR4, DDR5, LPDDR5).
     */
    type?: string
  }[]
  motherboard?: {
    manufacturer?: string
    model?: string
    serial_number?: string
  }
  bios?: {
    manufacturer?: string
    version?: string
    /**
     * BIOS/UEFI release date (ISO 8601 date or date-time string).
     */
    release_date?: string
  }
  /**
   * Block storage devices attached to the system.
   */
  storage?: {
    /**
     * OS device identifier (e.g., /dev/nvme0n1, \\.\PHYSICALDRIVE0).
     */
    device?: string
    manufacturer?: string
    model?: string
    serial_number?: string
    /**
     * Drive medium or bus type (e.g., nvme, ssd, hdd, virtual).
     */
    type?: string
    capacity_bytes?: NonNegativeInt
  }[]
  /**
   * Graphics processing units and display adapters.
   */
  graphics?: {
    manufacturer?: string
    model?: string
    memory_bytes?: NonNegativeInt
  }[]
  tpm?: Tpm
}
/**
 * Trusted Platform Module (TPM) presence and version details.
 */
export interface Tpm {
  /**
   * Whether a TPM device is present.
   */
  present?: boolean
  /**
   * Whether the TPM device is enabled and ready.
   */
  enabled?: boolean
  /**
   * TPM specification version (e.g., "2.0", "1.2").
   */
  version?: string
  /**
   * TPM vendor or manufacturer identifier.
   */
  manufacturer?: string
}
/**
 * Operating system identification, kernel, and lifecycle timestamps.
 */
export interface Os {
  /**
   * Normalized operating system family.
   */
  family?: 'windows' | 'linux'
  /**
   * Human-readable operating system name.
   */
  name?: string
  /**
   * Linux distribution identifier or Windows product line.
   */
  distribution?: string
  /**
   * Operating system edition (e.g., Pro, Enterprise, Server).
   */
  edition?: string
  /**
   * OS version string.
   */
  version?: string
  /**
   * OS build number as a string.
   */
  build?: string
  /**
   * OS update build revision (UBR) or patch level as a string.
   */
  revision?: string
  /**
   * Kernel release version string.
   */
  kernel_version?: string
  /**
   * OS architecture (e.g., x86_64, aarch64).
   */
  architecture?: string
  install_date?: UtcDatetime
  last_boot_time?: UtcDatetime
}
/**
 * Network interfaces, routing gateways, and DNS resolvers.
 */
export interface Network {
  /**
   * Network interfaces ordered deterministically.
   */
  interfaces?: {
    name?: string
    description?: string
    /**
     * Interface link type (e.g., ethernet, wifi, loopback, tunnel, bridge, virtual).
     */
    type?: string
    /**
     * MAC address formatted in lowercase colon-separated hex.
     */
    mac?: string
    addresses?: {
      /**
       * IPv4 or IPv6 address.
       */
      ip: string
      /**
       * CIDR prefix length.
       */
      prefix: number
    }[]
    /**
     * Operational link state (e.g., up, down, unknown).
     */
    status?: string
    /**
     * Whether this interface is software-defined or virtual.
     */
    virtual?: boolean
    /**
     * Negotiated link speed in megabits per second.
     */
    speed_mbps?: number
    /**
     * 802.1Q VLAN identifier, if applicable.
     */
    vlan_id?: number
  }[]
  /**
   * Default gateway IP addresses.
   */
  default_gateways?: string[]
  /**
   * Configured DNS resolver IP addresses.
   */
  dns_servers?: string[]
}
/**
 * Read-only host security posture summary (opt-in collector).
 */
export interface Security {
  /**
   * Whether UEFI Secure Boot is enabled.
   */
  secure_boot?: boolean
  tpm?: Tpm
  firewall?: {
    enabled?: boolean
    status?: string
    profiles?: (
      | string
      | {
          [k: string]: unknown
        }
    )[]
  }
  disk_encryption?: {
    enabled?: boolean
    status?: string
    volumes?: (
      | string
      | {
          [k: string]: unknown
        }
    )[]
  }
  security_software?: {
    name?: string
    type?: string
    vendor?: string
    version?: string
    enabled?: boolean
    up_to_date?: boolean
    status?: string
    [k: string]: unknown
  }[]
  os_updates?: {
    last_checked?: UtcDatetime
    pending_count?: NonNegativeInt
    installed_count?: NonNegativeInt
  }
}
/**
 * Administrator-defined custom key-value inventory attributes.
 */
export interface Custom {
  [k: string]: unknown
}
/**
 * Provenance metadata for inventory fields replaced by configured overrides, keyed by dot-path.
 */
export interface Overrides {
  [k: string]: {
    /**
     * Source type that produced the override value.
     */
    source: 'static' | 'file' | 'command'
    /**
     * Original collected value before override, included only when include_original_values is enabled.
     */
    original_value?: unknown
  }
}
/**
 * Per-section collection status map.
 */
export interface Status {
  identity?: CollectorState
  hardware?: CollectorState
  os?: CollectorState
  network?: CollectorState
  software?: CollectorState
  security?: CollectorState
  custom?: CollectorState
}

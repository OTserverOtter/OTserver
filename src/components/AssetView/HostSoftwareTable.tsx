'use client'

import { Button } from '@payloadcms/ui'
import { useMemo, useState } from 'react'
import type { MicroOtterSoftwareItem } from '@/importers/microOtter'

const PAGE_SIZE = 50
const cell = (value?: string) => value || '—'

const formatDate = (value?: string) => {
  if (!value) return '—'
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return value
  return new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeZone: 'UTC' }).format(parsed)
}

export default function HostSoftwareTable({ items }: { items: MicroOtterSoftwareItem[] }) {
  const [query, setQuery] = useState('')
  const [manager, setManager] = useState('')
  const [page, setPage] = useState(1)

  const managers = useMemo(
    () =>
      [
        ...new Set(
          items.map((item) => item.manager).filter((value): value is string => Boolean(value)),
        ),
      ].sort((left, right) => left.localeCompare(right)),
    [items],
  )

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return items.filter((item) => {
      if (manager && item.manager !== manager) return false
      if (!needle) return true
      return [item.name, item.version, item.vendor, item.package_id, item.manager, item.purl]
        .filter(Boolean)
        .some((field) => String(field).toLowerCase().includes(needle))
    })
  }, [items, manager, query])

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const start = (currentPage - 1) * PAGE_SIZE
  const visible = filtered.slice(start, start + PAGE_SIZE)

  if (!items.length) {
    return <p className="asset-view__muted">No installed software packages were reported.</p>
  }

  return (
    <div className="asset-view__host-software">
      <div className="asset-view__host-software-controls">
        <label className="asset-view__host-filter">
          <span>Filter software</span>
          <input
            className="field-type__input"
            onChange={(event) => {
              setQuery(event.target.value)
              setPage(1)
            }}
            placeholder="Search by name, version, vendor, or package ID"
            type="search"
            value={query}
          />
        </label>
        {managers.length > 1 ? (
          <label className="asset-view__host-filter">
            <span>Package manager</span>
            <select
              className="field-type__input"
              onChange={(event) => {
                setManager(event.target.value)
                setPage(1)
              }}
              value={manager}
            >
              <option value="">All managers ({managers.length})</option>
              {managers.map((entry) => (
                <option key={entry} value={entry}>
                  {entry}
                </option>
              ))}
            </select>
          </label>
        ) : null}
      </div>

      <p className="asset-view__muted" role="status">
        {filtered.length
          ? `Showing ${start + 1}–${start + visible.length} of ${filtered.length} installed ${filtered.length === 1 ? 'package' : 'packages'}${filtered.length !== items.length ? ` (filtered from ${items.length})` : ''}.`
          : 'No installed software matches the current filter.'}
      </p>

      {visible.length ? (
        <div className="asset-view__table-wrap">
          <table className="asset-view__table">
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Version</th>
                <th scope="col">Vendor</th>
                <th scope="col">Manager</th>
                <th scope="col">Architecture</th>
                <th scope="col">Installed</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((item, index) => (
                <tr
                  key={`${item.manager || ''}:${item.package_id || item.name}:${item.version || ''}:${start + index}`}
                >
                  <td>
                    <strong>{item.name}</strong>
                    {item.package_id && item.package_id !== item.name ? (
                      <div className="asset-view__table-sub">
                        <code>{item.package_id}</code>
                      </div>
                    ) : null}
                    {item.purl ? (
                      <div className="asset-view__table-sub">
                        <code>{item.purl}</code>
                      </div>
                    ) : null}
                  </td>
                  <td>{cell(item.version)}</td>
                  <td>{cell(item.vendor)}</td>
                  <td>
                    {cell(item.manager)}
                    {item.scope ? ` (${item.scope})` : ''}
                  </td>
                  <td>{cell(item.architecture)}</td>
                  <td>{formatDate(item.install_date)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {totalPages > 1 ? (
        <nav aria-label="Installed software pages" className="asset-view__pagination">
          <Button
            buttonStyle="secondary"
            disabled={currentPage <= 1}
            margin={false}
            onClick={() => setPage((value) => Math.max(1, value - 1))}
            size="small"
            type="button"
          >
            Previous
          </Button>
          <span>
            Page {currentPage} of {totalPages}
          </span>
          <Button
            buttonStyle="secondary"
            disabled={currentPage >= totalPages}
            margin={false}
            onClick={() => setPage((value) => Math.min(totalPages, value + 1))}
            size="small"
            type="button"
          >
            Next
          </Button>
        </nav>
      ) : null}
    </div>
  )
}

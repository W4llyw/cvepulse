import { ArrowDown, ArrowUp, ArrowUpDown, Bookmark } from 'lucide-react';
import type { SortDirection, SortField, Vulnerability } from '../types';
import {
  cvssToTier,
  formatCvss,
  formatDate,
  formatEpss,
  getPrimaryVendorProduct,
  SEVERITY_BADGE_CLASS,
  SEVERITY_DOT_CLASS,
  SEVERITY_TEXT_CLASS,
} from '../utils/format';
import { getTagDescription, TABLE_HIDDEN_TAGS } from '../utils/tags';

interface VulnTableProps {
  vulnerabilities: Vulnerability[];
  sortField: SortField;
  sortDirection: SortDirection;
  onSort: (field: Exclude<SortField, 'default'>) => void;
  onSelect: (vuln: Vulnerability) => void;
  selectedCveId: string | null;
  selectedTags: string[];
  onToggleTag: (tag: string) => void;
  watchedIds: Set<string>;
  onToggleWatchlist: (cveId: string) => void;
}

function epssTextClass(score: number | null): string {
  if (score === null) return 'text-[#5c6b7d]';
  if (score >= 0.85) return 'text-purple-300';
  if (score >= 0.5) return 'text-red-300';
  if (score >= 0.2) return 'text-orange-300';
  return 'text-emerald-300';
}

function epssBarClass(score: number): string {
  if (score >= 0.85) return 'bg-purple-400';
  if (score >= 0.5) return 'bg-red-500';
  if (score >= 0.2) return 'bg-orange-400';
  return 'bg-emerald-400';
}

interface ColumnHeaderProps {
  label: string;
  field: Exclude<SortField, 'default'>;
  sortField: SortField;
  sortDirection: SortDirection;
  onSort: (field: Exclude<SortField, 'default'>) => void;
  align?: 'left' | 'right' | 'center';
}

function ColumnHeader({
  label,
  field,
  sortField,
  sortDirection,
  onSort,
  align = 'left',
}: ColumnHeaderProps) {
  const isActive = sortField === field;
  const alignClass =
    align === 'right'
      ? 'justify-end'
      : align === 'center'
        ? 'justify-center'
        : 'justify-start';

  return (
    <th
      scope="col"
      className="px-3.5 py-2.5 font-mono text-[11px] font-medium tracking-wider text-[#8b99ab] uppercase"
    >
      <button
        type="button"
        onClick={() => onSort(field)}
        className={`inline-flex w-full items-center gap-1 transition hover:text-[#e6edf3] ${alignClass}`}
      >
        <span>{label}</span>
        {isActive ? (
          sortDirection === 'asc' ? (
            <ArrowUp className="h-3.5 w-3.5 text-emerald-400" />
          ) : (
            <ArrowDown className="h-3.5 w-3.5 text-emerald-400" />
          )
        ) : (
          <ArrowUpDown className="h-3 w-3 text-[#415063]" />
        )}
      </button>
    </th>
  );
}

export function VulnTable({
  vulnerabilities,
  sortField,
  sortDirection,
  onSort,
  onSelect,
  selectedCveId,
  selectedTags,
  onToggleTag,
  watchedIds,
  onToggleWatchlist,
}: VulnTableProps) {
  if (vulnerabilities.length === 0) {
    return (
      <div className="rounded-xl border border-[#1c2633] bg-[#0a0e14] px-6 py-12 text-center">
        <p className="text-sm font-medium text-[#c9d4e0]">
          No vulnerabilities match your current search or filter criteria.
        </p>
        <p className="mt-1 text-xs text-[#5c6b7d]">
          Try clearing filters or searching for another CVE ID, vendor, or product.
        </p>
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded-xl border border-[#1c2633] bg-[#0a0e14]">
      <div className="overflow-x-auto">
        <table className="min-w-full divide-y divide-[#1c2633] text-left text-sm">
          <thead className="bg-[#0e141d]">
            <tr>
              <ColumnHeader
                label="CVE ID"
                field="cve_id"
                sortField={sortField}
                sortDirection={sortDirection}
                onSort={onSort}
              />
              <ColumnHeader
                label="Title"
                field="title"
                sortField={sortField}
                sortDirection={sortDirection}
                onSort={onSort}
              />
              <ColumnHeader
                label="Vendor / Product"
                field="vendor"
                sortField={sortField}
                sortDirection={sortDirection}
                onSort={onSort}
              />
              <ColumnHeader
                label="CVSS"
                field="cvss"
                sortField={sortField}
                sortDirection={sortDirection}
                onSort={onSort}
                align="right"
              />
              <ColumnHeader
                label="EPSS"
                field="epss"
                sortField={sortField}
                sortDirection={sortDirection}
                onSort={onSort}
                align="right"
              />
              <ColumnHeader
                label="KEV"
                field="kev"
                sortField={sortField}
                sortDirection={sortDirection}
                onSort={onSort}
                align="center"
              />
              <ColumnHeader
                label="Published"
                field="published"
                sortField={sortField}
                sortDirection={sortDirection}
                onSort={onSort}
                align="right"
              />
            </tr>
          </thead>
          <tbody className="divide-y divide-[#151e29]">
            {vulnerabilities.map((vuln) => {
              const vp = getPrimaryVendorProduct(vuln);
              const isSelected = selectedCveId === vuln.cve_id;
              const tier = vuln.severity.priority_tier;
              const nonRedundantTags = vuln.tags.filter(
                (t) => !TABLE_HIDDEN_TAGS.has(t.toLowerCase())
              );
              const inlineTags = nonRedundantTags.slice(0, 3);
              const hiddenExtraTags = Math.max(0, nonRedundantTags.length - inlineTags.length);

              return (
                <tr
                  key={vuln.cve_id}
                  tabIndex={0}
                  onClick={() => onSelect(vuln)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onSelect(vuln);
                    }
                  }}
                  className={`cursor-pointer transition focus:bg-[#121b26] focus:outline-none ${
                    isSelected ? 'bg-cyan-500/10' : 'hover:bg-[#101722]'
                  }`}
                >
                  <td className="whitespace-nowrap px-3.5 py-3 align-top">
                    <div className="flex items-center gap-2">
                      <span
                        className={`h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT_CLASS[tier]}`}
                        title={`Severity: ${tier}`}
                      />
                      <span className="font-mono text-xs font-semibold text-cyan-300">
                        {vuln.cve_id}
                      </span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onToggleWatchlist(vuln.cve_id);
                        }}
                        title={
                          watchedIds.has(vuln.cve_id)
                            ? `Remove ${vuln.cve_id} from watchlist`
                            : `Add ${vuln.cve_id} to watchlist`
                        }
                        aria-label={
                          watchedIds.has(vuln.cve_id)
                            ? `Remove ${vuln.cve_id} from watchlist`
                            : `Add ${vuln.cve_id} to watchlist`
                        }
                        aria-pressed={watchedIds.has(vuln.cve_id)}
                        className={`rounded p-0.5 transition ${
                          watchedIds.has(vuln.cve_id)
                            ? 'text-cyan-300 hover:text-white'
                            : 'text-[#415063] hover:text-[#c9d4e0]'
                        }`}
                      >
                        <Bookmark
                          className={`h-3.5 w-3.5 ${
                            watchedIds.has(vuln.cve_id) ? 'fill-current' : ''
                          }`}
                        />
                      </button>
                    </div>
                    <span
                      className={`ml-4 mt-0.5 block font-mono text-[11px] capitalize ${SEVERITY_TEXT_CLASS[tier]}`}
                    >
                      {tier}
                    </span>
                  </td>

                  <td className="max-w-md px-3.5 py-3 align-top">
                    <p className="line-clamp-2 font-medium text-[#e6edf3]">
                      {vuln.title}
                    </p>
                    {inlineTags.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap items-center gap-1">
                        {inlineTags.map((tag) => {
                          const isRansomware = tag.toLowerCase() === 'ransomware';
                          const isActive = selectedTags.includes(tag);
                          const desc = getTagDescription(tag);
                          return (
                            <button
                              key={tag}
                              type="button"
                              title={
                                desc
                                  ? `${tag}: ${desc} (click to filter)`
                                  : `Filter by ${tag}`
                              }
                              onClick={(e) => {
                                e.stopPropagation();
                                onToggleTag(tag);
                              }}
                              className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] transition ${
                                isActive
                                  ? 'border-[#34d399] bg-[#082d22] font-medium text-[#ffffff]'
                                  : isRansomware
                                    ? 'border-[#ef4444]/45 bg-[#2e1216] font-medium text-[#fecaca] hover:border-[#f87171]'
                                    : 'border-[#1c2633] bg-[#0e141d] text-[#8b99ab] hover:border-[#2c3b4f] hover:text-[#e6edf3]'
                              }`}
                            >
                              {tag}
                            </button>
                          );
                        })}
                        {hiddenExtraTags > 0 && (
                          <span className="font-mono text-[10px] text-[#5c6b7d]">
                            +{hiddenExtraTags}
                          </span>
                        )}
                      </div>
                    )}
                  </td>

                  <td className="max-w-[220px] px-3.5 py-3 align-top">
                    <p className="truncate text-xs font-medium text-[#e6edf3]">
                      {vp.vendor}
                    </p>
                    <p className="truncate text-xs text-[#8b99ab]">
                      {vp.product}
                      {vp.extraCount > 0 && (
                        <span className="ml-1 text-[#5c6b7d]">+{vp.extraCount}</span>
                      )}
                    </p>
                  </td>

                  <td className="whitespace-nowrap px-3.5 py-3 text-right align-top">
                    {vuln.severity.cvss_score !== null ? (
                      <span
                        className={`inline-block rounded-md border px-1.5 py-0.5 font-mono text-xs font-semibold tabular-nums ${SEVERITY_BADGE_CLASS[cvssToTier(vuln.severity.cvss_score)]}`}
                      >
                        {formatCvss(vuln.severity.cvss_score)}
                      </span>
                    ) : (
                      <span className="font-mono text-xs text-[#415063]">—</span>
                    )}
                  </td>

                  <td className="whitespace-nowrap px-3.5 py-3 text-right align-top">
                    <span
                      className={`font-mono text-xs font-medium tabular-nums ${epssTextClass(vuln.severity.epss_score)}`}
                    >
                      {formatEpss(vuln.severity.epss_score)}
                    </span>
                    {vuln.severity.epss_score !== null && (
                      <div className="ml-auto mt-1 h-1 w-14 overflow-hidden rounded-full bg-[#151e29]">
                        <div
                          className={`h-full rounded-full ${epssBarClass(vuln.severity.epss_score)}`}
                          style={{
                            width: `${Math.min(100, Math.max(4, vuln.severity.epss_score * 100))}%`,
                          }}
                        />
                      </div>
                    )}
                  </td>

                  <td className="whitespace-nowrap px-3.5 py-3 text-center align-top">
                    {vuln.severity.is_kev ? (
                      <span
                        title={
                          vuln.dates.kev_added
                            ? `Added to CISA KEV on ${vuln.dates.kev_added}`
                            : 'Listed in CISA KEV'
                        }
                        className="inline-flex items-center rounded-md border border-amber-500/45 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold tracking-wide text-amber-200"
                      >
                        KEV
                      </span>
                    ) : (
                      <span className="text-xs text-[#415063]">—</span>
                    )}
                  </td>

                  <td className="whitespace-nowrap px-3.5 py-3 text-right align-top">
                    <span className="font-mono text-xs text-[#c9d4e0] tabular-nums">
                      {formatDate(vuln.dates.published)}
                    </span>
                    {vuln.dates.kev_added && vuln.dates.kev_added !== vuln.dates.published && (
                      <span className="mt-0.5 block font-mono text-[10px] text-amber-400/80 tabular-nums">
                        KEV {vuln.dates.kev_added}
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

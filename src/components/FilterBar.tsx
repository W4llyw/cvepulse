import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Bookmark,
  Check,
  ChevronDown,
  Copy,
  Loader2,
  Plus,
  RotateCcw,
  Search,
  Tag,
  Trash2,
  X,
} from 'lucide-react';
import type { FilterState, Vulnerability } from '../types';
import { copyToClipboard } from '../utils/format';
import { getTagDescription, type TagFacet } from '../utils/tags';
import { buildWatchlistExportJson } from '../utils/watchlist';

interface FilterBarProps {
  query: string;
  onQueryChange: (value: string) => void;
  filters: FilterState;
  onToggleFilter: (key: keyof FilterState) => void;
  availableTags: TagFacet[];
  selectedTags: string[];
  onToggleTag: (tag: string) => void;
  onClearTags: () => void;
  watchedVulnerabilities: Vulnerability[];
  onAddWatchlistCve: (cveId: string) => Promise<{ ok: boolean; message: string }>;
  onRemoveWatchlistCve: (cveId: string) => void;
  onSelectVuln: (vuln: Vulnerability) => void;
  onReset: () => void;
  filteredCount: number;
  totalCount: number;
}

const CHIPS: Array<{
  key: keyof FilterState;
  label: string;
  activeClass: string;
}> = [
  {
    key: 'kevOnly',
    label: 'KEV only',
    activeClass: 'border-[#f59e0b] bg-[#2f1f06] text-[#ffffff]',
  },
  {
    key: 'watchlistOnly',
    label: 'Watchlist',
    activeClass: 'border-[#22d3ee] bg-[#072a36] text-[#ffffff]',
  },
  {
    key: 'critical',
    label: 'Critical',
    activeClass: 'border-[#c084fc] bg-[#25153b] text-[#ffffff]',
  },
  {
    key: 'high',
    label: 'High',
    activeClass: 'border-[#f87171] bg-[#331317] text-[#ffffff]',
  },
  {
    key: 'highEpss',
    label: 'EPSS ≥ 0.5',
    activeClass: 'border-[#22d3ee] bg-[#072a36] text-[#ffffff]',
  },
];

export function FilterBar({
  query,
  onQueryChange,
  filters,
  onToggleFilter,
  availableTags,
  selectedTags,
  onToggleTag,
  onClearTags,
  watchedVulnerabilities,
  onAddWatchlistCve,
  onRemoveWatchlistCve,
  onSelectVuln,
  onReset,
  filteredCount,
  totalCount,
}: FilterBarProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const tagMenuRef = useRef<HTMLDivElement>(null);
  const tagSearchRef = useRef<HTMLInputElement>(null);
  const watchlistMenuRef = useRef<HTMLDivElement>(null);
  const watchlistInputRef = useRef<HTMLInputElement>(null);
  const [tagMenuOpen, setTagMenuOpen] = useState(false);
  const [tagSearch, setTagSearch] = useState('');
  const [watchlistMenuOpen, setWatchlistMenuOpen] = useState(false);
  const [watchlistInput, setWatchlistInput] = useState('');
  const [watchlistBusy, setWatchlistBusy] = useState(false);
  const [watchlistStatus, setWatchlistStatus] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);
  const [copiedWatchlist, setCopiedWatchlist] = useState(false);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (
        event.key === '/' &&
        document.activeElement?.tagName !== 'INPUT' &&
        document.activeElement?.tagName !== 'TEXTAREA'
      ) {
        event.preventDefault();
        inputRef.current?.focus();
      } else if (event.key === 'Escape') {
        if (tagMenuOpen) setTagMenuOpen(false);
        if (watchlistMenuOpen) setWatchlistMenuOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [tagMenuOpen, watchlistMenuOpen]);

  useEffect(() => {
    if (!tagMenuOpen) return;
    tagSearchRef.current?.focus();
    const handleClickOutside = (event: MouseEvent) => {
      if (tagMenuRef.current && !tagMenuRef.current.contains(event.target as Node)) {
        setTagMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, [tagMenuOpen]);

  useEffect(() => {
    if (!watchlistMenuOpen) return;
    watchlistInputRef.current?.focus();
    const handleClickOutside = (event: MouseEvent) => {
      if (
        watchlistMenuRef.current &&
        !watchlistMenuRef.current.contains(event.target as Node)
      ) {
        setWatchlistMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, [watchlistMenuOpen]);

  const handleWatchlistSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!watchlistInput.trim() || watchlistBusy) return;
    setWatchlistBusy(true);
    setWatchlistStatus(null);
    const result = await onAddWatchlistCve(watchlistInput);
    setWatchlistBusy(false);
    setWatchlistStatus(result);
    if (result.ok) {
      setWatchlistInput('');
    }
  };

  const handleCopyWatchlistJson = async () => {
    const json = buildWatchlistExportJson(watchedVulnerabilities.map((v) => v.cve_id));
    const ok = await copyToClipboard(json);
    if (ok) {
      setCopiedWatchlist(true);
      window.setTimeout(() => setCopiedWatchlist(false), 1800);
    }
  };

  const filteredTagOptions = useMemo(() => {
    const q = tagSearch.trim().toLowerCase();
    if (!q) return availableTags;
    return availableTags.filter(
      (facet) =>
        facet.tag.toLowerCase().includes(q) ||
        (facet.description?.toLowerCase().includes(q) ?? false)
    );
  }, [availableTags, tagSearch]);

  const selectedSet = useMemo(() => new Set(selectedTags), [selectedTags]);

  const hasActiveFilters =
    query.trim().length > 0 ||
    filters.kevOnly ||
    filters.watchlistOnly ||
    filters.critical ||
    filters.high ||
    filters.highEpss ||
    selectedTags.length > 0;

  return (
    <section
      aria-label="Search and filters"
      className="sticky top-0 z-20 -mx-4 space-y-3 border-b border-[#1c2633]/80 bg-[#05070a]/92 px-4 py-3 backdrop-blur-md sm:-mx-6 sm:px-6"
    >
      <div className="relative">
        <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#5c6b7d]" />
        <input
          ref={inputRef}
          type="text"
          value={query}
          onChange={(e) => onQueryChange(e.target.value)}
          placeholder="Search by CVE ID, title, vendor, or product..."
          aria-label="Search vulnerabilities"
          className="w-full rounded-xl border border-[#1c2633] bg-[#0a0e14] py-2.5 pl-10 pr-24 text-sm text-[#e6edf3] placeholder:text-[#5c6b7d] focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
        />
        <div className="absolute right-3 top-1/2 flex -translate-y-1/2 items-center gap-1.5">
          {query ? (
            <button
              type="button"
              onClick={() => onQueryChange('')}
              aria-label="Clear search"
              className="rounded-md p-1 text-[#8b99ab] transition hover:bg-[#121b26] hover:text-[#e6edf3]"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          ) : (
            <span
              title="Press / anywhere to focus search"
              className="hidden items-center gap-1 font-mono text-[11px] text-[#5c6b7d] sm:inline-flex"
            >
              <span>Press</span>
              <kbd className="rounded-md border border-[#263344] bg-[#0e141d] px-1.5 py-0.5 font-mono text-[11px] text-[#8b99ab]">
                /
              </kbd>
            </span>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          {CHIPS.map((chip) => {
            const active = filters[chip.key];
            return (
              <button
                key={chip.key}
                type="button"
                aria-pressed={active}
                onClick={() => onToggleFilter(chip.key)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs font-medium transition ${
                  active
                    ? chip.activeClass
                    : 'border-[#1c2633] bg-[#0a0e14] text-[#8b99ab] hover:border-[#2c3b4f] hover:text-[#e6edf3]'
                }`}
              >
                <span className={active ? 'text-[#ffffff]' : undefined}>{chip.label}</span>
                {chip.key === 'watchlistOnly' && watchedVulnerabilities.length > 0 && (
                  <span
                    className={`rounded px-1 font-mono text-[10px] tabular-nums ${
                      active ? 'bg-[#164e63] text-[#ffffff]' : 'bg-[#121b26] text-cyan-300'
                    }`}
                  >
                    {watchedVulnerabilities.length}
                  </span>
                )}
              </button>
            );
          })}

          {/* Browseable Tags Dropdown */}
          <div ref={tagMenuRef} className="relative">
            <button
              type="button"
              aria-expanded={tagMenuOpen}
              aria-haspopup="listbox"
              onClick={() => setTagMenuOpen((open) => !open)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs font-medium transition ${
                selectedTags.length > 0 || tagMenuOpen
                  ? 'border-[#34d399] bg-[#082d22] text-[#ffffff]'
                  : 'border-[#1c2633] bg-[#0a0e14] text-[#8b99ab] hover:border-[#2c3b4f] hover:text-[#e6edf3]'
              }`}
            >
              <Tag className="h-3 w-3" />
              <span className={selectedTags.length > 0 || tagMenuOpen ? 'text-[#ffffff]' : undefined}>
                Tags
              </span>
              {selectedTags.length > 0 ? (
                <span className="rounded bg-[#115e46] px-1 font-mono text-[10px] text-[#ffffff] tabular-nums">
                  {selectedTags.length}
                </span>
              ) : (
                <span className="font-mono text-[10px] text-[#5c6b7d] tabular-nums">
                  {availableTags.length}
                </span>
              )}
              <ChevronDown
                className={`h-3 w-3 transition-transform ${tagMenuOpen ? 'rotate-180' : ''}`}
              />
            </button>

            {tagMenuOpen && (
              <div className="absolute left-0 z-30 mt-1.5 w-80 max-w-[calc(100vw-2rem)] overflow-hidden rounded-xl border border-[#263344] bg-[#0a0e14] shadow-2xl">
                <div className="border-b border-[#1c2633] p-2">
                  <div className="relative">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#5c6b7d]" />
                    <input
                      ref={tagSearchRef}
                      type="text"
                      value={tagSearch}
                      onChange={(e) => setTagSearch(e.target.value)}
                      placeholder="Search tags or CWE (e.g. ransomware, SSRF)..."
                      className="w-full rounded-lg border border-[#1c2633] bg-[#05070a] py-1.5 pl-8 pr-7 text-xs text-[#e6edf3] placeholder:text-[#5c6b7d] focus:border-emerald-500/60 focus:outline-none"
                    />
                    {tagSearch && (
                      <button
                        type="button"
                        onClick={() => setTagSearch('')}
                        aria-label="Clear tag search"
                        className="absolute right-2 top-1/2 -translate-y-1/2 text-[#5c6b7d] hover:text-[#e6edf3]"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    )}
                  </div>
                </div>

                <div className="max-h-64 overflow-y-auto p-1.5">
                  {filteredTagOptions.length === 0 ? (
                    <p className="px-2.5 py-4 text-center text-xs text-[#5c6b7d]">
                      No matching tags found.
                    </p>
                  ) : (
                    <ul role="listbox" aria-multiselectable="true" className="space-y-0.5">
                      {filteredTagOptions.map((facet) => {
                        const isSelected = selectedSet.has(facet.tag);
                        return (
                          <li key={facet.tag}>
                            <button
                              type="button"
                              role="option"
                              aria-selected={isSelected}
                              onClick={() => onToggleTag(facet.tag)}
                              className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition ${
                                isSelected
                                  ? 'bg-[#082d22] text-[#ffffff]'
                                  : 'text-[#c9d4e0] hover:bg-[#121b26] hover:text-[#e6edf3]'
                              }`}
                            >
                              <div className="flex min-w-0 items-center gap-2">
                                <span
                                  className={`flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded border ${
                                    isSelected
                                      ? 'border-[#34d399] bg-[#10b981] text-[#05070a]'
                                      : 'border-[#2c3b4f] bg-[#05070a]'
                                  }`}
                                >
                                  {isSelected && <Check className="h-2.5 w-2.5 stroke-[3]" />}
                                </span>
                                <div className="min-w-0">
                                  <span
                                    className={`font-mono font-medium ${
                                      isSelected ? 'text-[#ffffff]' : ''
                                    }`}
                                  >
                                    {facet.tag}
                                  </span>
                                  {facet.description && (
                                    <span
                                      className={`ml-1.5 truncate text-[11px] ${
                                        isSelected ? 'text-[#d1fae5]' : 'text-[#8b99ab]'
                                      }`}
                                    >
                                      · {facet.description}
                                    </span>
                                  )}
                                </div>
                              </div>
                              <span
                                className={`shrink-0 font-mono text-[11px] tabular-nums ${
                                  isSelected ? 'text-[#ffffff]' : 'text-[#5c6b7d]'
                                }`}
                              >
                                {facet.count}
                              </span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>

                {selectedTags.length > 0 && (
                  <div className="flex items-center justify-between border-t border-[#1c2633] bg-[#070a0f] px-3 py-1.5 text-[11px]">
                    <span className="font-mono text-[#8b99ab]">
                      {selectedTags.length} tag{selectedTags.length > 1 ? 's' : ''} active
                    </span>
                    <button
                      type="button"
                      onClick={onClearTags}
                      className="font-mono font-medium text-emerald-300 transition hover:text-emerald-200"
                    >
                      Clear tags
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Manage Watchlist Dropdown (Add / Remove CVEs) */}
          <div ref={watchlistMenuRef} className="relative">
            <button
              type="button"
              aria-expanded={watchlistMenuOpen}
              onClick={() => {
                setWatchlistMenuOpen((open) => !open);
                setWatchlistStatus(null);
              }}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs font-medium transition ${
                watchlistMenuOpen
                  ? 'border-[#22d3ee] bg-[#072a36] text-[#ffffff]'
                  : 'border-[#1c2633] bg-[#0a0e14] text-[#8b99ab] hover:border-[#2c3b4f] hover:text-[#e6edf3]'
              }`}
            >
              <Bookmark className="h-3 w-3" />
              <span className={watchlistMenuOpen ? 'text-[#ffffff]' : undefined}>
                Edit Watchlist
              </span>
              <ChevronDown
                className={`h-3 w-3 transition-transform ${watchlistMenuOpen ? 'rotate-180' : ''}`}
              />
            </button>

            {watchlistMenuOpen && (
              <div className="absolute left-0 z-30 mt-1.5 w-88 max-w-[calc(100vw-2rem)] overflow-hidden rounded-xl border border-[#263344] bg-[#0a0e14] shadow-2xl">
                <form
                  onSubmit={(e) => void handleWatchlistSubmit(e)}
                  className="border-b border-[#1c2633] p-2.5"
                >
                  <label
                    htmlFor="watchlist-add-input"
                    className="mb-1.5 block font-mono text-[11px] font-medium text-[#8b99ab]"
                  >
                    Add any CVE ID (live lookup via CVE.org + EPSS)
                  </label>
                  <div className="flex items-center gap-1.5">
                    <input
                      id="watchlist-add-input"
                      ref={watchlistInputRef}
                      type="text"
                      value={watchlistInput}
                      onChange={(e) => setWatchlistInput(e.target.value)}
                      placeholder="e.g. CVE-2026-145930"
                      disabled={watchlistBusy}
                      className="min-w-0 flex-1 rounded-lg border border-[#1c2633] bg-[#05070a] px-2.5 py-1.5 font-mono text-xs text-[#e6edf3] placeholder:text-[#5c6b7d] focus:border-cyan-400/60 focus:outline-none disabled:opacity-60"
                    />
                    <button
                      type="submit"
                      disabled={watchlistBusy || !watchlistInput.trim()}
                      className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-[#22d3ee] bg-[#072a36] px-2.5 py-1.5 font-mono text-xs font-medium text-[#ffffff] transition hover:bg-[#0c3c4c] disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {watchlistBusy ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Plus className="h-3.5 w-3.5" />
                      )}
                      <span>Add</span>
                    </button>
                  </div>
                  {watchlistStatus && (
                    <p
                      className={`mt-1.5 font-mono text-[11px] ${
                        watchlistStatus.ok ? 'text-emerald-300' : 'text-red-300'
                      }`}
                    >
                      {watchlistStatus.message}
                    </p>
                  )}
                </form>

                <div className="max-h-60 overflow-y-auto p-1.5">
                  {watchedVulnerabilities.length === 0 ? (
                    <p className="px-2.5 py-4 text-center text-xs text-[#5c6b7d]">
                      No CVEs on your watchlist yet. Add a CVE ID above or click the bookmark icon
                      on any row.
                    </p>
                  ) : (
                    <ul className="space-y-0.5">
                      {watchedVulnerabilities.map((vuln) => (
                        <li
                          key={vuln.cve_id}
                          className="flex items-center justify-between gap-2 rounded-lg px-2 py-1.5 transition hover:bg-[#121b26]"
                        >
                          <button
                            type="button"
                            onClick={() => {
                              onSelectVuln(vuln);
                              setWatchlistMenuOpen(false);
                            }}
                            className="min-w-0 flex-1 text-left"
                          >
                            <span className="block font-mono text-xs font-semibold text-cyan-300">
                              {vuln.cve_id}
                            </span>
                            <span className="block truncate text-[11px] text-[#8b99ab]">
                              {vuln.title}
                            </span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onRemoveWatchlistCve(vuln.cve_id)}
                            title={`Remove ${vuln.cve_id} from watchlist`}
                            aria-label={`Remove ${vuln.cve_id} from watchlist`}
                            className="shrink-0 rounded-md p-1 text-[#8b99ab] transition hover:bg-red-500/20 hover:text-white"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {watchedVulnerabilities.length > 0 && (
                  <div className="flex items-center justify-between border-t border-[#1c2633] bg-[#070a0f] px-3 py-1.5 text-[11px]">
                    <span className="font-mono text-[#8b99ab]">
                      Saved in browser
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopyWatchlistJson()}
                      title="Copy as scripts/watchlist.json to track globally in repo"
                      className="inline-flex items-center gap-1 font-mono font-medium text-cyan-300 transition hover:text-white"
                    >
                      {copiedWatchlist ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-400" />
                          <span className="text-emerald-300">Copied JSON</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" />
                          <span>Copy watchlist.json</span>
                        </>
                      )}
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Active Selected Tag Pills */}
          {selectedTags.map((tag) => (
            <button
              key={tag}
              type="button"
              onClick={() => onToggleTag(tag)}
              title={getTagDescription(tag) ?? `Remove ${tag} filter`}
              className="inline-flex items-center gap-1 rounded-lg border border-[#34d399] bg-[#082d22] px-2 py-1 font-mono text-[11px] font-medium text-[#ffffff] transition hover:bg-[#0d4232]"
            >
              <span className="text-[#ffffff]">#{tag}</span>
              <X className="h-3 w-3 text-[#ffffff]" />
            </button>
          ))}

          {hasActiveFilters && (
            <button
              type="button"
              onClick={onReset}
              className="inline-flex items-center gap-1 rounded-lg px-2 py-1 font-mono text-xs text-[#8b99ab] transition hover:bg-[#121b26] hover:text-[#e6edf3]"
            >
              <RotateCcw className="h-3 w-3" />
              Reset
            </button>
          )}
        </div>

        <p className="font-mono text-xs text-[#5c6b7d] tabular-nums">
          Showing <span className="font-medium text-[#c9d4e0]">{filteredCount}</span> of{' '}
          <span className="font-medium text-[#c9d4e0]">{totalCount}</span> vulnerabilities
        </p>
      </div>
    </section>
  );
}

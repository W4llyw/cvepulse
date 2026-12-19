import { useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronDown, RotateCcw, Search, Tag, X } from 'lucide-react';
import type { FilterState } from '../types';
import { getTagDescription, type TagFacet } from '../utils/tags';

interface FilterBarProps {
  query: string;
  onQueryChange: (value: string) => void;
  filters: FilterState;
  onToggleFilter: (key: keyof FilterState) => void;
  availableTags: TagFacet[];
  selectedTags: string[];
  onToggleTag: (tag: string) => void;
  onClearTags: () => void;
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
    activeClass: 'border-amber-500/60 bg-amber-500/15 text-amber-200',
  },
  {
    key: 'critical',
    label: 'Critical',
    activeClass: 'border-purple-500/60 bg-purple-500/15 text-purple-200',
  },
  {
    key: 'high',
    label: 'High',
    activeClass: 'border-red-500/60 bg-red-500/15 text-red-200',
  },
  {
    key: 'highEpss',
    label: 'EPSS ≥ 0.5',
    activeClass: 'border-cyan-500/60 bg-cyan-500/15 text-cyan-200',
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
  onReset,
  filteredCount,
  totalCount,
}: FilterBarProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const tagMenuRef = useRef<HTMLDivElement>(null);
  const tagSearchRef = useRef<HTMLInputElement>(null);
  const [tagMenuOpen, setTagMenuOpen] = useState(false);
  const [tagSearch, setTagSearch] = useState('');

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (
        event.key === '/' &&
        document.activeElement?.tagName !== 'INPUT' &&
        document.activeElement?.tagName !== 'TEXTAREA'
      ) {
        event.preventDefault();
        inputRef.current?.focus();
      } else if (event.key === 'Escape' && tagMenuOpen) {
        setTagMenuOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [tagMenuOpen]);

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
                className={`rounded-lg border px-2.5 py-1 font-mono text-xs font-medium transition ${
                  active
                    ? chip.activeClass
                    : 'border-[#1c2633] bg-[#0a0e14] text-[#8b99ab] hover:border-[#2c3b4f] hover:text-[#e6edf3]'
                }`}
              >
                {chip.label}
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
                  ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-200'
                  : 'border-[#1c2633] bg-[#0a0e14] text-[#8b99ab] hover:border-[#2c3b4f] hover:text-[#e6edf3]'
              }`}
            >
              <Tag className="h-3 w-3" />
              <span>Tags</span>
              {selectedTags.length > 0 ? (
                <span className="rounded bg-emerald-500/30 px-1 font-mono text-[10px] text-emerald-100 tabular-nums">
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
                                  ? 'bg-emerald-500/15 text-emerald-100'
                                  : 'text-[#c9d4e0] hover:bg-[#121b26] hover:text-[#e6edf3]'
                              }`}
                            >
                              <div className="flex min-w-0 items-center gap-2">
                                <span
                                  className={`flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded border ${
                                    isSelected
                                      ? 'border-emerald-400 bg-emerald-500 text-[#05070a]'
                                      : 'border-[#2c3b4f] bg-[#05070a]'
                                  }`}
                                >
                                  {isSelected && <Check className="h-2.5 w-2.5 stroke-[3]" />}
                                </span>
                                <div className="min-w-0">
                                  <span className="font-mono font-medium">
                                    {facet.tag}
                                  </span>
                                  {facet.description && (
                                    <span className="ml-1.5 truncate text-[11px] text-[#8b99ab]">
                                      · {facet.description}
                                    </span>
                                  )}
                                </div>
                              </div>
                              <span className="shrink-0 font-mono text-[11px] text-[#5c6b7d] tabular-nums">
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

          {/* Active Selected Tag Pills */}
          {selectedTags.map((tag) => (
            <button
              key={tag}
              type="button"
              onClick={() => onToggleTag(tag)}
              title={getTagDescription(tag) ?? `Remove ${tag} filter`}
              className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/50 bg-emerald-500/15 px-2 py-1 font-mono text-[11px] font-medium text-emerald-200 transition hover:border-emerald-400 hover:bg-emerald-500/25"
            >
              <span>#{tag}</span>
              <X className="h-3 w-3 text-emerald-300" />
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

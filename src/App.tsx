import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';
import { DetailDrawer } from './components/DetailDrawer';
import { FilterBar } from './components/FilterBar';
import { StatsBar } from './components/StatsBar';
import { VulnTable } from './components/VulnTable';
import type {
  FilterState,
  SortDirection,
  SortField,
  VulnFeedEnvelope,
  Vulnerability,
} from './types';
import {
  compareCveIds,
  formatUpdatedTimestamp,
  getPrimaryVendorProduct,
  isFeedFresh,
} from './utils/format';
import { getTagDescription, type TagFacet } from './utils/tags';
import {
  fetchLiveCveRecord,
  loadWatchlistState,
  normalizeCveId,
  saveWatchlistState,
  type StoredWatchlistState,
} from './utils/watchlist';

const INITIAL_FILTERS: FilterState = {
  kevOnly: false,
  watchlistOnly: false,
  critical: false,
  high: false,
  highEpss: false,
};

function normalizeSearchToken(token: string): string {
  // Support leading `/` or `#` (e.g. `/php`, `/cve-2026`, `#ransomware`)
  // while preserving multi-segment paths such as `/etc/passwd`.
  if (token.startsWith('/') && !token.slice(1).includes('/')) {
    return token.slice(1);
  }
  if (token.startsWith('#')) {
    return token.slice(1);
  }
  return token;
}

function matchesSearch(vuln: Vulnerability, rawQuery: string): boolean {
  const tokens = rawQuery
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .map(normalizeSearchToken)
    .filter(Boolean);
  if (tokens.length === 0) return true;

  const haystack = [
    vuln.cve_id,
    vuln.title,
    vuln.summary,
    vuln.severity.priority_tier,
    vuln.dates.published ?? '',
    vuln.dates.kev_added ?? '',
    ...vuln.tags.flatMap((t) => {
      const desc = getTagDescription(t);
      return desc ? [t, desc] : [t];
    }),
    ...vuln.affected.flatMap((a) => [a.vendor, a.product, a.versions]),
    ...(vuln.attributions ?? []).flatMap((a) => [a.name, ...a.aliases, a.source]),
    ...(vuln.articles ?? []).flatMap((art) => [art.title, art.source]),
  ]
    .join(' ')
    .toLowerCase();

  return tokens.every((token) => haystack.includes(token));
}

export default function App() {
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [sources, setSources] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [query, setQuery] = useState('');
  const [filters, setFilters] = useState<FilterState>(INITIAL_FILTERS);
  const [selectedTags, setSelectedTags] = useState<string[]>([]);
  const [sortField, setSortField] = useState<SortField>('cve_id');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');
  const [selectedCveId, setSelectedCveId] = useState<string | null>(null);
  const [watchlistState, setWatchlistState] = useState<StoredWatchlistState>(() =>
    loadWatchlistState()
  );

  useEffect(() => {
    saveWatchlistState(watchlistState);
  }, [watchlistState]);

  const loadFeed = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await fetch('/data/vulns-latest.json', {
        cache: 'no-cache',
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} while loading /data/vulns-latest.json`);
      }
      const data: VulnFeedEnvelope | Vulnerability[] = await response.json();
      if (Array.isArray(data)) {
        setVulnerabilities(data);
        setLastUpdated(data[0]?.dates?.last_updated ?? null);
        setSources([]);
      } else {
        const list = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
        setVulnerabilities(list);
        setLastUpdated(data.generated_at ?? list[0]?.dates?.last_updated ?? null);
        setSources(Array.isArray(data.sources) ? data.sources : []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load vulnerability feed.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadFeed();
  }, [loadFeed]);

  const staticWatchlistIds = useMemo(() => {
    const set = new Set<string>();
    for (const v of vulnerabilities) {
      if (v.tags.includes('watchlist')) {
        set.add(v.cve_id);
      }
    }
    return set;
  }, [vulnerabilities]);

  const watchedIds = useMemo(() => {
    const dismissed = new Set(watchlistState.dismissed);
    const set = new Set<string>();
    for (const cid of staticWatchlistIds) {
      if (!dismissed.has(cid)) set.add(cid);
    }
    for (const cid of watchlistState.ids) {
      set.add(cid);
    }
    return set;
  }, [staticWatchlistIds, watchlistState.dismissed, watchlistState.ids]);

  const allVulnerabilities = useMemo(() => {
    const staticIds = new Set<string>();
    const merged: Vulnerability[] = vulnerabilities.map((v) => {
      staticIds.add(v.cve_id);
      const isWatched = watchedIds.has(v.cve_id);
      const hasTag = v.tags.includes('watchlist');
      if (isWatched && !hasTag) {
        return { ...v, tags: ['watchlist', ...v.tags] };
      }
      if (!isWatched && hasTag) {
        return { ...v, tags: v.tags.filter((t) => t !== 'watchlist') };
      }
      return v;
    });

    for (const cid of watchedIds) {
      if (staticIds.has(cid)) continue;
      const custom = watchlistState.customRecords[cid];
      if (custom) {
        const tags = custom.tags.includes('watchlist')
          ? custom.tags
          : ['watchlist', ...custom.tags];
        merged.push({ ...custom, tags });
      }
    }
    return merged;
  }, [vulnerabilities, watchedIds, watchlistState.customRecords]);

  const selectedVuln = useMemo(
    () =>
      selectedCveId
        ? allVulnerabilities.find((v) => v.cve_id === selectedCveId) ?? null
        : null,
    [allVulnerabilities, selectedCveId]
  );

  const watchedVulnerabilities = useMemo(() => {
    return allVulnerabilities
      .filter((v) => watchedIds.has(v.cve_id))
      .sort((a, b) => -compareCveIds(a.cve_id, b.cve_id));
  }, [allVulnerabilities, watchedIds]);

  const handleToggleWatchlist = useCallback(
    (rawId: string) => {
      const cid = rawId.trim().toUpperCase();
      setWatchlistState((prev) => {
        const isStatic = staticWatchlistIds.has(cid);
        const currentlyWatched =
          prev.ids.includes(cid) || (isStatic && !prev.dismissed.includes(cid));

        if (currentlyWatched) {
          return {
            ...prev,
            ids: prev.ids.filter((id) => id !== cid),
            dismissed: isStatic
              ? Array.from(new Set([...prev.dismissed, cid]))
              : prev.dismissed,
          };
        }

        return {
          ...prev,
          ids: Array.from(new Set([...prev.ids, cid])),
          dismissed: prev.dismissed.filter((id) => id !== cid),
        };
      });
    },
    [staticWatchlistIds]
  );

  const handleAddWatchlistCve = useCallback(
    async (rawInput: string): Promise<{ ok: boolean; message: string }> => {
      const cid = normalizeCveId(rawInput);
      if (!cid) {
        return { ok: false, message: 'Enter a valid CVE ID (e.g. CVE-2026-145930).' };
      }

      if (watchedIds.has(cid)) {
        return { ok: true, message: `${cid} is already on your watchlist.` };
      }

      const inStatic = vulnerabilities.some((v) => v.cve_id === cid);
      const inCustom = Boolean(watchlistState.customRecords[cid]);

      if (inStatic || inCustom) {
        setWatchlistState((prev) => ({
          ...prev,
          ids: Array.from(new Set([...prev.ids, cid])),
          dismissed: prev.dismissed.filter((id) => id !== cid),
        }));
        return { ok: true, message: `Added ${cid} to your watchlist.` };
      }

      try {
        const record = await fetchLiveCveRecord(cid);
        setWatchlistState((prev) => ({
          ids: Array.from(new Set([...prev.ids, cid])),
          dismissed: prev.dismissed.filter((id) => id !== cid),
          customRecords: { ...prev.customRecords, [cid]: record },
        }));
        return { ok: true, message: `Fetched ${cid} from CVE.org and added to watchlist.` };
      } catch (err) {
        return {
          ok: false,
          message: err instanceof Error ? err.message : `Could not fetch ${cid}.`,
        };
      }
    },
    [vulnerabilities, watchedIds, watchlistState.customRecords]
  );

  const stats = useMemo(() => {
    let kevCount = 0;
    let criticalCount = 0;
    let highCount = 0;
    for (const v of allVulnerabilities) {
      if (v.severity.is_kev) kevCount += 1;
      if (v.severity.priority_tier === 'critical') criticalCount += 1;
      else if (v.severity.priority_tier === 'high') highCount += 1;
    }
    return {
      total: allVulnerabilities.length,
      kevCount,
      criticalCount,
      highCount,
    };
  }, [allVulnerabilities]);

  const availableTags = useMemo<TagFacet[]>(() => {
    const counts = new Map<string, number>();
    for (const v of allVulnerabilities) {
      for (const tag of v.tags) {
        counts.set(tag, (counts.get(tag) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .map(([tag, count]) => ({
        tag,
        count,
        description: getTagDescription(tag),
      }))
      .sort((a, b) => {
        if (b.count !== a.count) return b.count - a.count;
        return a.tag.localeCompare(b.tag);
      });
  }, [allVulnerabilities]);

  const handleToggleFilter = (key: keyof FilterState) => {
    setFilters((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleToggleTag = (tag: string) => {
    setSelectedTags((prev) =>
      prev.includes(tag) ? prev.filter((t) => t !== tag) : [...prev, tag]
    );
  };

  const handleClearTags = () => {
    setSelectedTags([]);
  };

  const handleResetFilters = () => {
    setQuery('');
    setFilters(INITIAL_FILTERS);
    setSelectedTags([]);
    setSortField('cve_id');
    setSortDirection('desc');
  };

  const handleSort = (field: Exclude<SortField, 'default'>) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === 'desc' ? 'asc' : 'desc'));
      return;
    }
    setSortField(field);
    // Numeric/date/status/CVE ID fields default to descending; text defaults to ascending
    const defaultDesc =
      field === 'cve_id' ||
      field === 'cvss' ||
      field === 'epss' ||
      field === 'kev' ||
      field === 'published';
    setSortDirection(defaultDesc ? 'desc' : 'asc');
  };

  const visibleVulnerabilities = useMemo(() => {
    const filtered = allVulnerabilities.filter((vuln) => {
      if (filters.kevOnly && !vuln.severity.is_kev) return false;
      if (filters.watchlistOnly && !watchedIds.has(vuln.cve_id)) return false;
      if (filters.highEpss && (vuln.severity.epss_score ?? -1) < 0.5) return false;

      if (filters.critical || filters.high) {
        const tier = vuln.severity.priority_tier;
        const matchTier =
          (filters.critical && tier === 'critical') ||
          (filters.high && tier === 'high');
        if (!matchTier) return false;
      }

      if (selectedTags.length > 0) {
        const vulnTags = new Set(vuln.tags);
        if (!selectedTags.every((t) => vulnTags.has(t))) return false;
      }

      return matchesSearch(vuln, query);
    });

    if (sortField === 'default') {
      return filtered;
    }

    const dir = sortDirection === 'asc' ? 1 : -1;
    return [...filtered].sort((a, b) => {
      switch (sortField) {
        case 'cve_id':
          return compareCveIds(a.cve_id, b.cve_id) * dir;
        case 'title':
          return a.title.localeCompare(b.title) * dir;
        case 'vendor': {
          const av = getPrimaryVendorProduct(a);
          const bv = getPrimaryVendorProduct(b);
          return `${av.vendor} ${av.product}`.localeCompare(`${bv.vendor} ${bv.product}`) * dir;
        }
        case 'cvss': {
          const av = a.severity.cvss_score ?? -1;
          const bv = b.severity.cvss_score ?? -1;
          return (av - bv) * dir;
        }
        case 'epss': {
          const av = a.severity.epss_score ?? -1;
          const bv = b.severity.epss_score ?? -1;
          return (av - bv) * dir;
        }
        case 'kev': {
          const av = a.severity.is_kev ? 1 : 0;
          const bv = b.severity.is_kev ? 1 : 0;
          return (av - bv) * dir;
        }
        case 'published': {
          const av = a.dates.published ?? '';
          const bv = b.dates.published ?? '';
          return av.localeCompare(bv) * dir;
        }
        default:
          return 0;
      }
    });
  }, [allVulnerabilities, watchedIds, filters, selectedTags, query, sortField, sortDirection]);

  const fresh = isFeedFresh(lastUpdated);
  const updatedMeta = formatUpdatedTimestamp(lastUpdated);

  return (
    <div className="min-h-screen bg-[#05070a] text-[#e6edf3]">
      <header className="relative overflow-hidden border-b border-[#1c2633] bg-[#070a0f]/95 backdrop-blur">
        {/* Dual-Pulse Comet Light Trace (no pre-drawn track) */}
        <svg
          viewBox="0 0 1600 64"
          preserveAspectRatio="none"
          fill="none"
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full"
        >
          {/* Short blurred trailing wake */}
          <path
            d="M0 36 L520 36 L536 36 L546 24 L558 46 L572 10 L586 52 L599 28 L610 36 L1020 36 L1036 36 L1046 25 L1058 45 L1072 12 L1086 50 L1099 28 L1110 36 L1600 36"
            pathLength={100}
            stroke="rgba(16, 185, 129, 0.7)"
            strokeWidth="2.6"
            strokeLinecap="round"
            strokeLinejoin="round"
            className="animate-comet-tail"
          />
          {/* Core emerald beam */}
          <path
            d="M0 36 L520 36 L536 36 L546 24 L558 46 L572 10 L586 52 L599 28 L610 36 L1020 36 L1036 36 L1046 25 L1058 45 L1072 12 L1086 50 L1099 28 L1110 36 L1600 36"
            pathLength={100}
            stroke="#34d399"
            strokeWidth="1.7"
            strokeLinecap="round"
            strokeLinejoin="round"
            className="animate-comet-mid"
          />
          {/* Bright leading spark */}
          <path
            d="M0 36 L520 36 L536 36 L546 24 L558 46 L572 10 L586 52 L599 28 L610 36 L1020 36 L1036 36 L1046 25 L1058 45 L1072 12 L1086 50 L1099 28 L1110 36 L1600 36"
            pathLength={100}
            stroke="#d1fae5"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            className="animate-comet-head"
          />
        </svg>

        <div className="relative z-10 mx-auto flex max-w-7xl flex-col justify-between gap-2 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-2.5">
            <h1 className="font-mono text-base font-semibold tracking-wide text-[#e6edf3]">
              CVEPulse
            </h1>
            {lastUpdated && (
              <span
                title={`Last refreshed ${updatedMeta.primary}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#1c2633] bg-[#0a0e14]/90 px-2 py-0.5 font-mono text-[11px]"
              >
                <span className="relative flex h-2 w-2">
                  {fresh && (
                    <span className="animate-freshness-pulse absolute inline-flex h-full w-full rounded-full bg-emerald-400" />
                  )}
                  <span
                    className={`relative inline-flex h-2 w-2 rounded-full ${
                      fresh ? 'bg-emerald-500' : 'bg-amber-400'
                    }`}
                  />
                </span>
                <span className={fresh ? 'text-emerald-300' : 'text-amber-300'}>
                  {fresh ? 'LIVE' : 'STALE'}
                </span>
                {updatedMeta.relative && (
                  <span className="hidden text-[#5c6b7d] sm:inline">
                    · {updatedMeta.relative}
                  </span>
                )}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
            <p className="text-[#8b99ab]">Static Vulnerability Intelligence</p>
            <div className="flex items-center gap-3 text-[#5c6b7d]">
              <a
                href="/data/vulns-latest.json"
                target="_blank"
                rel="noopener noreferrer"
                className="transition hover:text-emerald-300"
              >
                vulns-latest.json
              </a>
              <span aria-hidden="true">·</span>
              <a
                href="/data/kev.json"
                target="_blank"
                rel="noopener noreferrer"
                className="transition hover:text-emerald-300"
              >
                kev.json
              </a>
            </div>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6">
        <StatsBar
          total={stats.total}
          kevCount={stats.kevCount}
          criticalCount={stats.criticalCount}
          highCount={stats.highCount}
          lastUpdated={lastUpdated}
        />

        <FilterBar
          query={query}
          onQueryChange={setQuery}
          filters={filters}
          onToggleFilter={handleToggleFilter}
          availableTags={availableTags}
          selectedTags={selectedTags}
          onToggleTag={handleToggleTag}
          onClearTags={handleClearTags}
          watchedVulnerabilities={watchedVulnerabilities}
          onAddWatchlistCve={handleAddWatchlistCve}
          onRemoveWatchlistCve={handleToggleWatchlist}
          onSelectVuln={(v) => setSelectedCveId(v.cve_id)}
          onReset={handleResetFilters}
          filteredCount={visibleVulnerabilities.length}
          totalCount={stats.total}
        />

        {loading ? (
          <div className="flex items-center justify-center gap-2.5 rounded-xl border border-[#1c2633] bg-[#0a0e14] py-16 font-mono text-sm text-[#8b99ab]">
            <RefreshCw className="h-4 w-4 animate-spin text-emerald-400" />
            <span>Loading static vulnerability feed...</span>
          </div>
        ) : error ? (
          <div className="rounded-xl border border-red-500/35 bg-red-500/10 p-5 text-sm text-red-200">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
              <div className="space-y-2">
                <p className="font-medium">Unable to load vulnerability feed</p>
                <p className="font-mono text-xs text-red-300/90">{error}</p>
                <button
                  type="button"
                  onClick={() => void loadFeed()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-red-400/40 bg-red-500/20 px-3 py-1.5 font-mono text-xs font-medium text-red-100 transition hover:bg-red-500/30"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Retry
                </button>
              </div>
            </div>
          </div>
        ) : (
          <VulnTable
            vulnerabilities={visibleVulnerabilities}
            sortField={sortField}
            sortDirection={sortDirection}
            onSort={handleSort}
            onSelect={(v) => setSelectedCveId(v.cve_id)}
            selectedCveId={selectedCveId}
            selectedTags={selectedTags}
            onToggleTag={handleToggleTag}
            watchedIds={watchedIds}
            onToggleWatchlist={handleToggleWatchlist}
          />
        )}

        {sources.length > 0 && (
          <footer className="flex flex-wrap items-center justify-between gap-2 pt-2 font-mono text-xs text-[#5c6b7d]">
            <span>Sources: {sources.join(' · ')}</span>
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="inline-flex items-center gap-1 text-purple-300/90">
                <span className="h-1.5 w-1.5 rounded-full bg-purple-400" /> Critical
              </span>
              <span className="inline-flex items-center gap-1 text-red-300/90">
                <span className="h-1.5 w-1.5 rounded-full bg-red-500" /> High
              </span>
              <span className="inline-flex items-center gap-1 text-orange-300/90">
                <span className="h-1.5 w-1.5 rounded-full bg-orange-400" /> Medium
              </span>
              <span className="inline-flex items-center gap-1 text-emerald-300/90">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" /> Low
              </span>
              <span className="inline-flex items-center gap-1 text-blue-300/90">
                <span className="h-1.5 w-1.5 rounded-full bg-blue-400" /> Info
              </span>
            </div>
          </footer>
        )}
      </main>

      <DetailDrawer
        vuln={selectedVuln}
        onClose={() => setSelectedCveId(null)}
        selectedTags={selectedTags}
        onToggleTag={handleToggleTag}
        isWatched={selectedVuln ? watchedIds.has(selectedVuln.cve_id) : false}
        onToggleWatchlist={handleToggleWatchlist}
      />
    </div>
  );
}

import { useEffect, useState } from 'react';
import {
  BookOpen,
  Bookmark,
  Check,
  Code2,
  Copy,
  Crosshair,
  ExternalLink,
  Users,
  X,
} from 'lucide-react';
import type { Vulnerability } from '../types';
import {
  buildHuntPrompt,
  copyToClipboard,
  cvssToTier,
  formatCvss,
  formatDate,
  formatEpss,
  getDisplayUrl,
  SEVERITY_BADGE_CLASS,
  SEVERITY_TEXT_CLASS,
} from '../utils/format';
import { getTagDescription } from '../utils/tags';

interface DetailDrawerProps {
  vuln: Vulnerability | null;
  onClose: () => void;
  selectedTags: string[];
  onToggleTag: (tag: string) => void;
  isWatched: boolean;
  onToggleWatchlist: (cveId: string) => void;
}

function ReferenceGroup({
  title,
  urls,
}: {
  title: string;
  urls: string[];
}) {
  if (urls.length === 0) return null;
  return (
    <div>
      <h4 className="mb-1.5 font-mono text-[11px] font-medium tracking-wider text-[#8b99ab] uppercase">
        {title}
      </h4>
      <ul className="space-y-1.5">
        {urls.map((url) => (
          <li key={url}>
            <a
              href={url}
              target="_blank"
              rel="noopener noreferrer"
              className="group inline-flex max-w-full items-center gap-1.5 text-xs text-cyan-300 transition hover:text-cyan-200 hover:underline"
            >
              <ExternalLink className="h-3 w-3 shrink-0 text-[#5c6b7d] transition group-hover:text-cyan-300" />
              <span className="truncate font-mono">{getDisplayUrl(url)}</span>
            </a>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function DetailDrawer({
  vuln,
  onClose,
  selectedTags,
  onToggleTag,
  isWatched,
  onToggleWatchlist,
}: DetailDrawerProps) {
  const [copiedMode, setCopiedMode] = useState<'json' | 'prompt' | null>(null);

  useEffect(() => {
    setCopiedMode(null);
  }, [vuln?.cve_id]);

  useEffect(() => {
    if (!vuln) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [vuln, onClose]);

  if (!vuln) return null;

  const handleCopyJson = async () => {
    const ok = await copyToClipboard(JSON.stringify(vuln, null, 2));
    if (ok) {
      setCopiedMode('json');
      window.setTimeout(() => setCopiedMode((prev) => (prev === 'json' ? null : prev)), 1800);
    }
  };

  const handleCopyHuntPrompt = async () => {
    const ok = await copyToClipboard(buildHuntPrompt(vuln));
    if (ok) {
      setCopiedMode('prompt');
      window.setTimeout(() => setCopiedMode((prev) => (prev === 'prompt' ? null : prev)), 1800);
    }
  };

  const attributions = vuln.attributions ?? [];
  const articles = vuln.articles ?? [];
  const isRansomware = vuln.tags.some((t) => t.toLowerCase() === 'ransomware');

  // Avoid duplicating URLs already shown as rich article cards
  const articleUrlSet = new Set(articles.map((a) => a.url.replace(/\/+$/, '').toLowerCase()));
  const filteredAdvisories = vuln.references.advisories.filter(
    (u) => !articleUrlSet.has(u.replace(/\/+$/, '').toLowerCase())
  );
  const filteredWriteups = vuln.references.writeups.filter(
    (u) => !articleUrlSet.has(u.replace(/\/+$/, '').toLowerCase())
  );

  const hasReferences =
    filteredAdvisories.length > 0 ||
    vuln.references.pocs.length > 0 ||
    filteredWriteups.length > 0;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="drawer-cve-title"
    >
      <div
        className="fixed inset-0 bg-[#020408]/80 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden="true"
      />

      <aside className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-[#263344] bg-[#05070a] shadow-2xl">
        {/* Header */}
        <header className="flex items-start justify-between gap-4 border-b border-[#1c2633] bg-[#070a0f] px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-base font-semibold text-cyan-300">
                {vuln.cve_id}
              </span>
              <span
                className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${SEVERITY_BADGE_CLASS[vuln.severity.priority_tier]}`}
              >
                {vuln.severity.priority_tier}
              </span>
              {vuln.severity.is_kev && (
                <span className="rounded-md border border-amber-500/45 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-200">
                  CISA KEV
                </span>
              )}
            </div>
            <h2
              id="drawer-cve-title"
              className="mt-2 text-base font-semibold leading-snug text-[#e6edf3]"
            >
              {vuln.title}
            </h2>
          </div>

          <div className="flex shrink-0 items-center gap-1.5">
            <button
              type="button"
              onClick={() => onToggleWatchlist(vuln.cve_id)}
              aria-pressed={isWatched}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-xs font-medium transition ${
                isWatched
                  ? 'border-[#22d3ee] bg-[#072a36] text-[#ffffff] hover:bg-[#0c3c4c]'
                  : 'border-[#263344] bg-[#0a0e14] text-[#c9d4e0] hover:border-[#22d3ee] hover:text-[#ffffff]'
              }`}
            >
              <Bookmark className={`h-3.5 w-3.5 ${isWatched ? 'fill-current' : ''}`} />
              <span className={isWatched ? 'text-[#ffffff]' : undefined}>
                {isWatched ? 'Watching' : 'Watch'}
              </span>
            </button>

            <button
              type="button"
              onClick={onClose}
              aria-label="Close vulnerability details"
              className="rounded-lg p-1.5 text-[#8b99ab] transition hover:bg-[#121b26] hover:text-[#e6edf3]"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </header>

        {/* Scrollable Content */}
        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
          {/* Metrics Strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl border border-[#1c2633] bg-[#0a0e14] p-3">
              <p className="font-mono text-[11px] font-medium text-[#8b99ab] uppercase">CVSS</p>
              <p
                className={`mt-1 font-mono text-lg font-semibold tabular-nums ${
                  vuln.severity.cvss_score !== null
                    ? SEVERITY_TEXT_CLASS[cvssToTier(vuln.severity.cvss_score)]
                    : 'text-[#5c6b7d]'
                }`}
              >
                {formatCvss(vuln.severity.cvss_score)}
              </p>
            </div>
            <div className="rounded-xl border border-[#1c2633] bg-[#0a0e14] p-3">
              <p className="font-mono text-[11px] font-medium text-[#8b99ab] uppercase">EPSS</p>
              <p className="mt-1 font-mono text-lg font-semibold text-[#e6edf3] tabular-nums">
                {formatEpss(vuln.severity.epss_score)}
              </p>
            </div>
            <div className="rounded-xl border border-[#1c2633] bg-[#0a0e14] p-3">
              <p className="font-mono text-[11px] font-medium text-[#8b99ab] uppercase">
                Published
              </p>
              <p className="mt-1 font-mono text-sm font-medium text-[#e6edf3] tabular-nums">
                {formatDate(vuln.dates.published)}
              </p>
            </div>
            <div className="rounded-xl border border-[#1c2633] bg-[#0a0e14] p-3">
              <p className="font-mono text-[11px] font-medium text-[#8b99ab] uppercase">
                KEV Added
              </p>
              <p className="mt-1 font-mono text-sm font-medium text-[#e6edf3] tabular-nums">
                {formatDate(vuln.dates.kev_added)}
              </p>
            </div>
          </div>

          {/* Summary */}
          <section>
            <h3 className="font-mono text-[11px] font-semibold tracking-wider text-[#8b99ab] uppercase">
              Summary
            </h3>
            <p className="mt-2 text-sm leading-relaxed text-[#c9d4e0]">
              {vuln.summary || 'No summary available for this record.'}
            </p>
          </section>

          {/* Threat Actor Attributions */}
          <section>
            <div className="flex items-center justify-between gap-2">
              <h3 className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold tracking-wider text-[#8b99ab] uppercase">
                <Users className="h-3.5 w-3.5 text-purple-400" />
                <span>Threat Actor Attributions</span>
              </h3>
              {attributions.length > 0 && (
                <span className="font-mono text-[11px] text-[#5c6b7d]">
                  Open CTI reporting
                </span>
              )}
            </div>

            {attributions.length > 0 ? (
              <div className="mt-2 space-y-2">
                {attributions.map((actor) => {
                  const typeStyle =
                    actor.type === 'ransomware'
                      ? 'border-red-500/40 bg-red-500/15 text-red-200'
                      : actor.type === 'malware'
                        ? 'border-orange-500/40 bg-orange-500/15 text-orange-200'
                        : actor.type === 'campaign'
                          ? 'border-blue-500/40 bg-blue-500/15 text-blue-200'
                          : 'border-purple-500/40 bg-purple-500/15 text-purple-200';

                  return (
                    <div
                      key={`${actor.name}-${actor.source}`}
                      className="rounded-xl border border-[#1c2633] bg-[#0a0e14] p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-xs font-semibold text-[#e6edf3]">
                            {actor.name}
                          </span>
                          <span
                            className={`rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase ${typeStyle}`}
                          >
                            {actor.type}
                          </span>
                        </div>

                        {actor.url ? (
                          <a
                            href={actor.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 font-mono text-[11px] text-cyan-300 transition hover:text-cyan-200 hover:underline"
                          >
                            <span>
                              {actor.source}
                              {actor.source_id && actor.source === 'MITRE ATT&CK'
                                ? ` · ${actor.source_id}`
                                : ''}
                            </span>
                            <ExternalLink className="h-3 w-3 shrink-0" />
                          </a>
                        ) : (
                          <span className="font-mono text-[11px] text-[#8b99ab]">
                            {actor.source}
                          </span>
                        )}
                      </div>

                      {actor.aliases.length > 0 && (
                        <p className="mt-1.5 font-mono text-[11px] text-[#8b99ab]">
                          <span className="text-[#5c6b7d]">AKA:</span>{' '}
                          {actor.aliases.join(', ')}
                        </p>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : isRansomware ? (
              <div className="mt-2 rounded-xl border border-red-500/30 bg-red-500/10 px-3 py-2.5 text-xs text-red-200/90">
                CISA KEV indicates known ransomware campaign activity, though no specific
                threat group is named in tracked open CTI feeds yet.
              </div>
            ) : (
              <p className="mt-2 font-mono text-xs text-[#5c6b7d]">
                No public threat actor attribution recorded in tracked open CTI feeds yet.
              </p>
            )}
          </section>

          {/* Tags */}
          {vuln.tags.length > 0 && (
            <section>
              <div className="flex items-center justify-between">
                <h3 className="font-mono text-[11px] font-semibold tracking-wider text-[#8b99ab] uppercase">
                  Tags
                </h3>
                <span className="font-mono text-[11px] text-[#5c6b7d]">Click any tag to filter</span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {vuln.tags.map((tag) => {
                  const active = selectedTags.includes(tag);
                  const desc = getTagDescription(tag);
                  return (
                    <button
                      key={tag}
                      type="button"
                      onClick={() => onToggleTag(tag)}
                      title={desc ? `${tag}: ${desc}` : `Toggle filter for ${tag}`}
                      className={`inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 font-mono text-[11px] transition ${
                        active
                          ? 'border-[#34d399] bg-[#082d22] font-medium text-[#ffffff]'
                          : 'border-[#1c2633] bg-[#0a0e14] text-[#c9d4e0] hover:border-[#2c3b4f] hover:text-[#e6edf3]'
                      }`}
                    >
                      <span className={active ? 'text-[#ffffff]' : undefined}>{tag}</span>
                      {desc && (
                        <span
                          className={`font-sans text-[10px] ${
                            active ? 'text-[#d1fae5]' : 'text-[#8b99ab]'
                          }`}
                        >
                          · {desc}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </section>
          )}

          {/* Affected Products */}
          <section>
            <h3 className="font-mono text-[11px] font-semibold tracking-wider text-[#8b99ab] uppercase">
              Affected Products
            </h3>
            {vuln.affected.length > 0 ? (
              <div className="mt-2 overflow-hidden rounded-xl border border-[#1c2633] bg-[#0a0e14]">
                <table className="min-w-full divide-y divide-[#1c2633] text-xs">
                  <thead className="bg-[#0e141d] font-mono text-[11px] uppercase">
                    <tr>
                      <th className="px-3 py-2 text-left font-medium text-[#8b99ab]">
                        Vendor
                      </th>
                      <th className="px-3 py-2 text-left font-medium text-[#8b99ab]">
                        Product
                      </th>
                      <th className="px-3 py-2 text-left font-medium text-[#8b99ab]">
                        Versions
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#151e29]">
                    {vuln.affected.map((item, index) => (
                      <tr key={`${item.vendor}-${item.product}-${index}`}>
                        <td className="px-3 py-2 font-medium text-[#e6edf3]">
                          {item.vendor}
                        </td>
                        <td className="px-3 py-2 text-[#c9d4e0]">{item.product}</td>
                        <td className="px-3 py-2 font-mono text-[11px] text-[#8b99ab]">
                          {item.versions}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="mt-2 text-xs text-[#5c6b7d]">
                No affected product details listed.
              </p>
            )}
          </section>

          {/* Related Research & Deep Dives */}
          {articles.length > 0 && (
            <section>
              <div className="flex items-center justify-between gap-2">
                <h3 className="inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold tracking-wider text-[#8b99ab] uppercase">
                  <BookOpen className="h-3.5 w-3.5 text-emerald-400" />
                  <span>Related Research &amp; Deep Dives</span>
                </h3>
                <span className="font-mono text-[11px] text-[#5c6b7d] tabular-nums">
                  {articles.length} {articles.length === 1 ? 'article' : 'articles'}
                </span>
              </div>
              <div className="mt-2 space-y-2">
                {articles.map((article) => (
                  <a
                    key={article.url}
                    href={article.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="group block rounded-xl border border-[#1c2633] bg-[#0a0e14] p-3 transition hover:border-emerald-500/40 hover:bg-[#0e141d]"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <p className="line-clamp-2 text-xs font-medium leading-snug text-[#e6edf3] transition group-hover:text-emerald-200">
                        {article.title}
                      </p>
                      <ExternalLink className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#5c6b7d] transition group-hover:text-emerald-300" />
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#8b99ab]">
                      <span className="rounded-md border border-[#1c2633] bg-[#05070a] px-1.5 py-0.5 text-[10px] text-cyan-300">
                        {article.source}
                      </span>
                      {article.published && (
                        <span className="tabular-nums text-[#5c6b7d]">
                          {article.published}
                        </span>
                      )}
                    </div>
                  </a>
                ))}
              </div>
            </section>
          )}

          {/* References */}
          <section>
            <h3 className="font-mono text-[11px] font-semibold tracking-wider text-[#8b99ab] uppercase">
              References
            </h3>
            {hasReferences ? (
              <div className="mt-2.5 space-y-4">
                <ReferenceGroup
                  title="Advisories"
                  urls={filteredAdvisories}
                />
                <ReferenceGroup
                  title="PoCs & Exploits"
                  urls={vuln.references.pocs}
                />
                <ReferenceGroup
                  title="Writeups"
                  urls={filteredWriteups}
                />
              </div>
            ) : (
              <p className="mt-2 text-xs text-[#5c6b7d]">
                No additional external references recorded.
              </p>
            )}
          </section>
        </div>

        {/* Subtle JSON & Hunt Export Footer */}
        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1c2633] bg-[#070a0f] px-6 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleCopyJson}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#263344] bg-[#0a0e14] px-2.5 py-1.5 font-mono text-xs font-medium text-[#c9d4e0] transition hover:border-[#374a63] hover:bg-[#121b26] hover:text-[#e6edf3]"
            >
              {copiedMode === 'json' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                  <span className="text-emerald-300">Copied JSON</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5 text-[#8b99ab]" />
                  <span>Copy JSON</span>
                </>
              )}
            </button>

            <a
              href={`/data/by-cve/${encodeURIComponent(vuln.cve_id)}.json`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#1c2633] bg-transparent px-2.5 py-1.5 font-mono text-xs font-medium text-[#8b99ab] transition hover:border-[#2c3b4f] hover:bg-[#0e141d] hover:text-[#e6edf3]"
            >
              <Code2 className="h-3.5 w-3.5" />
              <span>Raw JSON</span>
            </a>
          </div>

          <button
            type="button"
            onClick={handleCopyHuntPrompt}
            title="Copy CVE JSON wrapped in a threat hunting hypothesis prompt"
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1.5 font-mono text-xs font-medium text-emerald-300 transition hover:border-emerald-400/60 hover:bg-emerald-500/20 hover:text-emerald-200"
          >
            {copiedMode === 'prompt' ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-300" />
                <span>Prompt Copied</span>
              </>
            ) : (
              <>
                <Crosshair className="h-3.5 w-3.5 text-emerald-400" />
                <span>Copy Hunt Prompt</span>
              </>
            )}
          </button>
        </footer>
      </aside>
    </div>
  );
}

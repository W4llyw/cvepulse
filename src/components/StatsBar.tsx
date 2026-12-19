import { AlertTriangle, Flame, ShieldAlert, ShieldCheck } from 'lucide-react';
import { formatUpdatedTimestamp, isFeedFresh } from '../utils/format';

interface StatsBarProps {
  total: number;
  kevCount: number;
  criticalCount: number;
  highCount: number;
  lastUpdated: string | null;
}

export function StatsBar({
  total,
  kevCount,
  criticalCount,
  highCount,
  lastUpdated,
}: StatsBarProps) {
  const updated = formatUpdatedTimestamp(lastUpdated);
  const fresh = isFeedFresh(lastUpdated);

  return (
    <section
      aria-label="Feed summary statistics"
      className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5"
    >
      <div className="rounded-xl border border-[#1c2633] bg-[#0a0e14] px-4 py-3">
        <div className="flex items-center justify-between font-mono text-[11px] font-medium tracking-wider text-[#8b99ab] uppercase">
          <span>Total Tracked</span>
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
        </div>
        <p className="mt-1.5 font-mono text-2xl font-semibold tracking-tight text-[#e6edf3] tabular-nums">
          {total.toLocaleString()}
        </p>
      </div>

      <div className="rounded-xl border border-amber-500/30 bg-[#0a0e14] px-4 py-3">
        <div className="flex items-center justify-between font-mono text-[11px] font-medium tracking-wider text-amber-300/90 uppercase">
          <span>CISA KEV</span>
          <Flame className="h-3.5 w-3.5 text-amber-400" />
        </div>
        <p className="mt-1.5 font-mono text-2xl font-semibold tracking-tight text-amber-200 tabular-nums">
          {kevCount.toLocaleString()}
        </p>
      </div>

      <div className="rounded-xl border border-purple-500/35 bg-[#0a0e14] px-4 py-3">
        <div className="flex items-center justify-between font-mono text-[11px] font-medium tracking-wider text-purple-300 uppercase">
          <span>Critical</span>
          <ShieldAlert className="h-3.5 w-3.5 text-purple-400" />
        </div>
        <p className="mt-1.5 font-mono text-2xl font-semibold tracking-tight text-purple-200 tabular-nums">
          {criticalCount.toLocaleString()}
        </p>
      </div>

      <div className="rounded-xl border border-red-500/35 bg-[#0a0e14] px-4 py-3">
        <div className="flex items-center justify-between font-mono text-[11px] font-medium tracking-wider text-red-300 uppercase">
          <span>High</span>
          <AlertTriangle className="h-3.5 w-3.5 text-red-400" />
        </div>
        <p className="mt-1.5 font-mono text-2xl font-semibold tracking-tight text-red-200 tabular-nums">
          {highCount.toLocaleString()}
        </p>
      </div>

      <div className="col-span-2 rounded-xl border border-[#1c2633] bg-[#0a0e14] px-4 py-3 sm:col-span-1">
        <div className="flex items-center justify-between font-mono text-[11px] font-medium tracking-wider text-[#8b99ab] uppercase">
          <span>Last Sync</span>
          <span
            className="relative flex h-2.5 w-2.5"
            title={fresh ? 'Feed is fresh (updated within 36h)' : 'Feed may be stale (>36h old)'}
          >
            {fresh && (
              <span className="animate-freshness-pulse absolute inline-flex h-full w-full rounded-full bg-emerald-400" />
            )}
            <span
              className={`relative inline-flex h-2.5 w-2.5 rounded-full ${
                fresh ? 'bg-emerald-500' : 'bg-amber-400'
              }`}
            />
          </span>
        </div>
        <p
          className="mt-1.5 truncate font-mono text-sm font-medium text-[#e6edf3] tabular-nums"
          title={lastUpdated ?? undefined}
        >
          {updated.primary}
        </p>
        {updated.relative && (
          <p className="mt-0.5 font-mono text-xs text-emerald-400/90">{updated.relative}</p>
        )}
      </div>
    </section>
  );
}

import type { PriorityTier, Vulnerability } from '../types';

export const PRIORITY_ORDER: Record<PriorityTier, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

/**
 * Custom severity palette:
 * Critical = Purple, High = Red, Medium = Orange, Low = Green, Informational = Blue
 */
export const SEVERITY_DOT_CLASS: Record<PriorityTier, string> = {
  critical: 'bg-purple-400',
  high: 'bg-red-500',
  medium: 'bg-orange-400',
  low: 'bg-emerald-400',
  informational: 'bg-blue-400',
};

export const SEVERITY_TEXT_CLASS: Record<PriorityTier, string> = {
  critical: 'text-purple-300',
  high: 'text-red-300',
  medium: 'text-orange-300',
  low: 'text-emerald-300',
  informational: 'text-blue-300',
};

export const SEVERITY_BADGE_CLASS: Record<PriorityTier, string> = {
  critical: 'border-purple-500/45 bg-purple-500/15 text-purple-200',
  high: 'border-red-500/45 bg-red-500/15 text-red-200',
  medium: 'border-orange-500/45 bg-orange-500/15 text-orange-200',
  low: 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200',
  informational: 'border-blue-500/45 bg-blue-500/15 text-blue-200',
};

export function cvssToTier(score: number): PriorityTier {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'informational';
}

export function isFeedFresh(iso: string | null, maxHours = 36): boolean {
  if (!iso) return false;
  const parsed = new Date(iso).getTime();
  if (Number.isNaN(parsed)) return false;
  return Date.now() - parsed <= maxHours * 60 * 60 * 1000;
}

export function formatCvss(score: number | null): string {
  if (score === null || Number.isNaN(score)) return '—';
  return score.toFixed(1);
}

export function formatEpss(score: number | null): string {
  if (score === null || Number.isNaN(score)) return '—';
  return `${(score * 100).toFixed(1)}%`;
}

export function formatDate(value: string | null): string {
  if (!value) return '—';
  return value;
}

const CVE_ID_PARTS_RE = /^CVE-(\d{4})-(\d+)$/i;

export function compareCveIds(a: string, b: string): number {
  const matchA = CVE_ID_PARTS_RE.exec(a.trim());
  const matchB = CVE_ID_PARTS_RE.exec(b.trim());
  if (matchA && matchB) {
    const yearDiff = Number(matchA[1]) - Number(matchB[1]);
    if (yearDiff !== 0) return yearDiff;
    return Number(matchA[2]) - Number(matchB[2]);
  }
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
}

export function formatUpdatedTimestamp(iso: string | null): {
  primary: string;
  relative: string;
} {
  if (!iso) {
    return { primary: 'Unknown', relative: '' };
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return { primary: iso, relative: '' };
  }

  const formatted = new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  }).format(date);

  const diffMs = Date.now() - date.getTime();
  const diffMin = Math.max(0, Math.floor(diffMs / 60000));
  let relative = 'just now';
  if (diffMin >= 60 * 24) {
    const days = Math.floor(diffMin / (60 * 24));
    relative = `${days}d ago`;
  } else if (diffMin >= 60) {
    const hours = Math.floor(diffMin / 60);
    relative = `${hours}h ago`;
  } else if (diffMin >= 1) {
    relative = `${diffMin}m ago`;
  }

  return {
    primary: `${formatted} UTC`,
    relative,
  };
}

export function getPrimaryVendorProduct(vuln: Vulnerability): {
  vendor: string;
  product: string;
  extraCount: number;
} {
  if (!vuln.affected || vuln.affected.length === 0) {
    return { vendor: 'Unspecified', product: '—', extraCount: 0 };
  }
  const first = vuln.affected[0];
  return {
    vendor: first.vendor || 'Unknown',
    product: first.product || 'Unknown',
    extraCount: Math.max(0, vuln.affected.length - 1),
  };
}

export function getDisplayUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const path = parsed.pathname === '/' ? '' : parsed.pathname;
    const compact = `${parsed.hostname.replace(/^www\./, '')}${path}`;
    return compact.length > 72 ? `${compact.slice(0, 69)}...` : compact;
  } catch {
    return rawUrl;
  }
}

export function buildHuntPrompt(vuln: Vulnerability): string {
  const jsonBlock = JSON.stringify(vuln, null, 2);
  const hasActors = (vuln.attributions?.length ?? 0) > 0;
  return [
    'You are a senior threat hunter and detection engineer. Analyze the vulnerability intelligence JSON below and produce concise, actionable threat hunting output:',
    '',
    '1. Exploitation Mechanics: Attack surface, prerequisites, and likely post-exploitation artifacts.',
    hasActors
      ? '2. Threat Hunting Hypotheses: 2-3 specific, testable hypotheses prioritized by signal-to-noise ratio, factoring in the attributed threat actors and their typical TTPs.'
      : '2. Threat Hunting Hypotheses: 2-3 specific, testable hypotheses prioritized by signal-to-noise ratio.',
    '3. Telemetry & Data Sources: Exact logs required (EDR, firewall/VPN, WAF, proxy, OS/application logs).',
    '4. Detection Ideas: Concrete query logic (KQL / SPL / Sigma concepts) focusing on behavioral anomalies rather than brittle single IOCs.',
    '5. Triage & Validation: Steps to confirm exposure or active exploitation vs. benign noise.',
    '',
    'Vulnerability Intelligence JSON:',
    '```json',
    jsonBlock,
    '```',
  ].join('\n');
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to legacy execCommand fallback
  }

  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    textarea.style.pointerEvents = 'none';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

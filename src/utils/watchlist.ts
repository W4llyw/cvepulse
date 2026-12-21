import type { PriorityTier, Vulnerability } from '../types';

const WATCHLIST_STORAGE_KEY = 'cvepulse:watchlist:v1';
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/i;

export interface StoredWatchlistState {
  ids: string[];
  dismissed: string[];
  customRecords: Record<string, Vulnerability>;
}

const EMPTY_STATE: StoredWatchlistState = {
  ids: [],
  dismissed: [],
  customRecords: {},
};

export function normalizeCveId(raw: string): string | null {
  const cleaned = raw.trim().toUpperCase();
  return CVE_ID_RE.test(cleaned) ? cleaned : null;
}

export function loadWatchlistState(): StoredWatchlistState {
  try {
    const raw = window.localStorage.getItem(WATCHLIST_STORAGE_KEY);
    if (!raw) return EMPTY_STATE;
    const parsed = JSON.parse(raw) as Partial<StoredWatchlistState>;
    return {
      ids: Array.isArray(parsed.ids)
        ? parsed.ids.map((v) => String(v).trim().toUpperCase()).filter((v) => CVE_ID_RE.test(v))
        : [],
      dismissed: Array.isArray(parsed.dismissed)
        ? parsed.dismissed
            .map((v) => String(v).trim().toUpperCase())
            .filter((v) => CVE_ID_RE.test(v))
        : [],
      customRecords:
        parsed.customRecords && typeof parsed.customRecords === 'object'
          ? parsed.customRecords
          : {},
    };
  } catch {
    return EMPTY_STATE;
  }
}

export function saveWatchlistState(state: StoredWatchlistState): void {
  try {
    window.localStorage.setItem(WATCHLIST_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore storage quota or private-mode failures gracefully
  }
}

function computePriorityTier(
  isKev: boolean,
  epssScore: number | null,
  cvssScore: number | null
): PriorityTier {
  const epss = epssScore ?? 0;
  const cvss = cvssScore ?? 0;

  if (
    (isKev && (epss >= 0.5 || cvss >= 9.0)) ||
    (cvss >= 9.0 && epss >= 0.7) ||
    epss >= 0.85 ||
    (isKev && cvssScore === null && epss >= 0.35)
  ) {
    return 'critical';
  }
  if (isKev || epss >= 0.5 || (cvss >= 7.0 && epss >= 0.2) || cvss >= 8.5) {
    return 'high';
  }
  if (cvss >= 4.0 || epss >= 0.1) {
    return 'medium';
  }
  return 'low';
}

function extractCvssFromContainers(containers: Record<string, unknown>): number | null {
  const metricLists: Array<Record<string, unknown>> = [];
  const cna = containers.cna as Record<string, unknown> | undefined;
  if (cna && Array.isArray(cna.metrics)) {
    metricLists.push(...(cna.metrics as Array<Record<string, unknown>>));
  }
  if (Array.isArray(containers.adp)) {
    for (const adp of containers.adp as Array<Record<string, unknown>>) {
      if (adp && Array.isArray(adp.metrics)) {
        metricLists.push(...(adp.metrics as Array<Record<string, unknown>>));
      }
    }
  }

  for (const key of ['cvssV3_1', 'cvssV3_0', 'cvssV4_0', 'cvssV2_0']) {
    for (const metric of metricLists) {
      const obj = metric?.[key] as Record<string, unknown> | undefined;
      if (obj && obj.baseScore !== undefined && obj.baseScore !== null) {
        const num = Number(obj.baseScore);
        if (!Number.isNaN(num)) {
          return Math.round(num * 10) / 10;
        }
      }
    }
  }
  return null;
}

function classifyUrl(url: string, tags: string[] = []): 'advisories' | 'pocs' | 'writeups' {
  const lower = url.toLowerCase();
  const lowerTags = new Set(tags.map((t) => t.toLowerCase()));
  if (
    lowerTags.has('exploit') ||
    /exploit-db|packetstorm|nuclei-templates|metasploit|\/poc|-poc|_poc|exploit/.test(lower)
  ) {
    return 'pocs';
  }
  if (
    lowerTags.has('vendor-advisory') ||
    lowerTags.has('vendor advisory') ||
    lowerTags.has('patch') ||
    /nvd\.nist\.gov|cisa\.gov|cve\.org|redhat\.com|ubuntu\.com\/security|debian\.org\/security|advisory|bulletin/.test(
      lower
    )
  ) {
    return 'advisories';
  }
  return 'writeups';
}

export async function fetchLiveCveRecord(cveId: string): Promise<Vulnerability> {
  const [cveResp, epssResp] = await Promise.all([
    fetch(`https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`),
    fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cveId)}`).catch(() => null),
  ]);

  if (cveResp.status === 404) {
    throw new Error(`${cveId} was not found in the CVE.org registry.`);
  }
  if (!cveResp.ok) {
    throw new Error(`CVE.org lookup failed (HTTP ${cveResp.status}).`);
  }

  const payload = (await cveResp.json()) as Record<string, unknown>;
  const meta = (payload.cveMetadata ?? {}) as Record<string, unknown>;
  const containers = (payload.containers ?? {}) as Record<string, unknown>;
  const cna = (containers.cna ?? {}) as Record<string, unknown>;

  let epssScore: number | null = null;
  if (epssResp && epssResp.ok) {
    try {
      const epssData = (await epssResp.json()) as { data?: Array<{ epss?: string }> };
      const rawEpss = epssData.data?.[0]?.epss;
      if (rawEpss !== undefined) {
        const parsed = Number(rawEpss);
        if (!Number.isNaN(parsed)) {
          epssScore = Math.round(parsed * 10000) / 10000;
        }
      }
    } catch {
      // Optional EPSS score
    }
  }

  const descriptions = Array.isArray(cna.descriptions)
    ? (cna.descriptions as Array<{ lang?: string; value?: string }>)
    : [];
  const summary = (
    descriptions.find((d) => d.lang?.toLowerCase().startsWith('en') && d.value)?.value ??
    descriptions[0]?.value ??
    ''
  ).trim();

  const rawTitle = typeof cna.title === 'string' ? cna.title.trim() : '';
  let title = rawTitle;
  if (!title && summary) {
    const firstSentence = summary.split('. ')[0].trim();
    title =
      firstSentence.length > 110
        ? `${firstSentence.slice(0, 110).replace(/\.+$/, '')}...`
        : firstSentence;
  }
  if (!title) {
    title = `${cveId} Watchlist Vulnerability`;
  }

  const cvssScore = extractCvssFromContainers(containers);
  const publishedRaw = typeof meta.datePublished === 'string' ? meta.datePublished : null;
  const published = publishedRaw && /^\d{4}-\d{2}-\d{2}/.test(publishedRaw)
    ? publishedRaw.slice(0, 10)
    : null;

  const tags: string[] = ['watchlist'];
  if (epssScore !== null && epssScore >= 0.5) {
    tags.push('high-epss');
  }

  const problemGroups: Array<Record<string, unknown>> = [];
  if (Array.isArray(cna.problemTypes)) {
    problemGroups.push(...(cna.problemTypes as Array<Record<string, unknown>>));
  }
  if (Array.isArray(containers.adp)) {
    for (const adp of containers.adp as Array<Record<string, unknown>>) {
      if (adp && Array.isArray(adp.problemTypes)) {
        problemGroups.push(...(adp.problemTypes as Array<Record<string, unknown>>));
      }
    }
  }
  for (const pt of problemGroups) {
    const ptDescs = Array.isArray(pt.descriptions)
      ? (pt.descriptions as Array<{ cweId?: string }>)
      : [];
    for (const d of ptDescs) {
      const cwe = d.cweId?.trim().toUpperCase();
      if (cwe && cwe.startsWith('CWE-') && !tags.includes(cwe)) {
        tags.push(cwe);
      }
    }
  }

  const affected: Vulnerability['affected'] = [];
  const seenAff = new Set<string>();
  const rawAffected = Array.isArray(cna.affected)
    ? (cna.affected as Array<Record<string, unknown>>)
    : [];
  for (const item of rawAffected) {
    let vendor = typeof item.vendor === 'string' ? item.vendor.trim() : '';
    let product = typeof item.product === 'string' ? item.product.trim() : '';
    if (vendor.toLowerCase() === 'n/a') vendor = '';
    if (product.toLowerCase() === 'n/a') product = '';
    if (!vendor && !product) continue;

    const versionStrs: string[] = [];
    if (Array.isArray(item.versions)) {
      for (const ver of item.versions as Array<Record<string, unknown>>) {
        if (String(ver.status ?? 'affected').toLowerCase() !== 'affected') continue;
        const base = typeof ver.version === 'string' ? ver.version.trim() : '';
        const lt = typeof ver.lessThan === 'string' ? ver.lessThan.trim() : '';
        const lte = typeof ver.lessThanOrEqual === 'string' ? ver.lessThanOrEqual.trim() : '';
        if (lt) {
          versionStrs.push(base && base !== '0' ? `${base} < ${lt}` : `< ${lt}`);
        } else if (lte) {
          versionStrs.push(base && base !== '0' ? `${base} <= ${lte}` : `<= ${lte}`);
        } else if (base && !['n/a', 'unspecified', 'unknown'].includes(base.toLowerCase())) {
          versionStrs.push(base);
        }
      }
    }
    const versions = Array.from(new Set(versionStrs)).slice(0, 4).join(', ') || 'See vendor advisory';
    const key = `${vendor.toLowerCase()}|${product.toLowerCase()}|${versions.toLowerCase()}`;
    if (!seenAff.has(key)) {
      seenAff.add(key);
      affected.push({
        vendor: vendor || 'Unknown',
        product: product || 'Unknown',
        versions,
      });
    }
    if (affected.length >= 8) break;
  }

  const references: Vulnerability['references'] = {
    advisories: [`https://nvd.nist.gov/vuln/detail/${cveId}`],
    pocs: [],
    writeups: [],
  };
  const rawRefs: Array<{ url?: string; tags?: string[] }> = [];
  if (Array.isArray(cna.references)) {
    rawRefs.push(...(cna.references as Array<{ url?: string; tags?: string[] }>));
  }
  if (Array.isArray(containers.adp)) {
    for (const adp of containers.adp as Array<Record<string, unknown>>) {
      if (adp && Array.isArray(adp.references)) {
        rawRefs.push(...(adp.references as Array<{ url?: string; tags?: string[] }>));
      }
    }
  }
  for (const ref of rawRefs) {
    const url = ref.url?.trim();
    if (!url) continue;
    const bucket = classifyUrl(url, Array.isArray(ref.tags) ? ref.tags : []);
    if (!references[bucket].includes(url)) {
      references[bucket].push(url);
    }
  }

  return {
    cve_id: cveId,
    title,
    summary,
    severity: {
      cvss_score: cvssScore,
      epss_score: epssScore,
      is_kev: false,
      priority_tier: computePriorityTier(false, epssScore, cvssScore),
    },
    dates: {
      published,
      kev_added: null,
      last_updated: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    },
    affected,
    tags,
    attributions: [],
    articles: [],
    references,
  };
}

export function buildWatchlistExportJson(cveIds: string[]): string {
  const uniqueSorted = Array.from(new Set(cveIds)).sort();
  return JSON.stringify(
    {
      _comment:
        'Manually pinned CVE IDs tracked by CVEPulse. Paste into scripts/watchlist.json to track globally.',
      cves: uniqueSorted,
    },
    null,
    2
  );
}

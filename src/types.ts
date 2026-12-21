export type PriorityTier = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface VulnerabilitySeverity {
  cvss_score: number | null;
  epss_score: number | null;
  is_kev: boolean;
  priority_tier: PriorityTier;
}

export interface VulnerabilityDates {
  published: string | null;
  kev_added: string | null;
  last_updated: string;
}

export interface AffectedProduct {
  vendor: string;
  product: string;
  versions: string;
}

export interface VulnerabilityReferences {
  advisories: string[];
  pocs: string[];
  writeups: string[];
}

export interface ThreatAttribution {
  name: string;
  aliases: string[];
  type: 'group' | 'campaign' | 'malware' | 'ransomware' | string;
  source: string;
  source_id: string | null;
  url: string | null;
}

export interface ResearchArticle {
  title: string;
  source: string;
  url: string;
  published: string | null;
}

export interface Vulnerability {
  cve_id: string;
  title: string;
  summary: string;
  severity: VulnerabilitySeverity;
  dates: VulnerabilityDates;
  affected: AffectedProduct[];
  tags: string[];
  attributions?: ThreatAttribution[];
  articles?: ResearchArticle[];
  references: VulnerabilityReferences;
}

export interface VulnFeedEnvelope {
  generated_at?: string;
  count?: number;
  sources?: string[];
  vulnerabilities: Vulnerability[];
}

export type SortField =
  | 'default'
  | 'cve_id'
  | 'title'
  | 'vendor'
  | 'cvss'
  | 'epss'
  | 'kev'
  | 'published';

export type SortDirection = 'asc' | 'desc';

export interface FilterState {
  kevOnly: boolean;
  watchlistOnly: boolean;
  critical: boolean;
  high: boolean;
  highEpss: boolean;
}

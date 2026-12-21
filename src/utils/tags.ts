export const CWE_LABELS: Record<string, string> = {
  'CWE-20': 'Improper Input Validation',
  'CWE-22': 'Path Traversal',
  'CWE-74': 'Injection',
  'CWE-77': 'Command Injection',
  'CWE-78': 'OS Command Injection',
  'CWE-79': 'Cross-Site Scripting (XSS)',
  'CWE-89': 'SQL Injection',
  'CWE-94': 'Code Injection',
  'CWE-116': 'Improper Encoding / Escaping',
  'CWE-119': 'Buffer Overflow / Memory Bounds',
  'CWE-120': 'Classic Buffer Overflow',
  'CWE-121': 'Stack Buffer Overflow',
  'CWE-122': 'Heap Buffer Overflow',
  'CWE-125': 'Out-of-Bounds Read',
  'CWE-190': 'Integer Overflow',
  'CWE-200': 'Information Exposure',
  'CWE-269': 'Improper Privilege Management',
  'CWE-276': 'Incorrect Default Permissions',
  'CWE-284': 'Improper Access Control',
  'CWE-285': 'Improper Authorization',
  'CWE-287': 'Improper Authentication',
  'CWE-288': 'Auth Bypass (Alternate Path)',
  'CWE-290': 'Auth Bypass by Spoofing',
  'CWE-306': 'Missing Authentication',
  'CWE-347': 'Improper Signature Verification',
  'CWE-352': 'CSRF',
  'CWE-362': 'Race Condition',
  'CWE-400': 'Resource Exhaustion (DoS)',
  'CWE-416': 'Use After Free',
  'CWE-427': 'Uncontrolled Search Path',
  'CWE-434': 'Unrestricted File Upload',
  'CWE-502': 'Deserialization of Untrusted Data',
  'CWE-601': 'Open Redirect',
  'CWE-611': 'XXE Injection',
  'CWE-787': 'Out-of-Bounds Write',
  'CWE-798': 'Hard-Coded Credentials',
  'CWE-843': 'Type Confusion',
  'CWE-862': 'Missing Authorization',
  'CWE-863': 'Incorrect Authorization',
  'CWE-917': 'Expression Language Injection',
  'CWE-918': 'SSRF',
  'CWE-1336': 'Template Injection',
};

export const TAG_LABELS: Record<string, string> = {
  'cisa-kev': 'In CISA Known Exploited Vulnerabilities',
  'high-epss': 'EPSS exploitation probability ≥ 50%',
  'research-feed': 'Highlighted by security research & advisory feeds',
  watchlist: 'Manually pinned in watchlist',
  ransomware: 'Known ransomware campaign use',
  'linux-kernel': 'Linux kernel vulnerability',
  lpe: 'Local Privilege Escalation',
  ...CWE_LABELS,
};

/**
 * Tags that are redundant to display inline on table rows because KEV and EPSS
 * already have dedicated columns. They still remain selectable in the Tags picker.
 */
export const TABLE_HIDDEN_TAGS = new Set(['cisa-kev', 'high-epss']);

export function getTagDescription(tag: string): string | undefined {
  return TAG_LABELS[tag] ?? TAG_LABELS[tag.toUpperCase()] ?? TAG_LABELS[tag.toLowerCase()];
}

export interface TagFacet {
  tag: string;
  count: number;
  description?: string;
}

#!/usr/bin/env python3
"""Static vulnerability intelligence feed fetcher and normalizer.

Pulls data from CISA KEV and FIRST.org EPSS, with optional NVD API 2.0
enrichment when NVD_API_KEY is set, and writes static JSON files ready for
Cloudflare Pages deployment.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover - fallback handled gracefully
    requests = None  # type: ignore[assignment]

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_API_URL = "https://api.first.org/data/v1/epss"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ORG_API_URL = "https://cveawg.mitre.org/api/cve"
MITRE_ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
MISP_THREAT_ACTOR_URL = (
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
)
MISP_RANSOMWARE_URL = (
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json"
)

RESEARCH_RSS_FEEDS: Tuple[Tuple[str, str], ...] = (
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("watchTowr Labs", "https://labs.watchtowr.com/rss/"),
    ("Google TI / Mandiant", "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/"),
    ("Unit 42", "https://unit42.paloaltonetworks.com/feed/"),
    ("Cisco Talos", "https://blog.talosintelligence.com/rss/"),
    ("Rapid7", "https://www.rapid7.com/blog/rss/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
)

USER_AGENT = "CVEPulse/1.0 (+https://github.com/cvepulse)"
URL_RE = re.compile(r"https?://[^\s;,)\]>\"']+")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CVE_FIND_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
HTML_TAG_RE = re.compile(r"<[^>]+>")
REPORTED_ACTOR_RE = re.compile(
    r"\b("
    r"APT\d{1,3}|UNC\d{3,5}|FIN\d{1,2}|TA\d{3,4}|Storm-\d{4}|"
    r"Volt Typhoon|Salt Typhoon|Flax Typhoon|Velvet Ant|Midnight Blizzard|"
    r"Scattered Spider|Lazarus Group|Sandworm|ShinyHunters|BlackCat|ALPHV|"
    r"LockBit|Cl0p|Clop|Akira|RansomHub|Qilin|BianLian|Medusa|Black Basta|"
    r"INC Ransom|DragonForce"
    r")\b"
)

PRIORITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

POC_HINTS = (
    "exploit-db.com",
    "packetstormsecurity",
    "nuclei-templates",
    "metasploit",
    "rapid7.com/db/modules",
    "/poc",
    "-poc",
    "_poc",
    "exploit",
)

ADVISORY_HINTS = (
    "nvd.nist.gov",
    "cisa.gov",
    "cve.org",
    "kb.cert.org",
    "msrc.microsoft.com",
    "support.apple.com",
    "security.paloaltonetworks.com",
    "fortiguard.com",
    "sec.cloudapps.cisco.com",
    "cisco.com/c/en/us/support/docs",
    "access.redhat.com",
    "ubuntu.com/security",
    "debian.org/security",
    "support.broadcom.com",
    "support.citrix.com",
    "forums.ivanti.com",
    "psirt",
    "advisory",
    "advisories",
    "security/advisories",
    "bulletin",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_cve_id(cve_id: str) -> str:
    return cve_id.strip().upper()


def parse_date_ymd(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    text = value.strip()
    if len(text) >= 10 and re.match(r"^\d{4}-\d{2}-\d{2}", text):
        return text[:10]
    try:
        dt = parsedate_to_datetime(text)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError):
        return None


def strip_html(text: str) -> str:
    if not text:
        return ""
    return html.unescape(HTML_TAG_RE.sub(" ", text)).strip()


def dedupe_preserve(items: Iterable[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for item in items:
        cleaned = item.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        out.append(cleaned)
    return out


def classify_reference(url: str, nvd_tags: Sequence[str] = ()) -> str:
    lower_url = url.lower()
    lower_tags = {t.lower() for t in nvd_tags}

    if "exploit" in lower_tags or any(hint in lower_url for hint in POC_HINTS):
        return "pocs"

    if (
        lower_tags.intersection(
            {"vendor advisory", "patch", "us government resource", "mitigation"}
        )
        or any(hint in lower_url for hint in ADVISORY_HINTS)
    ):
        return "advisories"

    return "writeups"


def extract_urls_from_text(text: str) -> List[str]:
    if not text:
        return []
    urls: List[str] = []
    for raw in URL_RE.findall(text):
        cleaned = raw.rstrip(".,;")
        parsed = urlparse(cleaned)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            urls.append(cleaned)
    return dedupe_preserve(urls)


def compute_priority_tier(
    is_kev: bool,
    epss_score: Optional[float],
    cvss_score: Optional[float],
) -> str:
    epss = epss_score if epss_score is not None else 0.0
    cvss = cvss_score if cvss_score is not None else 0.0

    if (
        (is_kev and (epss >= 0.5 or cvss >= 9.0))
        or (cvss >= 9.0 and epss >= 0.7)
        or epss >= 0.85
        or (is_kev and cvss_score is None and epss >= 0.35)
    ):
        return "critical"

    if is_kev or epss >= 0.5 or (cvss >= 7.0 and epss >= 0.2) or cvss >= 8.5:
        return "high"

    if cvss >= 4.0 or epss >= 0.1:
        return "medium"

    return "low"


def build_session() -> "requests.Session":
    if requests is None:
        raise RuntimeError(
            "The 'requests' library is not installed. Run: pip install -r scripts/requirements.txt"
        )
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "application/json"})
    return session


def fetch_cisa_kev(session: "requests.Session", timeout: int = 30) -> List[Dict[str, Any]]:
    resp = session.get(CISA_KEV_URL, timeout=timeout)
    resp.raise_for_status()
    payload = resp.json()
    vulns = payload.get("vulnerabilities", [])
    if not isinstance(vulns, list):
        raise ValueError("Unexpected CISA KEV JSON format")
    return vulns


def fetch_epss_for_cves(
    session: "requests.Session",
    cve_ids: Sequence[str],
    chunk_size: int = 75,
    timeout: int = 30,
) -> Dict[str, Dict[str, Any]]:
    results: Dict[str, Dict[str, Any]] = {}
    unique_ids = dedupe_preserve(normalize_cve_id(c) for c in cve_ids if CVE_ID_RE.match(c.strip()))
    for start in range(0, len(unique_ids), chunk_size):
        batch = unique_ids[start : start + chunk_size]
        resp = session.get(
            EPSS_API_URL,
            params={"cve": ",".join(batch)},
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json().get("data", [])
        for row in data:
            cid = normalize_cve_id(str(row.get("cve", "")))
            if not cid:
                continue
            try:
                score = round(float(row["epss"]), 4)
            except (KeyError, TypeError, ValueError):
                continue
            results[cid] = {
                "epss_score": score,
                "percentile": round(float(row["percentile"]), 4)
                if row.get("percentile") is not None
                else None,
                "date": parse_date_ymd(row.get("date")),
            }
    return results


def fetch_high_epss_cves(
    session: "requests.Session",
    limit: int = 75,
    min_epss: float = 0.5,
    timeout: int = 30,
) -> Dict[str, Dict[str, Any]]:
    if limit <= 0:
        return {}
    resp = session.get(
        EPSS_API_URL,
        params={
            "epss-gt": str(min_epss),
            "order": "!epss",
            "limit": str(limit),
        },
        timeout=timeout,
    )
    resp.raise_for_status()
    data = resp.json().get("data", [])
    results: Dict[str, Dict[str, Any]] = {}
    for row in data:
        cid = normalize_cve_id(str(row.get("cve", "")))
        if not cid or not CVE_ID_RE.match(cid):
            continue
        try:
            score = round(float(row["epss"]), 4)
        except (KeyError, TypeError, ValueError):
            continue
        results[cid] = {
            "epss_score": score,
            "percentile": round(float(row["percentile"]), 4)
            if row.get("percentile") is not None
            else None,
            "date": parse_date_ymd(row.get("date")),
        }
    return results


def parse_cpe_uri(cpe: str) -> Optional[Dict[str, str]]:
    parts = cpe.split(":")
    if len(parts) < 6 or parts[0] != "cpe":
        return None
    vendor = parts[3].replace("_", " ").strip()
    product = parts[4].replace("_", " ").strip()
    version = parts[5].strip() if len(parts) > 5 else "*"
    if not vendor or vendor == "*" or not product or product == "*":
        return None
    return {
        "vendor": vendor.title(),
        "product": product.title(),
        "versions": "All / unspecified" if version in ("*", "-") else version,
    }


def extract_nvd_cvss(metrics: Dict[str, Any]) -> Optional[float]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        preferred = next(
            (e for e in entries if e.get("type") == "Primary"),
            entries[0],
        )
        score = preferred.get("cvssData", {}).get("baseScore")
        if score is not None:
            try:
                return round(float(score), 1)
            except (TypeError, ValueError):
                continue
    return None


def fetch_nvd_cve(
    session: "requests.Session",
    cve_id: str,
    api_key: str,
    timeout: int = 30,
) -> Optional[Dict[str, Any]]:
    resp = session.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers={"apiKey": api_key},
        timeout=timeout,
    )
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    vulns = resp.json().get("vulnerabilities", [])
    if not vulns:
        return None
    cve_obj = vulns[0].get("cve", {})

    descriptions = cve_obj.get("descriptions", [])
    en_desc = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value", "") if descriptions else "",
    )

    cvss_score = extract_nvd_cvss(cve_obj.get("metrics", {}))
    published = parse_date_ymd(cve_obj.get("published"))

    tags: List[str] = []
    for weakness in cve_obj.get("weaknesses", []):
        for desc in weakness.get("description", []):
            val = str(desc.get("value", "")).strip()
            if val.startswith("CWE-"):
                tags.append(val)

    affected: List[Dict[str, str]] = []
    seen_aff = set()
    for config in cve_obj.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", True):
                    continue
                parsed = parse_cpe_uri(str(match.get("criteria", "")))
                if not parsed:
                    continue
                version_parts: List[str] = []
                if match.get("versionStartIncluding"):
                    version_parts.append(f">= {match['versionStartIncluding']}")
                elif match.get("versionStartExcluding"):
                    version_parts.append(f"> {match['versionStartExcluding']}")
                if match.get("versionEndIncluding"):
                    version_parts.append(f"<= {match['versionEndIncluding']}")
                elif match.get("versionEndExcluding"):
                    version_parts.append(f"< {match['versionEndExcluding']}")
                if version_parts:
                    parsed["versions"] = ", ".join(version_parts)
                key = (parsed["vendor"].lower(), parsed["product"].lower(), parsed["versions"])
                if key not in seen_aff:
                    seen_aff.add(key)
                    affected.append(parsed)
                if len(affected) >= 8:
                    break

    refs: Dict[str, List[str]] = {"advisories": [], "pocs": [], "writeups": []}
    for ref in cve_obj.get("references", []):
        url = str(ref.get("url", "")).strip()
        if not url:
            continue
        bucket = classify_reference(url, ref.get("tags", []))
        refs[bucket].append(url)

    return {
        "summary": en_desc.strip(),
        "cvss_score": cvss_score,
        "published": published,
        "tags": dedupe_preserve(tags),
        "affected": affected,
        "references": {k: dedupe_preserve(v) for k, v in refs.items()},
    }


def extract_cve_org_cvss(containers: Dict[str, Any]) -> Optional[float]:
    metric_lists: List[Dict[str, Any]] = []
    cna = containers.get("cna") or {}
    if isinstance(cna, dict) and isinstance(cna.get("metrics"), list):
        metric_lists.extend(m for m in cna["metrics"] if isinstance(m, dict))
    for adp in containers.get("adp") or []:
        if isinstance(adp, dict) and isinstance(adp.get("metrics"), list):
            metric_lists.extend(m for m in adp["metrics"] if isinstance(m, dict))

    for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
        for metric in metric_lists:
            cvss = metric.get(key)
            if isinstance(cvss, dict) and cvss.get("baseScore") is not None:
                try:
                    return round(float(cvss["baseScore"]), 1)
                except (TypeError, ValueError):
                    continue
    return None


def fetch_cve_org_cve(
    session: "requests.Session",
    cve_id: str,
    timeout: int = 20,
) -> Optional[Dict[str, Any]]:
    """Fetch official CVE JSON 5.0 metadata from CVE.org (no API key required)."""
    resp = session.get(f"{CVE_ORG_API_URL}/{cve_id}", timeout=timeout)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    payload = resp.json()
    if not isinstance(payload, dict):
        return None

    meta = payload.get("cveMetadata") or {}
    containers = payload.get("containers") or {}
    cna = containers.get("cna") or {}
    if not isinstance(cna, dict):
        return None

    title = str(cna.get("title") or "").strip()
    descriptions = cna.get("descriptions") or []
    en_desc = next(
        (
            str(d.get("value", "")).strip()
            for d in descriptions
            if isinstance(d, dict) and str(d.get("lang", "")).lower().startswith("en") and d.get("value")
        ),
        str(descriptions[0].get("value", "")).strip()
        if descriptions and isinstance(descriptions[0], dict)
        else "",
    )

    cvss_score = extract_cve_org_cvss(containers)
    published = parse_date_ymd(meta.get("datePublished"))

    tags: List[str] = []
    problem_groups = list(cna.get("problemTypes") or [])
    for adp in containers.get("adp") or []:
        if isinstance(adp, dict):
            problem_groups.extend(adp.get("problemTypes") or [])
    for pt in problem_groups:
        if not isinstance(pt, dict):
            continue
        for desc in pt.get("descriptions") or []:
            if not isinstance(desc, dict):
                continue
            cwe_id = str(desc.get("cweId") or "").strip()
            if cwe_id.upper().startswith("CWE-"):
                tags.append(cwe_id.upper())

    affected: List[Dict[str, str]] = []
    seen_aff = set()
    for item in cna.get("affected") or []:
        if not isinstance(item, dict):
            continue
        vendor = str(item.get("vendor") or "").strip()
        product = str(item.get("product") or "").strip()
        if not vendor and not product:
            continue
        if vendor.lower() == "n/a":
            vendor = ""
        if product.lower() == "n/a":
            product = ""
        if not vendor and not product:
            continue

        version_strs: List[str] = []
        for ver in item.get("versions") or []:
            if not isinstance(ver, dict):
                continue
            if str(ver.get("status", "affected")).lower() != "affected":
                continue
            base = str(ver.get("version") or "").strip()
            less_than = str(ver.get("lessThan") or "").strip()
            less_eq = str(ver.get("lessThanOrEqual") or "").strip()
            if less_than:
                version_strs.append(f"{base} < {less_than}" if base and base != "0" else f"< {less_than}")
            elif less_eq:
                version_strs.append(f"{base} <= {less_eq}" if base and base != "0" else f"<= {less_eq}")
            elif base and base.lower() not in ("n/a", "unspecified", "unknown"):
                version_strs.append(base)
        versions = ", ".join(dedupe_preserve(version_strs)[:4]) or "See vendor advisory"
        key = (vendor.lower(), product.lower(), versions.lower())
        if key not in seen_aff:
            seen_aff.add(key)
            affected.append(
                {
                    "vendor": vendor or "Unknown",
                    "product": product or "Unknown",
                    "versions": versions,
                }
            )
        if len(affected) >= 8:
            break

    refs: Dict[str, List[str]] = {"advisories": [], "pocs": [], "writeups": []}
    raw_refs = list(cna.get("references") or [])
    for adp in containers.get("adp") or []:
        if isinstance(adp, dict):
            raw_refs.extend(adp.get("references") or [])
    for ref in raw_refs:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "").strip()
        if not url:
            continue
        bucket = classify_reference(url, ref.get("tags") or [])
        refs[bucket].append(url)

    return {
        "title": title,
        "summary": en_desc,
        "cvss_score": cvss_score,
        "published": published,
        "tags": dedupe_preserve(tags),
        "affected": affected,
        "references": {k: dedupe_preserve(v) for k, v in refs.items()},
    }


def load_watchlist(path: Path) -> Dict[str, Dict[str, Any]]:
    """Load manually pinned CVE IDs and optional metadata overrides from watchlist.json."""
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Warning: could not parse {path}: {exc}", file=sys.stderr)
        return {}

    entries = raw.get("cves", raw) if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        return {}

    out: Dict[str, Dict[str, Any]] = {}
    for item in entries:
        if isinstance(item, str):
            cid = normalize_cve_id(item)
            if CVE_ID_RE.match(cid):
                out[cid] = {"cve_id": cid}
        elif isinstance(item, dict):
            cid = normalize_cve_id(str(item.get("cve_id", "")))
            if not CVE_ID_RE.match(cid):
                continue
            out[cid] = {
                "cve_id": cid,
                "title": str(item.get("title") or "").strip() or None,
                "summary": str(item.get("summary") or "").strip() or None,
                "tags": dedupe_preserve(str(t) for t in (item.get("tags") or []) if t),
                "affected": item.get("affected") if isinstance(item.get("affected"), list) else [],
            }
    return out


def load_custom_attributions(
    path: Path,
) -> Dict[str, List[Dict[str, Any]]]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Warning: could not parse {path}: {exc}", file=sys.stderr)
        return {}
    overrides = raw.get("overrides", raw) if isinstance(raw, dict) else {}
    if not isinstance(overrides, dict):
        return {}
    out: Dict[str, List[Dict[str, Any]]] = {}
    for cid_raw, entries in overrides.items():
        cid = normalize_cve_id(str(cid_raw))
        if not CVE_ID_RE.match(cid) or not isinstance(entries, list):
            continue
        cleaned_list: List[Dict[str, Any]] = []
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            cleaned_list.append(
                {
                    "name": str(entry["name"]).strip(),
                    "aliases": dedupe_preserve(str(a) for a in entry.get("aliases", []) if a),
                    "type": str(entry.get("type", "group")).strip().lower(),
                    "source": str(entry.get("source", "Custom Intel")).strip(),
                    "source_id": str(entry["source_id"]).strip()
                    if entry.get("source_id")
                    else None,
                    "url": str(entry["url"]).strip() if entry.get("url") else None,
                }
            )
        if cleaned_list:
            out[cid] = cleaned_list
    return out


def fetch_mitre_attack_attributions(
    session: "requests.Session",
    target_cves: Set[str],
    timeout: int = 45,
) -> Dict[str, List[Dict[str, Any]]]:
    """Extract threat group, campaign, and malware attributions from MITRE ATT&CK STIX."""
    results: Dict[str, List[Dict[str, Any]]] = {}
    if not target_cves:
        return results
    resp = session.get(MITRE_ATTACK_STIX_URL, timeout=timeout)
    resp.raise_for_status()
    objs = resp.json().get("objects", [])
    by_id = {o["id"]: o for o in objs if isinstance(o, dict) and "id" in o}

    type_map = {
        "intrusion-set": "group",
        "campaign": "campaign",
        "malware": "malware",
        "tool": "malware",
    }

    for obj in objs:
        if not isinstance(obj, dict) or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        obj_type = obj.get("type")
        if obj_type not in (*type_map.keys(), "relationship"):
            continue

        ext_refs = obj.get("external_references") or []
        blob = (obj.get("description") or "") + " " + " ".join(
            f"{ref.get('description', '')} {ref.get('url', '')}"
            for ref in ext_refs
            if isinstance(ref, dict)
        )
        found = {m.upper() for m in CVE_FIND_RE.findall(blob)}
        hits = found & target_cves
        if not hits:
            continue

        actor_obj = by_id.get(obj.get("source_ref"), obj) if obj_type == "relationship" else obj
        actor_type_raw = actor_obj.get("type")
        if actor_type_raw not in type_map:
            continue
        name = str(actor_obj.get("name", "")).strip()
        if not name:
            continue

        mitre_ref = next(
            (
                r
                for r in (actor_obj.get("external_references") or [])
                if isinstance(r, dict) and r.get("source_name") == "mitre-attack"
            ),
            {},
        )
        aliases_raw = actor_obj.get("aliases") or actor_obj.get("x_mitre_aliases") or []
        aliases = dedupe_preserve(
            str(a) for a in aliases_raw if isinstance(a, str) and a.strip().lower() != name.lower()
        )[:8]

        record = {
            "name": name,
            "aliases": aliases,
            "type": type_map[actor_type_raw],
            "source": "MITRE ATT&CK",
            "source_id": mitre_ref.get("external_id"),
            "url": mitre_ref.get("url"),
        }
        for cid in hits:
            results.setdefault(cid, []).append(record)

    return results


def fetch_misp_galaxy_attributions(
    session: "requests.Session",
    target_cves: Set[str],
    timeout: int = 30,
) -> Dict[str, List[Dict[str, Any]]]:
    """Extract threat actor and ransomware attributions from MISP Galaxy JSON."""
    results: Dict[str, List[Dict[str, Any]]] = {}
    if not target_cves:
        return results

    galaxies = (
        ("MISP Threat Actor", "group", MISP_THREAT_ACTOR_URL),
        ("MISP Ransomware", "ransomware", MISP_RANSOMWARE_URL),
    )
    for source_label, actor_type, url in galaxies:
        try:
            resp = session.get(url, timeout=timeout)
            resp.raise_for_status()
            values = resp.json().get("values", [])
        except Exception as exc:
            print(f"Warning: {source_label} fetch failed: {exc}", file=sys.stderr)
            continue

        for entry in values:
            if not isinstance(entry, dict):
                continue
            blob = json.dumps(entry)
            found = {m.upper() for m in CVE_FIND_RE.findall(blob)}
            hits = found & target_cves
            if not hits:
                continue
            name = str(entry.get("value", "")).strip()
            if not name:
                continue
            meta = entry.get("meta") if isinstance(entry.get("meta"), dict) else {}
            synonyms = meta.get("synonyms") if isinstance(meta.get("synonyms"), list) else []
            refs = meta.get("refs") if isinstance(meta.get("refs"), list) else []
            aliases = dedupe_preserve(
                str(s) for s in synonyms if isinstance(s, str) and s.strip().lower() != name.lower()
            )[:8]
            ref_url = next(
                (str(r).strip() for r in refs if isinstance(r, str) and r.startswith("http")),
                None,
            )
            record = {
                "name": name,
                "aliases": aliases,
                "type": actor_type,
                "source": source_label,
                "source_id": entry.get("uuid"),
                "url": ref_url,
            }
            for cid in hits:
                results.setdefault(cid, []).append(record)

    return results


def fetch_research_feed_items(
    session: "requests.Session",
    timeout: int = 15,
) -> List[Dict[str, Any]]:
    """Fetch and parse all CVE-referencing items from curated security research RSS/Atom feeds."""
    parsed_items: List[Dict[str, Any]] = []

    for source_name, feed_url in RESEARCH_RSS_FEEDS:
        try:
            resp = session.get(feed_url, timeout=timeout)
            resp.raise_for_status()
            root = ET.fromstring(resp.content)
        except Exception as exc:
            print(f"Warning: RSS feed {source_name} failed: {exc}", file=sys.stderr)
            continue

        # Support both RSS <item> and Atom <entry>
        items = root.findall(".//item")
        is_atom = False
        if not items:
            items = root.findall(".//{http://www.w3.org/2005/Atom}entry")
            is_atom = True

        for item in items:
            if is_atom:
                title = strip_html(
                    item.findtext("{http://www.w3.org/2005/Atom}title") or ""
                )
                desc = strip_html(
                    item.findtext("{http://www.w3.org/2005/Atom}summary")
                    or item.findtext("{http://www.w3.org/2005/Atom}content")
                    or ""
                )
                link_el = item.find("{http://www.w3.org/2005/Atom}link")
                link = (link_el.attrib.get("href", "") if link_el is not None else "").strip()
                pub_raw = (
                    item.findtext("{http://www.w3.org/2005/Atom}published")
                    or item.findtext("{http://www.w3.org/2005/Atom}updated")
                    or ""
                )
            else:
                title = strip_html(item.findtext("title") or "")
                desc = strip_html(item.findtext("description") or "")
                link = (item.findtext("link") or "").strip()
                pub_raw = item.findtext("pubDate") or ""

            if not title or not link:
                continue

            combined_text = f"{title} {desc}"
            found_cves = sorted(
                {
                    normalize_cve_id(m)
                    for m in CVE_FIND_RE.findall(combined_text)
                    if CVE_ID_RE.match(normalize_cve_id(m))
                }
            )
            if not found_cves:
                continue

            parsed_items.append(
                {
                    "title": title,
                    "source": source_name,
                    "url": link,
                    "published": parse_date_ymd(pub_raw),
                    "cves": found_cves,
                    "combined_text": combined_text,
                }
            )

    return parsed_items


def discover_cves_from_research_items(
    feed_items: Sequence[Dict[str, Any]],
    limit: int = 50,
    max_age_days: int = 30,
    max_cves_per_item: int = 10,
    max_per_source: int = 15,
) -> List[str]:
    """Promote recent, focused CVE mentions from security research RSS feeds into the tracked set."""
    if limit <= 0:
        return []

    cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).strftime("%Y-%m-%d")
    candidate_meta: Dict[str, Tuple[str, Set[str]]] = {}

    # Sort items newest-first so per-source caps always keep the freshest CVEs from each feed
    sorted_items = sorted(
        feed_items,
        key=lambda it: (it.get("published") or "0000-00-00", it.get("title") or ""),
        reverse=True,
    )
    source_counts: Dict[str, int] = {}

    for item in sorted_items:
        cves = item.get("cves") or []
        if not cves or len(cves) > max_cves_per_item:
            continue
        pub_date = item.get("published")
        if pub_date and pub_date < cutoff:
            continue
        sort_date = pub_date or cutoff
        source = str(item.get("source") or "")
        for cid in cves:
            if cid not in candidate_meta and max_per_source > 0 and source:
                if source_counts.get(source, 0) >= max_per_source:
                    continue
                source_counts[source] = source_counts.get(source, 0) + 1
            prev_date, prev_sources = candidate_meta.get(cid, ("0000-00-00", set()))
            new_sources = set(prev_sources)
            if source:
                new_sources.add(source)
            candidate_meta[cid] = (max(prev_date, sort_date), new_sources)

    ranked = sorted(
        candidate_meta.items(),
        key=lambda kv: (kv[1][0], len(kv[1][1]), kv[0]),
        reverse=True,
    )
    return [cid for cid, _ in ranked[:limit]]


def extract_research_articles_and_actors(
    feed_items: Sequence[Dict[str, Any]],
    target_cves: Set[str],
) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, List[Dict[str, Any]]]]:
    """Match parsed research RSS items and focused actor mentions against target CVEs."""
    articles_by_cve: Dict[str, List[Dict[str, Any]]] = {}
    actors_by_cve: Dict[str, List[Dict[str, Any]]] = {}
    if not target_cves:
        return articles_by_cve, actors_by_cve

    for item in feed_items:
        found_cves = sorted(set(item.get("cves") or []) & target_cves)
        if not found_cves:
            continue

        article_obj = {
            "title": item["title"],
            "source": item["source"],
            "url": item["url"],
            "published": item["published"],
        }
        for cid in found_cves:
            articles_by_cve.setdefault(cid, []).append(article_obj)

        # High-precision actor extraction: only on focused reports citing <= 3 CVEs
        if len(item.get("cves") or []) <= 3:
            actor_matches = dedupe_preserve(REPORTED_ACTOR_RE.findall(item["combined_text"]))
            for actor_name in actor_matches:
                actor_type = (
                    "ransomware"
                    if actor_name.lower()
                    in {
                        "blackcat",
                        "alphv",
                        "lockbit",
                        "cl0p",
                        "clop",
                        "akira",
                        "ransomhub",
                        "qilin",
                        "bianlian",
                        "medusa",
                        "black basta",
                        "inc ransom",
                        "dragonforce",
                    }
                    else "group"
                )
                actor_obj = {
                    "name": actor_name,
                    "aliases": [],
                    "type": actor_type,
                    "source": f"Reported by {item['source']}",
                    "source_id": None,
                    "url": item["url"],
                }
                for cid in found_cves:
                    actors_by_cve.setdefault(cid, []).append(actor_obj)

    return articles_by_cve, actors_by_cve


def merge_attributions(
    *attr_lists: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    source_priority = {
        "MITRE ATT&CK": 0,
        "Custom Intel": 1,
        "MISP Threat Actor": 2,
        "MISP Ransomware": 2,
    }
    by_key: Dict[str, Dict[str, Any]] = {}

    for attr_list in attr_lists:
        for item in attr_list or []:
            name = str(item.get("name", "")).strip()
            if not name:
                continue
            key = name.lower()
            aliases = dedupe_preserve(str(a) for a in item.get("aliases", []) if a)
            src = str(item.get("source", "Open CTI")).strip()
            candidate = {
                "name": name,
                "aliases": aliases,
                "type": str(item.get("type", "group")).strip().lower(),
                "source": src,
                "source_id": item.get("source_id"),
                "url": item.get("url"),
            }
            if key not in by_key:
                by_key[key] = candidate
            else:
                existing = by_key[key]
                existing_rank = source_priority.get(existing["source"], 5)
                cand_rank = source_priority.get(candidate["source"], 5)
                merged_aliases = dedupe_preserve(existing["aliases"] + candidate["aliases"])
                if cand_rank < existing_rank:
                    candidate["aliases"] = merged_aliases
                    by_key[key] = candidate
                else:
                    existing["aliases"] = merged_aliases
                    if not existing.get("url") and candidate.get("url"):
                        existing["url"] = candidate["url"]

    return sorted(
        by_key.values(),
        key=lambda a: (source_priority.get(a["source"], 5), a["name"].lower()),
    )


def merge_articles(
    *article_lists: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    seen_urls: Set[str] = set()
    merged: List[Dict[str, Any]] = []
    for art_list in article_lists:
        for item in art_list or []:
            url = str(item.get("url", "")).strip()
            title = str(item.get("title", "")).strip()
            if not url or not title:
                continue
            norm_url = url.rstrip("/").lower()
            if norm_url in seen_urls:
                continue
            seen_urls.add(norm_url)
            merged.append(
                {
                    "title": title,
                    "source": str(item.get("source", "Security Research")).strip(),
                    "url": url,
                    "published": parse_date_ymd(item.get("published")),
                }
            )
    merged.sort(key=lambda a: (a.get("published") or "0000-00-00", a["title"]), reverse=True)
    return merged[:12]


def content_without_timestamp(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of a CVE record excluding volatile last_updated for diffing."""
    dates = dict(rec.get("dates", {}))
    dates.pop("last_updated", None)
    copy = dict(rec)
    copy["dates"] = dates
    return copy


def load_existing_cache(by_cve_dir: Path) -> Dict[str, Dict[str, Any]]:
    cache: Dict[str, Dict[str, Any]] = {}
    if not by_cve_dir.exists():
        return cache
    for path in by_cve_dir.glob("CVE-*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            cid = normalize_cve_id(str(data.get("cve_id", "")))
            if cid:
                cache[cid] = data
        except (OSError, json.JSONDecodeError):
            continue
    return cache


def merge_affected(
    primary: List[Dict[str, str]], secondary: List[Dict[str, str]]
) -> List[Dict[str, str]]:
    merged: List[Dict[str, str]] = []
    seen = set()
    for item in list(primary) + list(secondary):
        vendor = str(item.get("vendor", "")).strip()
        product = str(item.get("product", "")).strip()
        versions = str(item.get("versions", "See advisory")).strip() or "See advisory"
        if not vendor and not product:
            continue
        key = (vendor.lower(), product.lower(), versions.lower())
        if key in seen:
            continue
        seen.add(key)
        merged.append({"vendor": vendor, "product": product, "versions": versions})
    return merged


def merge_references(
    *ref_dicts: Dict[str, List[str]], cve_id: str
) -> Dict[str, List[str]]:
    merged: Dict[str, List[str]] = {"advisories": [], "pocs": [], "writeups": []}
    for ref_dict in ref_dicts:
        for bucket in ("advisories", "pocs", "writeups"):
            merged[bucket].extend(ref_dict.get(bucket, []))

    nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    if nvd_url not in merged["advisories"]:
        merged["advisories"].insert(0, nvd_url)

    return {bucket: dedupe_preserve(urls) for bucket, urls in merged.items()}


def sort_vulnerabilities(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    def sort_key(rec: Dict[str, Any]) -> Tuple[Any, ...]:
        sev = rec.get("severity", {})
        dates = rec.get("dates", {})
        tier_rank = PRIORITY_RANK.get(str(sev.get("priority_tier", "low")), 3)
        is_kev = 0 if sev.get("is_kev") else 1
        recency = dates.get("kev_added") or dates.get("published") or "0000-00-00"
        epss = float(sev.get("epss_score") or 0.0)
        cvss = float(sev.get("cvss_score") or 0.0)
        # Convert YYYY-MM-DD to sortable integer descending
        try:
            date_int = int(recency.replace("-", ""))
        except ValueError:
            date_int = 0
        return (tier_rank, is_kev, -date_int, -epss, -cvss, rec.get("cve_id", ""))

    return sorted(records, key=sort_key)


def build_live_records(
    kev_limit: int,
    epss_limit: int,
    nvd_limit: int,
    output_dir: Path,
    skip_mitre: bool = False,
    rss_limit: int = 50,
    rss_days: int = 30,
    watchlist_path: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    session = build_session()
    now_iso = utc_now_iso()
    sources = ["CISA KEV", "FIRST EPSS"]
    cache = load_existing_cache(output_dir / "by-cve")

    print("Fetching CISA KEV catalog...", file=sys.stderr)
    raw_kevs = fetch_cisa_kev(session)
    raw_kevs.sort(key=lambda r: str(r.get("dateAdded", "")), reverse=True)
    if kev_limit > 0:
        selected_kevs = raw_kevs[:kev_limit]
    else:
        selected_kevs = raw_kevs

    kev_map: Dict[str, Dict[str, Any]] = {}
    for entry in selected_kevs:
        cid = normalize_cve_id(str(entry.get("cveID", "")))
        if cid and CVE_ID_RE.match(cid):
            kev_map[cid] = entry

    print(f"Fetching top {epss_limit} high-EPSS CVEs...", file=sys.stderr)
    high_epss_map = fetch_high_epss_cves(session, limit=epss_limit, min_epss=0.5)

    # Load manual watchlist (Option 3)
    resolved_watchlist_path = (
        watchlist_path
        if watchlist_path is not None
        else Path(__file__).resolve().parent / "watchlist.json"
    )
    watchlist_map = load_watchlist(resolved_watchlist_path)
    if watchlist_map:
        print(f"Loaded {len(watchlist_map)} watchlist CVE(s) from {resolved_watchlist_path.name}.", file=sys.stderr)

    # Fetch research RSS feeds once for both CVE discovery (Option 1) and article/actor enrichment
    print("Fetching security research RSS feeds...", file=sys.stderr)
    research_items = fetch_research_feed_items(session)
    rss_discovered_ids = discover_cves_from_research_items(
        research_items,
        limit=rss_limit,
        max_age_days=rss_days,
    )
    rss_discovered_set = set(rss_discovered_ids)
    if rss_discovered_ids:
        print(
            f"Discovered {len(rss_discovered_ids)} recent CVE(s) from security research feeds.",
            file=sys.stderr,
        )

    all_cve_ids = dedupe_preserve(
        list(kev_map.keys())
        + list(high_epss_map.keys())
        + list(watchlist_map.keys())
        + rss_discovered_ids
    )
    target_cve_set = set(all_cve_ids)

    # Fetch EPSS scores for all tracked CVEs not already populated by high_epss_map
    epss_lookup_ids = [cid for cid in all_cve_ids if cid not in high_epss_map]
    print(f"Fetching EPSS scores for {len(epss_lookup_ids)} tracked CVEs...", file=sys.stderr)
    epss_map = fetch_epss_for_cves(session, epss_lookup_ids)
    for cid, epss_info in high_epss_map.items():
        if cid not in epss_map:
            epss_map[cid] = epss_info

    # Threat actor attributions & deep-dive research articles (best-effort, resilient)
    custom_attr_path = Path(__file__).resolve().parent / "custom_attributions.json"
    custom_attr_map = load_custom_attributions(custom_attr_path)

    mitre_attr_map: Dict[str, List[Dict[str, Any]]] = {}
    if skip_mitre:
        print("Skipping MITRE ATT&CK STIX download (preserving cached attributions).", file=sys.stderr)
        sources.append("MITRE ATT&CK")
    else:
        try:
            print("Fetching MITRE ATT&CK STIX attributions...", file=sys.stderr)
            mitre_attr_map = fetch_mitre_attack_attributions(session, target_cve_set)
            sources.append("MITRE ATT&CK")
        except Exception as exc:
            print(f"Warning: MITRE ATT&CK enrichment skipped: {exc}", file=sys.stderr)

    misp_attr_map: Dict[str, List[Dict[str, Any]]] = {}
    try:
        print("Fetching MISP Galaxy attributions...", file=sys.stderr)
        misp_attr_map = fetch_misp_galaxy_attributions(session, target_cve_set)
        sources.append("MISP Galaxy")
    except Exception as exc:
        print(f"Warning: MISP Galaxy enrichment skipped: {exc}", file=sys.stderr)

    articles_map, rss_actor_map = extract_research_articles_and_actors(
        research_items,
        target_cve_set,
    )
    if articles_map:
        sources.append("Security Research Feeds")

    nvd_api_key = os.environ.get("NVD_API_KEY", "").strip()
    nvd_map: Dict[str, Dict[str, Any]] = {}
    if nvd_api_key and nvd_limit > 0:
        sources.append("NVD API 2.0")
        # Prioritize watchlist, RSS-discovered, and non-KEV CVEs (which lack titles/summaries without NVD), then newest KEVs
        candidates = [
            cid
            for cid in all_cve_ids
            if cid not in cache or cache[cid].get("severity", {}).get("cvss_score") is None
        ]
        candidates.sort(
            key=lambda cid: (
                0 if cid in watchlist_map else (1 if cid in rss_discovered_set and cid not in kev_map else (2 if cid not in kev_map else 3)),
                -(epss_map.get(cid, {}).get("epss_score") or 0.0),
            )
        )
        to_enrich = candidates[:nvd_limit]
        print(f"Enriching {len(to_enrich)} CVEs via NVD API...", file=sys.stderr)
        for idx, cid in enumerate(to_enrich):
            try:
                enriched = fetch_nvd_cve(session, cid, nvd_api_key)
                if enriched:
                    nvd_map[cid] = enriched
            except Exception as exc:
                print(f"Warning: NVD lookup failed for {cid}: {exc}", file=sys.stderr)
            if idx + 1 < len(to_enrich):
                time.sleep(0.65)
    elif not nvd_api_key:
        print("NVD_API_KEY not set; skipping NVD API enrichment.", file=sys.stderr)

    # Free official CVE.org fallback for non-KEV CVEs still missing summary/CVSS/affected metadata
    cve_org_map: Dict[str, Dict[str, Any]] = {}
    cve_org_candidates = [
        cid
        for cid in all_cve_ids
        if cid not in kev_map
        and (
            not (nvd_map.get(cid, {}).get("summary") or cache.get(cid, {}).get("summary"))
            or (
                nvd_map.get(cid, {}).get("cvss_score") is None
                and cache.get(cid, {}).get("severity", {}).get("cvss_score") is None
            )
        )
    ]
    cve_org_candidates.sort(
        key=lambda cid: (0 if cid in watchlist_map else (1 if cid in rss_discovered_set else 2), cid)
    )
    if cve_org_candidates and nvd_limit > 0:
        to_lookup = cve_org_candidates[:nvd_limit]
        print(f"Enriching {len(to_lookup)} non-KEV CVEs via CVE.org API...", file=sys.stderr)
        for idx, cid in enumerate(to_lookup):
            try:
                org_info = fetch_cve_org_cve(session, cid)
                if org_info:
                    cve_org_map[cid] = org_info
            except Exception as exc:
                print(f"Warning: CVE.org lookup failed for {cid}: {exc}", file=sys.stderr)
            if idx + 1 < len(to_lookup):
                time.sleep(0.2)
        if cve_org_map:
            sources.append("CVE.org")

    records: List[Dict[str, Any]] = []
    for cid in all_cve_ids:
        kev = kev_map.get(cid)
        epss = epss_map.get(cid, {})
        nvd = nvd_map.get(cid, {})
        cve_org = cve_org_map.get(cid, {})
        watchlist_entry = watchlist_map.get(cid, {})
        cached = cache.get(cid, {})

        is_kev = kev is not None
        is_watchlist = cid in watchlist_map
        is_rss_discovered = cid in rss_discovered_set
        epss_score = epss.get("epss_score")
        cvss_score = nvd.get("cvss_score")
        if cvss_score is None:
            cvss_score = cve_org.get("cvss_score")
        if cvss_score is None:
            cvss_score = cached.get("severity", {}).get("cvss_score")

        priority_tier = compute_priority_tier(is_kev, epss_score, cvss_score)

        # Merge articles early so RSS-discovered CVEs can fall back to the top headline if needed
        articles = merge_articles(
            articles_map.get(cid, []),
            cached.get("articles", []),
        )

        # Title & summary
        if kev:
            title = str(watchlist_entry.get("title") or kev.get("vulnerabilityName") or cid).strip()
            summary = str(
                watchlist_entry.get("summary")
                or kev.get("shortDescription")
                or nvd.get("summary")
                or cve_org.get("summary")
                or ""
            ).strip()
            if summary.startswith('"') and summary.count('"') == 1:
                summary = summary.lstrip('"').strip()
        else:
            meta_summary = str(
                watchlist_entry.get("summary")
                or nvd.get("summary")
                or cve_org.get("summary")
                or cached.get("summary")
                or ""
            ).strip()
            override_title = str(watchlist_entry.get("title") or "").strip()
            cve_org_title = str(cve_org.get("title") or "").strip()
            top_article_title = str(articles[0]["title"]).strip() if articles else ""

            if override_title:
                title = override_title
            elif cve_org_title:
                title = cve_org_title[:120].rstrip(".") + ("..." if len(cve_org_title) > 120 else "")
            elif meta_summary:
                first_sentence = meta_summary.split(". ")[0].strip()
                title = (
                    first_sentence[:110].rstrip(".") + ("..." if len(first_sentence) > 110 else "")
                    if first_sentence
                    else (top_article_title or f"{cid} Vulnerability")
                )
            elif top_article_title:
                title = top_article_title[:120].rstrip(".") + ("..." if len(top_article_title) > 120 else "")
            elif cid in high_epss_map:
                title = f"{cid} High Exploitation Probability (EPSS)"
            else:
                title = f"{cid} Watchlist Vulnerability" if is_watchlist else f"{cid} Tracked Advisory"

            if meta_summary:
                summary = meta_summary
            elif cid in high_epss_map:
                pct_str = (
                    f"{round(epss_score * 100, 1)}%"
                    if epss_score is not None
                    else "elevated"
                )
                summary = (
                    f"Tracked via FIRST.org EPSS with a {pct_str} estimated 30-day "
                    f"exploitation probability. Set NVD_API_KEY to enrich with full NVD "
                    f"description, CVSS score, and CPE details."
                )
            elif articles:
                summary = f"Highlighted in {articles[0]['source']}: {articles[0]['title']}"
            else:
                summary = f"Tracked via manual watchlist ({cid})."

        # Dates
        kev_added = parse_date_ymd(kev.get("dateAdded")) if kev else None
        article_pub = articles[0].get("published") if articles else None
        published = (
            nvd.get("published")
            or cve_org.get("published")
            or parse_date_ymd(cached.get("dates", {}).get("published"))
            or kev_added
            or article_pub
        )

        # Affected products
        kev_affected: List[Dict[str, str]] = []
        if kev:
            vendor = str(kev.get("vendorProject", "")).strip()
            product = str(kev.get("product", "")).strip()
            if vendor or product:
                kev_affected.append(
                    {
                        "vendor": vendor or "Unknown",
                        "product": product or "Unknown",
                        "versions": "See vendor advisory",
                    }
                )
        affected = merge_affected(
            kev_affected + list(watchlist_entry.get("affected") or []),
            (nvd.get("affected") or cve_org.get("affected") or cached.get("affected") or []),
        )

        # Tags
        tags: List[str] = []
        if is_kev:
            tags.append("cisa-kev")
            if str(kev.get("knownRansomwareCampaignUse", "")).lower() == "known":
                tags.append("ransomware")
            for cwe in kev.get("cwes", []) or []:
                if isinstance(cwe, str) and cwe.strip():
                    tags.append(cwe.strip())
        if epss_score is not None and epss_score >= 0.5:
            tags.append("high-epss")
        if is_rss_discovered:
            tags.append("research-feed")
        if is_watchlist:
            tags.append("watchlist")
            tags.extend(watchlist_entry.get("tags") or [])
        tags.extend(nvd.get("tags", []))
        tags.extend(cve_org.get("tags", []))
        tags.extend(
            t
            for t in cached.get("tags", [])
            if t not in ("watchlist", "research-feed", "high-epss")
        )
        tags = dedupe_preserve(tags)

        # Attributions
        attributions = merge_attributions(
            mitre_attr_map.get(cid, []),
            custom_attr_map.get(cid, []),
            misp_attr_map.get(cid, []),
            rss_actor_map.get(cid, []),
            cached.get("attributions", []),
        )

        # References
        kev_refs: Dict[str, List[str]] = {"advisories": [], "pocs": [], "writeups": []}
        if kev:
            for url in extract_urls_from_text(str(kev.get("notes", ""))):
                bucket = classify_reference(url)
                kev_refs[bucket].append(url)
        article_refs: Dict[str, List[str]] = {"advisories": [], "pocs": [], "writeups": []}
        for art in articles:
            bucket = "advisories" if art["source"] == "CISA Advisories" else "writeups"
            article_refs[bucket].append(art["url"])
        references = merge_references(
            kev_refs,
            article_refs,
            nvd.get("references", {}),
            cve_org.get("references", {}),
            cached.get("references", {}),
            cve_id=cid,
        )

        candidate_record = {
            "cve_id": cid,
            "title": title,
            "summary": summary,
            "severity": {
                "cvss_score": cvss_score,
                "epss_score": epss_score,
                "is_kev": is_kev,
                "priority_tier": priority_tier,
            },
            "dates": {
                "published": published,
                "kev_added": kev_added,
                "last_updated": now_iso,
            },
            "affected": affected,
            "tags": tags,
            "attributions": attributions,
            "articles": articles,
            "references": references,
        }

        # Preserve prior per-CVE last_updated when content has not changed
        if cached and content_without_timestamp(candidate_record) == content_without_timestamp(cached):
            prior_updated = cached.get("dates", {}).get("last_updated")
            if prior_updated:
                candidate_record["dates"]["last_updated"] = prior_updated

        records.append(candidate_record)

    return sort_vulnerabilities(records), sources


def build_sample_records() -> Tuple[List[Dict[str, Any]], List[str]]:
    """Generate a realistic offline sample dataset matching the exact schema."""
    now_iso = utc_now_iso()
    raw_samples: List[Dict[str, Any]] = [
        {
            "cve_id": "CVE-2026-21409",
            "title": "Palo Alto Networks PAN-OS GlobalProtect Gateway Auth Bypass & Command Injection",
            "summary": "An authentication bypass combined with OS command injection in the PAN-OS GlobalProtect gateway web interface allows an unauthenticated remote attacker to execute arbitrary commands with root privileges.",
            "cvss_score": 9.8,
            "epss_score": 0.9642,
            "is_kev": True,
            "published": "2026-12-10",
            "kev_added": "2026-12-14",
            "affected": [
                {"vendor": "Palo Alto Networks", "product": "PAN-OS", "versions": "10.2 < 10.2.12-h2, 11.0 < 11.0.6-h1, 11.1 < 11.1.5-h1"}
            ],
            "tags": ["cisa-kev", "ransomware", "high-epss", "CWE-78", "edge-device", "rce"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-21409",
                    "https://security.paloaltonetworks.com/CVE-2026-21409",
                    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                ],
                "pocs": [
                    "https://github.com/projectdiscovery/nuclei-templates"
                ],
                "writeups": [
                    "https://unit42.paloaltonetworks.com/threat-brief-pan-os-globalprotect/"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-19842",
            "title": "Ivanti Connect Secure Stack-Based Buffer Overflow in VPN Appliance",
            "summary": "A stack-based buffer overflow in Ivanti Connect Secure and Policy Secure allows a remote unauthenticated attacker to achieve remote code execution via crafted IKEv2 / web session headers.",
            "cvss_score": 9.8,
            "epss_score": 0.9415,
            "is_kev": True,
            "published": "2026-12-03",
            "kev_added": "2026-12-05",
            "affected": [
                {"vendor": "Ivanti", "product": "Connect Secure", "versions": "22.7R2 < 22.7R2.5"},
                {"vendor": "Ivanti", "product": "Policy Secure", "versions": "22.7R1 < 22.7R1.3"}
            ],
            "tags": ["cisa-kev", "ransomware", "high-epss", "CWE-121", "vpn", "rce"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-19842",
                    "https://forums.ivanti.com/s/article/Security-Advisory-Connect-Secure"
                ],
                "pocs": [
                    "https://github.com/watchtowrlabs/ivanti-connect-secure-poc"
                ],
                "writeups": [
                    "https://cloud.google.com/blog/topics/threat-intelligence/ivanti-vpn-exploitation"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-18510",
            "title": "Fortinet FortiOS & FortiProxy SSL-VPN Heap Buffer Overflow",
            "summary": "An out-of-bounds write in the FortiOS sslvpnd daemon enables remote unauthenticated attackers to execute arbitrary code via specifically crafted HTTP requests to the SSL-VPN portal.",
            "cvss_score": 9.6,
            "epss_score": 0.9231,
            "is_kev": True,
            "published": "2026-11-26",
            "kev_added": "2026-11-29",
            "affected": [
                {"vendor": "Fortinet", "product": "FortiOS", "versions": "7.2.0 - 7.2.9, 7.4.0 - 7.4.5"},
                {"vendor": "Fortinet", "product": "FortiProxy", "versions": "7.2.0 - 7.2.11"}
            ],
            "tags": ["cisa-kev", "ransomware", "high-epss", "CWE-787", "ssl-vpn"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-18510",
                    "https://www.fortiguard.com/psirt/FG-IR-26-412"
                ],
                "pocs": [],
                "writeups": [
                    "https://www.rapid7.com/blog/post/fortios-sslvpn-analysis/"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-22014",
            "title": "Microsoft Windows CLFS Driver Improper Access Control Privilege Escalation",
            "summary": "Improper privilege management in the Windows Common Log File System (CLFS) driver permits a local authenticated attacker to elevate privileges to SYSTEM. Observed in active post-exploitation chains.",
            "cvss_score": 7.8,
            "epss_score": 0.8740,
            "is_kev": True,
            "published": "2026-12-08",
            "kev_added": "2026-12-08",
            "affected": [
                {"vendor": "Microsoft", "product": "Windows Server 2022", "versions": "< December 2026 Patch"},
                {"vendor": "Microsoft", "product": "Windows 11", "versions": "23H2, 24H2 < December 2026 Patch"}
            ],
            "tags": ["cisa-kev", "ransomware", "high-epss", "CWE-269", "lpe", "windows-kernel"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-22014",
                    "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-22014"
                ],
                "pocs": [],
                "writeups": [
                    "https://www.microsoft.com/en-us/security/blog/clfs-exploitation-hunting/"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-20771",
            "title": "Cisco ASA & FTD WebVPN Arbitrary File Read and Session Hijacking",
            "summary": "A path traversal flaw in the WebVPN and AnyConnect HTTP server of Cisco Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD) allows unauthenticated attackers to read sensitive session files.",
            "cvss_score": 8.6,
            "epss_score": 0.8920,
            "is_kev": True,
            "published": "2026-11-18",
            "kev_added": "2026-11-22",
            "affected": [
                {"vendor": "Cisco", "product": "Adaptive Security Appliance (ASA)", "versions": "9.16 < 9.16.4.62, 9.18 < 9.18.4.40"},
                {"vendor": "Cisco", "product": "Firepower Threat Defense (FTD)", "versions": "7.2 < 7.2.9"}
            ],
            "tags": ["cisa-kev", "high-epss", "CWE-22", "edge-device"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-20771",
                    "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-webvpn"
                ],
                "pocs": [
                    "https://www.exploit-db.com/"
                ],
                "writeups": [
                    "https://blog.talosintelligence.com/"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-22901",
            "title": "Apache Tomcat AJP/HTTP2 Request Smuggling & Partial PUT RCE",
            "summary": "Improper path normalization during partial PUT requests combined with session persistence configuration in Apache Tomcat allows remote code execution via deserialization of uploaded session files.",
            "cvss_score": 9.8,
            "epss_score": 0.9185,
            "is_kev": False,
            "published": "2026-12-12",
            "kev_added": None,
            "affected": [
                {"vendor": "Apache", "product": "Tomcat", "versions": "9.0.0.M1 - 9.0.98, 10.1.0-M1 - 10.1.34, 11.0.0-M1 - 11.0.2"}
            ],
            "tags": ["high-epss", "CWE-502", "deserialization", "rce", "java"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-22901",
                    "https://lists.apache.org/thread/tomcat-security-2026"
                ],
                "pocs": [
                    "https://github.com/projectdiscovery/nuclei-templates"
                ],
                "writeups": [
                    "https://www.wiz.io/blog/apache-tomcat-partial-put-analysis"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-17304",
            "title": "Citrix NetScaler ADC & Gateway Memory Leak in SAML SSO Handler",
            "summary": "An improper input length check in NetScaler ADC and NetScaler Gateway configured as a SAML SP or AAA virtual server allows remote unauthenticated disclosure of sensitive session tokens from memory.",
            "cvss_score": 9.4,
            "epss_score": 0.8810,
            "is_kev": True,
            "published": "2026-11-11",
            "kev_added": "2026-11-14",
            "affected": [
                {"vendor": "Citrix", "product": "NetScaler ADC", "versions": "13.1 < 13.1-55.34, 14.1 < 14.1-34.42"},
                {"vendor": "Citrix", "product": "NetScaler Gateway", "versions": "13.1 < 13.1-55.34, 14.1 < 14.1-34.42"}
            ],
            "tags": ["cisa-kev", "high-epss", "CWE-125", "token-theft", "edge-device"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-17304",
                    "https://support.citrix.com/s/article/CTX692140"
                ],
                "pocs": [],
                "writeups": [
                    "https://www.assetnote.io/resources/research/netscaler-memory-disclosure"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-21880",
            "title": "Atlassian Confluence Data Center OGNL Expression Injection",
            "summary": "A broken access control issue on an unauthenticated setup endpoint in Confluence Data Center allows remote attackers to inject OGNL expressions and execute arbitrary system commands.",
            "cvss_score": 9.1,
            "epss_score": 0.8590,
            "is_kev": False,
            "published": "2026-12-06",
            "kev_added": None,
            "affected": [
                {"vendor": "Atlassian", "product": "Confluence Data Center", "versions": "8.5.0 - 8.5.16, 9.0.0 - 9.1.1"}
            ],
            "tags": ["high-epss", "CWE-917", "ognl", "rce"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-21880",
                    "https://confluence.atlassian.com/security/security-bulletin"
                ],
                "pocs": [
                    "https://github.com/rapid7/metasploit-framework"
                ],
                "writeups": [
                    "https://labs.watchtowr.com/confluence-ognl-walkthrough/"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-16455",
            "title": "SonicWall SonicOS SSLVPN Improper Access Control",
            "summary": "An improper access control vulnerability in the SonicOS SSLVPN management subsystem allows a remote attacker to hijack active sessions and bypass MFA enforcement under certain configurations.",
            "cvss_score": 7.5,
            "epss_score": 0.7834,
            "is_kev": True,
            "published": "2026-10-29",
            "kev_added": "2026-11-04",
            "affected": [
                {"vendor": "SonicWall", "product": "SonicOS", "versions": "Gen 7 < 7.1.3-7015"}
            ],
            "tags": ["cisa-kev", "ransomware", "high-epss", "CWE-284", "vpn"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-16455",
                    "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0018"
                ],
                "pocs": [],
                "writeups": [
                    "https://arcticwolf.com/resources/blog/sonicwall-sslvpn-campaigns/"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-22540",
            "title": "VMware vCenter Server DCERPC Heap-Overflow Remote Code Execution",
            "summary": "A heap-overflow vulnerability in the implementation of the DCERPC protocol inside VMware vCenter Server enables an attacker with network access to port 2012/2020 to trigger remote code execution.",
            "cvss_score": 9.8,
            "epss_score": 0.6720,
            "is_kev": True,
            "published": "2026-12-01",
            "kev_added": "2026-12-09",
            "affected": [
                {"vendor": "VMware", "product": "vCenter Server", "versions": "7.0 < 7.0 U3t, 8.0 < 8.0 U3d"}
            ],
            "tags": ["cisa-kev", "high-epss", "CWE-122", "virtualization", "rce"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-22540",
                    "https://support.broadcom.com/web/ecx/support-content-notification"
                ],
                "pocs": [],
                "writeups": []
            }
        },
        {
            "cve_id": "CVE-2026-20312",
            "title": "Apple WebKit Type Confusion Leading to Arbitrary Code Execution",
            "summary": "A type confusion issue in WebKit JavaScriptCore was addressed with improved state handling. Apple is aware of a report that this issue may have been exploited in sophisticated targeted attacks.",
            "cvss_score": 8.8,
            "epss_score": 0.4210,
            "is_kev": True,
            "published": "2026-11-20",
            "kev_added": "2026-11-21",
            "affected": [
                {"vendor": "Apple", "product": "iOS / iPadOS", "versions": "< 18.2.1"},
                {"vendor": "Apple", "product": "macOS Sequoia", "versions": "< 15.2.1"},
                {"vendor": "Apple", "product": "Safari", "versions": "< 18.2.1"}
            ],
            "tags": ["cisa-kev", "CWE-843", "browser", "zero-day"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-20312",
                    "https://support.apple.com/en-us/121837"
                ],
                "pocs": [],
                "writeups": []
            }
        },
        {
            "cve_id": "CVE-2026-21905",
            "title": "Google Chromium V8 Out-of-Bounds Memory Access",
            "summary": "Out-of-bounds memory access in V8 in Google Chrome allowed a remote attacker to potentially exploit heap corruption via a crafted HTML page.",
            "cvss_score": 8.8,
            "epss_score": 0.3910,
            "is_kev": True,
            "published": "2026-12-04",
            "kev_added": "2026-12-07",
            "affected": [
                {"vendor": "Google", "product": "Chrome", "versions": "< 132.0.6834.83"}
            ],
            "tags": ["cisa-kev", "CWE-787", "browser", "v8"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-21905",
                    "https://chromereleases.googleblog.com/"
                ],
                "pocs": [],
                "writeups": []
            }
        },
        {
            "cve_id": "CVE-2026-22670",
            "title": "PostgreSQL PL/Perl Uncontrolled Search Path Privilege Escalation",
            "summary": "An environment variable handling issue in PostgreSQL extension loading allows an authenticated database user with CREATE privileges to execute arbitrary code as the database service account.",
            "cvss_score": 8.8,
            "epss_score": 0.5420,
            "is_kev": False,
            "published": "2026-12-11",
            "kev_added": None,
            "affected": [
                {"vendor": "PostgreSQL", "product": "PostgreSQL Server", "versions": "14 < 14.15, 15 < 15.10, 16 < 16.6, 17 < 17.2"}
            ],
            "tags": ["high-epss", "CWE-427", "database", "rce"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-22670",
                    "https://www.postgresql.org/support/security/"
                ],
                "pocs": [
                    "https://github.com/search?q=CVE-2026-22670+poc"
                ],
                "writeups": []
            }
        },
        {
            "cve_id": "CVE-2026-21104",
            "title": "Progress MOVEit Transfer SQL Injection in SFTP Gateway API",
            "summary": "A SQL injection vulnerability in the REST API endpoint of MOVEit Transfer could allow an unauthenticated attacker to gain unauthorized access to the MOVEit Transfer database.",
            "cvss_score": 8.2,
            "epss_score": 0.6315,
            "is_kev": False,
            "published": "2026-11-28",
            "kev_added": None,
            "affected": [
                {"vendor": "Progress", "product": "MOVEit Transfer", "versions": "2024.0 < 2024.0.4, 2024.1 < 2024.1.2"}
            ],
            "tags": ["high-epss", "CWE-89", "sqli", "mft"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-21104"
                ],
                "pocs": [],
                "writeups": [
                    "https://www.huntress.com/blog/moveit-api-hardening"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-19220",
            "title": "Juniper Junos OS J-Web Missing Authentication for Critical Function",
            "summary": "A missing authentication check on a J-Web diagnostic RPC endpoint in Juniper Networks Junos OS on SRX Series firewalls allows unauthenticated remote file upload.",
            "cvss_score": 8.4,
            "epss_score": 0.7140,
            "is_kev": True,
            "published": "2026-11-08",
            "kev_added": "2026-11-15",
            "affected": [
                {"vendor": "Juniper Networks", "product": "Junos OS (SRX Series)", "versions": "22.4 < 22.4R3-S4, 23.4 < 23.4R2-S2"}
            ],
            "tags": ["cisa-kev", "high-epss", "CWE-306", "edge-device"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-19220",
                    "https://supportportal.juniper.net/s/article/JSA88120"
                ],
                "pocs": [
                    "https://github.com/projectdiscovery/nuclei-templates"
                ],
                "writeups": []
            }
        },
        {
            "cve_id": "CVE-2026-22318",
            "title": "GitLab CE/EE Pipeline Trigger SSRF & Token Leakage",
            "summary": "A server-side request forgery vulnerability in GitLab CI/CD webhook validation allows an authenticated user to reach internal metadata endpoints and exfiltrate runner registration tokens.",
            "cvss_score": 7.7,
            "epss_score": 0.5180,
            "is_kev": False,
            "published": "2026-12-13",
            "kev_added": None,
            "affected": [
                {"vendor": "GitLab", "product": "GitLab CE/EE", "versions": "17.4 < 17.4.5, 17.5 < 17.5.3, 17.6 < 17.6.1"}
            ],
            "tags": ["high-epss", "CWE-918", "ssrf", "ci-cd"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-22318",
                    "https://about.gitlab.com/releases/categories/releases/"
                ],
                "pocs": [],
                "writeups": []
            }
        },
        {
            "cve_id": "CVE-2026-18904",
            "title": "Linux Kernel io_uring Use-After-Free Local Privilege Escalation",
            "summary": "A race condition in the Linux kernel io_uring fixed-buffer registration path results in a use-after-free condition that an unprivileged local user can exploit for root privilege escalation.",
            "cvss_score": 7.8,
            "epss_score": 0.3450,
            "is_kev": True,
            "published": "2026-10-22",
            "kev_added": "2026-11-10",
            "affected": [
                {"vendor": "Linux", "product": "Linux Kernel", "versions": "6.1 < 6.1.119, 6.6 < 6.6.63, 6.11 < 6.11.10"}
            ],
            "tags": ["cisa-kev", "CWE-416", "lpe", "linux-kernel"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-18904",
                    "https://ubuntu.com/security/notices"
                ],
                "pocs": [
                    "https://github.com/google/security-research"
                ],
                "writeups": [
                    "https://googleprojectzero.blogspot.com/"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-22790",
            "title": "Kubernetes ingress-nginx Annotation Injection Leading to Secret Disclosure",
            "summary": "Insufficient sanitization of Ingress annotation fields in ingress-nginx allows an attacker with permissions to create Ingress objects to inject arbitrary NGINX directives and read cluster service account tokens.",
            "cvss_score": 8.1,
            "epss_score": 0.5890,
            "is_kev": False,
            "published": "2026-12-15",
            "kev_added": None,
            "affected": [
                {"vendor": "Kubernetes", "product": "ingress-nginx", "versions": "< 1.11.4, 1.12.0 < 1.12.1"}
            ],
            "tags": ["high-epss", "CWE-74", "kubernetes", "cloud-native"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-22790",
                    "https://github.com/kubernetes/ingress-nginx/security/advisories"
                ],
                "pocs": [],
                "writeups": [
                    "https://www.wiz.io/blog/ingress-nginx-hunting-guide"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-21552",
            "title": "OpenSSH sshd Signal Handler Race Condition in Pre-Auth Timeout",
            "summary": "A signal handler race condition in OpenSSH server (sshd) during LoginGraceTime expiration can cause memory corruption under specific glibc configurations.",
            "cvss_score": 8.1,
            "epss_score": 0.2840,
            "is_kev": False,
            "published": "2026-11-30",
            "kev_added": None,
            "affected": [
                {"vendor": "OpenBSD", "product": "OpenSSH", "versions": "9.8 < 9.9p2"}
            ],
            "tags": ["CWE-362", "ssh", "memory-corruption"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-21552",
                    "https://www.openssh.com/security.html"
                ],
                "pocs": [],
                "writeups": [
                    "https://blog.qualys.com/vulnerabilities-threat-research"
                ]
            }
        },
        {
            "cve_id": "CVE-2026-20991",
            "title": "Grafana Alerting Template Injection Arbitrary File Read",
            "summary": "Improper template sandboxing in Grafana Alerting allows users with Editor role to read files accessible to the Grafana server process.",
            "cvss_score": 6.5,
            "epss_score": 0.1920,
            "is_kev": False,
            "published": "2026-11-24",
            "kev_added": None,
            "affected": [
                {"vendor": "Grafana Labs", "product": "Grafana", "versions": "10.4 < 10.4.12, 11.2 < 11.2.4"}
            ],
            "tags": ["CWE-1336", "observability"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-20991",
                    "https://grafana.com/security/security-advisories/"
                ],
                "pocs": [],
                "writeups": []
            }
        },
        {
            "cve_id": "CVE-2026-22112",
            "title": "HashiCorp Vault OIDC Auth Role Claim Confusion",
            "summary": "A subtle claim-matching discrepancy in HashiCorp Vault's OIDC authentication backend could allow an authenticated identity with a matching prefix claim to assume unintended roles.",
            "cvss_score": 6.3,
            "epss_score": 0.0840,
            "is_kev": False,
            "published": "2026-12-02",
            "kev_added": None,
            "affected": [
                {"vendor": "HashiCorp", "product": "Vault", "versions": "1.16 < 1.16.12, 1.17 < 1.17.8"}
            ],
            "tags": ["CWE-287", "iam", "oidc"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-22112"
                ],
                "pocs": [],
                "writeups": []
            }
        },
        {
            "cve_id": "CVE-2026-19601",
            "title": "curl HTTP/3 Alt-Svc Header Denial of Service",
            "summary": "When parsing malformed Alt-Svc headers over HTTP/3, libcurl may enter an excessive allocation loop resulting in client-side resource exhaustion.",
            "cvss_score": 3.7,
            "epss_score": 0.0215,
            "is_kev": False,
            "published": "2026-11-16",
            "kev_added": None,
            "affected": [
                {"vendor": "haxx", "product": "curl / libcurl", "versions": "8.8.0 - 8.10.1"}
            ],
            "tags": ["CWE-400", "dos"],
            "references": {
                "advisories": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-19601",
                    "https://curl.se/docs/security.html"
                ],
                "pocs": [],
                "writeups": []
            }
        }
    ]

    records: List[Dict[str, Any]] = []
    for item in raw_samples:
        tier = compute_priority_tier(
            bool(item["is_kev"]),
            item["epss_score"],
            item["cvss_score"],
        )
        records.append(
            {
                "cve_id": item["cve_id"],
                "title": item["title"],
                "summary": item["summary"],
                "severity": {
                    "cvss_score": item["cvss_score"],
                    "epss_score": item["epss_score"],
                    "is_kev": bool(item["is_kev"]),
                    "priority_tier": tier,
                },
                "dates": {
                    "published": item["published"],
                    "kev_added": item["kev_added"],
                    "last_updated": now_iso,
                },
                "affected": item["affected"],
                "tags": item["tags"],
                "attributions": item.get("attributions", []),
                "articles": item.get("articles", []),
                "references": item["references"],
            }
        )

    return sort_vulnerabilities(records), ["Sample Dataset (CISA KEV + EPSS + NVD schema)"]


def write_outputs(
    records: List[Dict[str, Any]],
    sources: List[str],
    output_dir: Path,
    clean: bool = False,
) -> None:
    by_cve_dir = output_dir / "by-cve"
    output_dir.mkdir(parents=True, exist_ok=True)
    by_cve_dir.mkdir(parents=True, exist_ok=True)

    if clean:
        for stale in by_cve_dir.glob("CVE-*.json"):
            stale.unlink(missing_ok=True)

    latest_path = output_dir / "vulns-latest.json"
    kev_path = output_dir / "kev.json"

    # Skip rewriting aggregate feeds when vulnerability data is unchanged (prevents empty git churn)
    if not clean and latest_path.exists() and kev_path.exists():
        try:
            existing_latest = json.loads(latest_path.read_text(encoding="utf-8"))
            existing_vulns = existing_latest.get("vulnerabilities", [])
            if (
                existing_latest.get("sources") == sources
                and len(existing_vulns) == len(records)
                and [content_without_timestamp(v) for v in existing_vulns]
                == [content_without_timestamp(v) for v in records]
            ):
                print(
                    f"No vulnerability data changes detected ({len(records)} CVEs); "
                    "leaving existing JSON feeds untouched.",
                    file=sys.stderr,
                )
                return
        except (OSError, json.JSONDecodeError):
            pass

    generated_at = utc_now_iso()
    kev_records = [r for r in records if r.get("severity", {}).get("is_kev")]

    latest_payload = {
        "generated_at": generated_at,
        "count": len(records),
        "sources": sources,
        "vulnerabilities": records,
    }
    kev_payload = {
        "generated_at": generated_at,
        "count": len(kev_records),
        "sources": sources,
        "vulnerabilities": kev_records,
    }

    latest_path.write_text(
        json.dumps(latest_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    kev_path.write_text(
        json.dumps(kev_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    written_individual = 0
    for rec in records:
        cve_id = rec["cve_id"]
        target = by_cve_dir / f"{cve_id}.json"
        serialized = json.dumps(rec, indent=2, ensure_ascii=False) + "\n"
        if not clean and target.exists():
            try:
                if target.read_text(encoding="utf-8") == serialized:
                    continue
            except OSError:
                pass
        target.write_text(serialized, encoding="utf-8")
        written_individual += 1

    print(
        f"Wrote {len(records)} total CVEs ({len(kev_records)} KEV, "
        f"{written_individual} individual files updated) to {output_dir}",
        file=sys.stderr,
    )


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fetch and normalize vulnerability intelligence into static JSON feeds."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "public" / "data",
        help="Destination directory for JSON outputs (default: public/data)",
    )
    parser.add_argument(
        "--kev-limit",
        type=int,
        default=250,
        help="Maximum recent CISA KEV entries to include (0 = all, default: 250)",
    )
    parser.add_argument(
        "--epss-limit",
        type=int,
        default=75,
        help="Maximum additional high-EPSS (>=0.5) CVEs to include (default: 75)",
    )
    parser.add_argument(
        "--nvd-limit",
        type=int,
        default=60,
        help="Maximum CVEs to enrich via NVD API per run when NVD_API_KEY is set (default: 60)",
    )
    parser.add_argument(
        "--rss-limit",
        type=int,
        default=50,
        help="Maximum additional recent CVEs discovered from security research RSS feeds (0 = disable, default: 50)",
    )
    parser.add_argument(
        "--rss-days",
        type=int,
        default=30,
        help="Maximum article age in days for RSS CVE discovery (default: 30)",
    )
    parser.add_argument(
        "--watchlist",
        type=Path,
        default=Path(__file__).resolve().parent / "watchlist.json",
        help="Path to manual CVE watchlist JSON (default: scripts/watchlist.json)",
    )
    parser.add_argument(
        "--sample",
        action="store_true",
        help="Generate realistic sample data without making network requests.",
    )
    parser.add_argument(
        "--fallback-sample",
        action="store_true",
        help="Fall back to realistic sample data if live feeds are unreachable.",
    )
    parser.add_argument(
        "--skip-mitre",
        action="store_true",
        help="Skip downloading the 55MB MITRE ATT&CK STIX bundle (preserves cached MITRE attributions).",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove existing by-cve JSON files before writing.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.sample:
        records, sources = build_sample_records()
        write_outputs(records, sources, args.output_dir, clean=True)
        return 0

    try:
        records, sources = build_live_records(
            kev_limit=args.kev_limit,
            epss_limit=args.epss_limit,
            nvd_limit=args.nvd_limit,
            output_dir=args.output_dir,
            skip_mitre=args.skip_mitre,
            rss_limit=args.rss_limit,
            rss_days=args.rss_days,
            watchlist_path=args.watchlist,
        )
    except Exception as exc:
        if args.fallback_sample:
            print(
                f"Live fetch failed ({exc}); generating realistic offline sample dataset...",
                file=sys.stderr,
            )
            records, sources = build_sample_records()
            write_outputs(records, sources, args.output_dir, clean=True)
            return 0
        print(f"Error fetching vulnerability feeds: {exc}", file=sys.stderr)
        return 1

    write_outputs(records, sources, args.output_dir, clean=args.clean)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

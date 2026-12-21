# CVEPulse — Static Vulnerability Intelligence

A static-first vulnerability intelligence feed built to deploy on **Cloudflare Pages** via GitHub with no backend server and no database. A scheduled GitHub Actions workflow aggregates **CISA KEV**, **FIRST.org EPSS**, and optional **NVD API 2.0** enrichment into static JSON files served directly to a Vite + React + Tailwind CSS security analyst interface.

## Architecture

- **Data Pipeline (`scripts/fetch_vulns.py`)**: Pulls CISA KEV, FIRST.org EPSS, MITRE ATT&CK STIX, MISP Galaxy, and curated security research RSS feeds (Unit 42, watchTowr Labs, Google TI / Mandiant, Cisco Talos, Rapid7, CISA Advisories, The Hacker News), plus optional NVD enrichment (`NVD_API_KEY`) and manual actor overrides (`scripts/custom_attributions.json`). Writes:
  - `public/data/vulns-latest.json` — full feed sorted by priority and recency
  - `public/data/kev.json` — CISA KEV subset
  - `public/data/by-cve/{CVE-ID}.json` — individual CVE records
- **Frontend (`src/`)**: Dark-mode security analyst UI that fetches `/data/vulns-latest.json` directly in the browser with summary metrics, search (`/` shortcut), filter chips (`KEV only`, `Critical`, `High`, `EPSS >= 0.5`), sortable table, slide-over detail drawer, and subtle JSON / threat-hunting prompt export actions.
- **Automation (`.github/workflows/update-vulns.yml`)**: Runs every 2 hours (`17 */2 * * *`, plus manual `workflow_dispatch`) to refresh `public/data/` with content-aware diffing (only commits when data actually changes; refreshes the 55 MB MITRE ATT&CK STIX bundle once daily at UTC midnight while preserving cached attributions), triggering automatic Cloudflare Pages redeploys.

## Local Development

### 1. Run the Data Fetcher

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r scripts/requirements.txt

# Live fetch (CISA KEV + FIRST EPSS)
python3 scripts/fetch_vulns.py

# Optional: include NVD API 2.0 enrichment (CVSS, CPEs, full descriptions)
NVD_API_KEY="your-nvd-api-key" python3 scripts/fetch_vulns.py

# Offline / local testing with realistic sample data
python3 scripts/fetch_vulns.py --sample
```

### 2. Start the Vite Dev Server

```bash
npm install
npm run dev
```

Build and preview the production bundle locally:

```bash
npm run build
npm run preview
```

## Deploying to Cloudflare Pages

1. Push this repository to GitHub.
2. In the **Cloudflare Dashboard**, go to **Workers & Pages → Create → Pages → Connect to Git** and select your repository.
3. Configure the build settings:
   - **Framework preset**: `Vite`
   - **Build command**: `npm run build`
   - **Build output directory**: `dist`
4. *(Optional)* In your GitHub repository settings (**Settings → Secrets and variables → Actions**), add `NVD_API_KEY` to enable NVD API enrichment during scheduled refreshes.
5. Enable GitHub Actions write permissions if needed (**Settings → Actions → General → Workflow permissions → Read and write permissions**).
6. In Cloudflare Dashboard (**Workers & Pages → cvepulse → Settings → Builds → Deploy hooks**), create a Deploy Hook for branch `main` and save its URL as a GitHub Actions secret named `CF_DEPLOY_HOOK_URL`. Because GitHub Actions pushes using `GITHUB_TOKEN` do not trigger Cloudflare Pages automatically, the workflow calls this hook whenever new data is committed.

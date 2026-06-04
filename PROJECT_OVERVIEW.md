# CloudXpose — Project Overview

**CloudXpose** is an automated cloud security reconnaissance tool designed to discover exposed AWS S3 buckets and other misconfigured cloud storage assets belonging to a target organization. It combines OSINT techniques, active DNS enumeration, and AI-powered risk analysis into a single end-to-end pipeline.

---

## Main Features

### Intelligent Recon (7-Stage Pipeline)
The core of the system. Given a target domain (e.g. `company.com`), the pipeline automatically discovers, enumerates, and risk-scores cloud storage assets using a chain of 7 specialized stages. Supports three scan profiles:
- **Full Scan** — all 7 stages, including live S3 probing and AI risk analysis
- **Passive Recon** — stages 1–3 only (DNS and subdomain discovery, no probing)
- **Dry-Run** — stages 1–5 (generates bucket candidates but skips live probing)

### Direct Bucket Probe
Users can bypass the full pipeline and directly probe a list of known bucket names. Results include HTTP status, sensitivity analysis, and a Gemini-generated management summary.

### Live Terminal Feed
During a scan, the frontend opens a WebSocket connection to the backend and streams real-time progress logs and live bucket hits as they are discovered — no page refresh required.

### Security Operations Dashboard
Stores all scan results in MongoDB and provides a full historical view with:
- Aggregated stat cards (targets, exposed buckets, critical findings, sensitive data, average risk score)
- Exposure trend chart over time per domain
- World map showing AWS regions where exposed buckets were found
- Scan history with full drill-down (per-bucket details, sampled files, MITRE ATT&CK tags, GreyNoise IP intel)
- High-risk findings table and per-target rollup

### DLP & MITRE ATT&CK Tagging
Sampled file contents from exposed buckets are scanned by a regex-based DLP engine. Each match is tagged with a MITRE ATT&CK technique (e.g. T1552 — Unsecured Credentials) to provide security-context-aware findings.

### Evaluation Framework
A built-in scientific evaluation system that benchmarks CloudXpose against third-party tools (S3Scanner, CloudBrute), measures per-stage precision/recall, audits AI triage quality (Cohen's Kappa vs. human labels), and tests reliability via reproducibility runs and fault injection.

---

## The 7-Stage Pipeline

Each stage feeds its output into the next. All stages are fully async and concurrent.

### Stage 1 — Active DNS Enumeration + Chaos API
Probes a built-in wordlist of ~190 common subdomain prefixes (e.g. `api`, `dev`, `media`) against the target domain using public DNS resolvers. In parallel, queries the **ProjectDiscovery Chaos API** for pre-indexed subdomain intelligence.
A **wildcard DNS detection** pre-step (Union Algorithm) runs before Stage 1 to identify wildcard IP addresses, which are then used as a false-positive filter in all later stages.
**Output:** List of active subdomains.

### Stage 2 — Favicon Hashing → Shodan Origin Discovery
Fetches the target's `favicon.ico`, computes its **MMH3 hash**, and searches **Shodan** for any server on the internet hosting the same favicon. This technique identifies candidate "origin IP" addresses — the real backend servers sitting behind Cloudflare or other CDNs.
**Output:** Candidate origin IPs for WAF bypass probing in Stage 6.

### Stage 3 — Passive DNS + Permutation Engine
Queries **crt.sh** (SSL certificate transparency logs) and the **Wayback Machine CDX API** for historically recorded subdomains. Merges these with Stage 1 results. Then runs a **permutation engine** that generates up to 2,000 subdomain mutations (e.g. `dev-api.example.com`, `staging.api.example.com`) and DNS-resolves them to find newly live hosts.
**Output:** Merged, deduplicated list of all known subdomains. *(Early exit here for Passive profile.)*

### Stage 4 — Deterministic Fuzzing + JS Scraping
Two sub-phases run in parallel:
1. **JS Scraping** — visits live subdomains, fetches JavaScript and config files, and extracts S3 bucket URLs embedded in the code.
2. **Deterministic Fuzzing** — combines the target's base keyword with cloud/env wordlists (`backup`, `assets`, `prod`, `staging`, AWS region names, etc.) to generate up to 250 candidate S3 bucket names without any AI call.

**Output:** Final list of bucket name candidates to probe. *(Early exit here for Dry-Run profile.)*

### Stage 5 — DNS Resolution + CNAME Hunting
Bulk-resolves all subdomains and candidate hostnames (up to 80 DNS queries/second, rate-limited). For each resolved host:
- Checks if its IPs match the wildcard set → discards false positives
- Checks if its **CNAME record** points to an S3 endpoint (e.g. `bucket.s3.amazonaws.com`) → extracts the bucket name directly from the CNAME

**Output:** Live hosts confirmed by DNS, plus CNAME-derived bucket names. *(Early exit here for Dry-Run profile.)*

### Stage 6 — S3 Bucket Probing + SNI Spoofing
Sends concurrent HTTP requests directly to `https://<bucket>.s3.amazonaws.com` for every candidate. Results are classified as:
- **EXPOSED** (HTTP 200) — bucket is publicly listable or readable
- **ACCESS DENIED** (HTTP 403) — bucket exists but is private
- **NOT FOUND** (HTTP 404 / NXDOMAIN) — bucket does not exist

Every EXPOSED or ACCESS_DENIED result is sent to the frontend as a real-time WebSocket `hit` event.

A sub-phase uses **SNI spoofing**: connects directly to the origin IPs found in Stage 2, injecting the target domain into the HTTP `Host` header to bypass Cloudflare and reach the real backend.

**Output:** Exposed and access-denied buckets with HTTP status and discovery source (CNAME / JS-Scraping / Fuzzing).

### Stage 7 — Hybrid Risk Analysis (Static + GenAI)
For every publicly exposed bucket (HTTP 200 with a file listing), runs a two-part analysis:

1. **Static Triage (Part A)** — scans all object filenames against a sensitive pattern list (`.env`, `.pem`, `id_rsa`, `.sql`, `.bak`, `credentials`, `password`, `config.json`, etc.). Zero AI cost.
2. **Gemini AI Analysis (Part B)** — *only if sensitive files are found*, sends the file list to **Google Gemini** (gemini-2.5-flash) for a contextual risk assessment. Returns: risk level (LOW/MEDIUM/HIGH/CRITICAL), risk score (1–10), plain-language summary, and remediation steps.

After all buckets are analyzed, Gemini also generates a full **executive summary report** in Markdown format covering the entire scan.

**Output:** Per-bucket risk analysis + executive summary saved to MongoDB and returned to the frontend.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React 18, TypeScript, Vite, React Router, Tailwind CSS, Recharts, react-simple-maps |
| **Backend** | Python 3.11, FastAPI, Uvicorn, Pydantic v2, aiohttp, httpx, aiodns |
| **AI / LLM** | Google Gemini 2.5 Flash (primary), Gemini 1.5 Flash (fallback) |
| **Database** | MongoDB with Motor async driver |
| **DLP** | Custom regex engine mapped to MITRE ATT&CK techniques |
| **External APIs** | Shodan, Chaos (ProjectDiscovery), crt.sh, Wayback Machine, AWS S3 |
| **Communication** | REST (HTTP/JSON) + WebSocket (real-time scan streaming) |

---

*Created by Bar Alon & Matan Michaeli*

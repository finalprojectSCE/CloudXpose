# Project Components — Explanation Document

This document explains every meaningful Python file under [backend/src](backend/src/) and [backend/evaluation](backend/evaluation/). The system is a **7-stage S3 cloud-asset reconnaissance pipeline** with a hybrid OSINT + GenAI architecture, served by a FastAPI backend, and shipped with a full evaluation framework that includes ground-truth provisioning, baseline benchmarking, AI-triage validation, and reliability testing.

---

## Files Found

### backend/src
- [backend/src/main.py](backend/src/main.py)
- [backend/src/config.py](backend/src/config.py)
- [backend/src/database.py](backend/src/database.py)
- [backend/src/validation.py](backend/src/validation.py)
- [backend/src/recon/__init__.py](backend/src/recon/__init__.py)
- [backend/src/recon/dns_resolver.py](backend/src/recon/dns_resolver.py)
- [backend/src/recon/dns_config.py](backend/src/recon/dns_config.py)
- [backend/src/recon/target_scope.py](backend/src/recon/target_scope.py)
- [backend/src/recon/permutation_engine.py](backend/src/recon/permutation_engine.py)
- [backend/src/recon/chaos_client.py](backend/src/recon/chaos_client.py)
- [backend/src/recon/favicon_hasher.py](backend/src/recon/favicon_hasher.py)
- [backend/src/recon/greynoise.py](backend/src/recon/greynoise.py)
- [backend/src/recon/js_scraper.py](backend/src/recon/js_scraper.py)
- [backend/src/recon/candidate_generator.py](backend/src/recon/candidate_generator.py)
- [backend/src/recon/recon_pipeline.py](backend/src/recon/recon_pipeline.py)
- [backend/src/scan/__init__.py](backend/src/scan/__init__.py)
- [backend/src/scan/crt_scanner.py](backend/src/scan/crt_scanner.py)
- [backend/src/scan/bucket_prober.py](backend/src/scan/bucket_prober.py)
- [backend/src/ai/__init__.py](backend/src/ai/__init__.py)
- [backend/src/ai/gemini_service.py](backend/src/ai/gemini_service.py)
- [backend/src/ai/hybrid_risk_analyzer.py](backend/src/ai/hybrid_risk_analyzer.py)
- [backend/src/ai/final_reporter.py](backend/src/ai/final_reporter.py)
- [backend/src/dlp/__init__.py](backend/src/dlp/__init__.py)
- [backend/src/dlp/sensitivity_analyzer.py](backend/src/dlp/sensitivity_analyzer.py)
- [backend/src/routers/__init__.py](backend/src/routers/__init__.py)
- [backend/src/routers/dns.py](backend/src/routers/dns.py)
- [backend/src/routers/pipeline.py](backend/src/routers/pipeline.py)
- [backend/src/routers/scanning.py](backend/src/routers/scanning.py)
- [backend/src/routers/analytics.py](backend/src/routers/analytics.py)
- [backend/src/routers/evaluation.py](backend/src/routers/evaluation.py)
- [backend/src/routers/genai.py](backend/src/routers/genai.py)

### backend/evaluation
- [backend/evaluation/__init__.py](backend/evaluation/__init__.py)
- [backend/evaluation/run.py](backend/evaluation/run.py)
- [backend/evaluation/populate_all.py](backend/evaluation/populate_all.py)
- [backend/evaluation/ground_truth/__init__.py](backend/evaluation/ground_truth/__init__.py)
- [backend/evaluation/ground_truth/models.py](backend/evaluation/ground_truth/models.py)
- [backend/evaluation/ground_truth/register.py](backend/evaluation/ground_truth/register.py)
- [backend/evaluation/ground_truth/teardown.py](backend/evaluation/ground_truth/teardown.py)
- [backend/evaluation/ground_truth/seed_disclosed.py](backend/evaluation/ground_truth/seed_disclosed.py)
- [backend/evaluation/ground_truth/seed_dangerous_files.py](backend/evaluation/ground_truth/seed_dangerous_files.py)
- [backend/evaluation/ground_truth/diagnose_dangerous.py](backend/evaluation/ground_truth/diagnose_dangerous.py)
- [backend/evaluation/metrics/__init__.py](backend/evaluation/metrics/__init__.py)
- [backend/evaluation/metrics/classification.py](backend/evaluation/metrics/classification.py)
- [backend/evaluation/metrics/agreement.py](backend/evaluation/metrics/agreement.py)
- [backend/evaluation/baselines/__init__.py](backend/evaluation/baselines/__init__.py)
- [backend/evaluation/baselines/base.py](backend/evaluation/baselines/base.py)
- [backend/evaluation/baselines/_shell.py](backend/evaluation/baselines/_shell.py)
- [backend/evaluation/baselines/ours.py](backend/evaluation/baselines/ours.py)
- [backend/evaluation/baselines/s3scanner.py](backend/evaluation/baselines/s3scanner.py)
- [backend/evaluation/baselines/cloudbrute.py](backend/evaluation/baselines/cloudbrute.py)
- [backend/evaluation/baselines/runner.py](backend/evaluation/baselines/runner.py)
- [backend/evaluation/baselines/report.py](backend/evaluation/baselines/report.py)
- [backend/evaluation/per_stage/__init__.py](backend/evaluation/per_stage/__init__.py)
- [backend/evaluation/per_stage/metrics.py](backend/evaluation/per_stage/metrics.py)
- [backend/evaluation/per_stage/collector.py](backend/evaluation/per_stage/collector.py)
- [backend/evaluation/per_stage/integration.py](backend/evaluation/per_stage/integration.py)
- [backend/evaluation/ai_validation/__init__.py](backend/evaluation/ai_validation/__init__.py)
- [backend/evaluation/ai_validation/token_audit.py](backend/evaluation/ai_validation/token_audit.py)
- [backend/evaluation/ai_validation/kappa.py](backend/evaluation/ai_validation/kappa.py)
- [backend/evaluation/reliability/__init__.py](backend/evaluation/reliability/__init__.py)
- [backend/evaluation/reliability/failure_injection.py](backend/evaluation/reliability/failure_injection.py)
- [backend/evaluation/reliability/reproducibility.py](backend/evaluation/reliability/reproducibility.py)
- [backend/evaluation/reliability/scores.py](backend/evaluation/reliability/scores.py)

---

# 1. Pipeline Stages (core scanning logic)

The 7-stage pipeline is orchestrated by [recon_pipeline.py](backend/src/recon/recon_pipeline.py). Each stage delegates to a focused module described below.

## Stage Orchestrator
**Path:** [backend/src/recon/recon_pipeline.py](backend/src/recon/recon_pipeline.py)
**Role in pipeline:** Master orchestrator for the full 7-stage S3 reconnaissance pipeline. Wires every stage together, accumulates structured per-stage results, propagates progress callbacks (used for SSE/WebSocket streaming), and produces the final structured report.
**Main logic:** `run_s3_recon_pipeline(domain, progress_cb, send_update, scan_profile)` runs sequentially: Stage 1 (Active DNS + Chaos), Stage 2 (Favicon → Shodan), Stage 3 (crt.sh + wayback + permutations), Stage 4 (deterministic fuzzing + JS scraping), Stage 5 (DNS resolution + CNAME hunting + wildcard intersection filter), Stage 6 (S3 bucket probing + SNI-spoofed origin probing), Stage 7 (Hybrid Risk Analysis). Defines the dataclasses `Stage1Result … Stage7Result`, `BucketExposure`, `ResolvedHost`, and `ReconPipelineResult`. Helper `generate_executive_summary()` calls Gemini for a Markdown executive report. Tracks `SILENT_FAILURES` counters that the reliability layer reads.
**Input:** Validated domain string and an optional `scan_profile` (`full`, `passive`, or `dryrun`); optional `progress_cb` / `send_update` callables for streaming updates.
**Output:** A `ReconPipelineResult` dataclass aggregating all 7 stages plus `execution_metrics`. The `to_json()` method emits a structured report consumed by routers and persisted to MongoDB.
**Connected to:** Receives input from [pipeline.py](backend/src/routers/pipeline.py); calls into every recon submodule (`dns_resolver`, `chaos_client`, `favicon_hasher`, `crt_scanner`, `permutation_engine`, `js_scraper`, `candidate_generator`, `bucket_prober`, `hybrid_risk_analyzer`); reads shared helpers from [dns_config.py](backend/src/recon/dns_config.py) and [target_scope.py](backend/src/recon/target_scope.py).

---

## Stage 1 — Active DNS Enumeration
**Path:** [backend/src/recon/dns_resolver.py](backend/src/recon/dns_resolver.py)
**Role in pipeline:** Stage 1 of the pipeline. Performs active subdomain enumeration by resolving a built-in wordlist against custom public DNS resolvers (8.8.8.8, 1.1.1.1, 9.9.9.9, etc.). DNS-only — no HTTP probing against the target's WAF.
**Main logic:** `DNSResolver.discover_subdomains_async(domain, wordlist)` builds candidate FQDNs from a default wordlist (~190 entries in `_default_wordlist()`), probes each with a concurrent `aiodns` resolver, retrieves both A and CNAME records, classifies cloud providers via `get_cloud_provider`, and returns `SubdomainRecord` objects. Synchronous `resolve_domain()` is a thin sync wrapper that calls `asyncio.run(...)`.
**Input:** Target domain string and an optional wordlist (defaults to the built-in 190-entry list).
**Output:** A list of `SubdomainRecord` (subdomain, provider, cname_target, ip_addresses).
**Connected to:** Called from `recon_pipeline.run_s3_recon_pipeline` Stage 1, the DNS reconnaissance router [dns.py](backend/src/routers/dns.py), and the evaluation entry point [populate_all.py](backend/evaluation/populate_all.py). Shares resolver/limiter primitives with [dns_config.py](backend/src/recon/dns_config.py).

---

## Stage 1 — Chaos API Passive Source
**Path:** [backend/src/recon/chaos_client.py](backend/src/recon/chaos_client.py)
**Role in pipeline:** Sub-source of Stage 1. Pulls passive subdomain data from the ProjectDiscovery Chaos API in parallel with the active DNS enumeration. Chaos returns higher-signal pre-filtered subdomains than raw certificate transparency feeds.
**Main logic:** `query_chaos_subdomains(domain, api_key, ...)` does an authenticated GET on `https://dns.projectdiscovery.io/dns/<domain>/subdomains` with exponential backoff for HTTP 429 / 5xx responses. Falls back gracefully (empty list) when the API key is missing or the request fails after retries.
**Input:** Target domain; optional `CHAOS_API_KEY` from settings.
**Output:** Sorted, de-duplicated FQDN list (one per subdomain).
**Connected to:** Called from Stage 1 inside [recon_pipeline.py](backend/src/recon/recon_pipeline.py) (in parallel with `DNSResolver`); reads `settings.chaos_api_key` from [config.py](backend/src/config.py).

---

## Stage 2 — Origin IP Discovery via Favicon Hashing
**Path:** [backend/src/recon/favicon_hasher.py](backend/src/recon/favicon_hasher.py)
**Role in pipeline:** Stage 2 of the pipeline. Discovers candidate "real" origin IPs that bypass the target's CDN/WAF (Cloudflare). Fetches the target's favicon, computes Shodan's MMH3 fingerprint of the base64-encoded body, and queries Shodan for any host serving the same favicon.
**Main logic:** `discover_origin_ips_via_favicon(domain, shodan_api_key)` chains `_fetch_favicon(domain)` → `_compute_favicon_mmh3(raw)` → `_query_shodan_favicon(hash, key)`. Returns a `FaviconOriginResult` with the hash, the favicon URL, candidate origin IPv4s (filtered to `is_global` via `_is_public_ipv4`), and Shodan match counts. Implements exponential backoff for 429/5xx Shodan responses.
**Input:** Target domain; optional `SHODAN_API_KEY` from settings.
**Output:** `FaviconOriginResult` with `favicon_hash`, `candidate_origin_ips`, and metadata.
**Connected to:** Called from Stage 2 of [recon_pipeline.py](backend/src/recon/recon_pipeline.py); origin IPs flow into Stage 6's SNI-spoof probing in [bucket_prober.py](backend/src/scan/bucket_prober.py).

---

## Stage 3 — Certificate Transparency Scanner
**Path:** [backend/src/scan/crt_scanner.py](backend/src/scan/crt_scanner.py)
**Role in pipeline:** Sub-source of Stage 3. Mines crt.sh CT logs for historical subdomains and (optionally) resolves their CNAMEs to detect cloud-provider hosting (AWS / Azure / GCP).
**Main logic:** `query_crtsh_subdomains(domain)` posts to `https://crt.sh/?q=%.<domain>&output=json`, normalises wildcard names, retries on 429/5xx with backoff, and returns sorted unique FQDNs. `resolve_cloud_cname()` and `resolve_cloud_cnames_bulk()` then map each subdomain's CNAME target to a cloud provider via `KNOWN_CLOUD_CNAME_INDICATORS`. `scan_ct_subdomains()` is the end-to-end convenience wrapper. Logs to `<project_root>/logs/crt_scanner.log`.
**Input:** Target domain string.
**Output:** A list of subdomain strings plus optional `CNAMEFinding` records and `CTScanResult` summary.
**Connected to:** Stage 3 of [recon_pipeline.py](backend/src/recon/recon_pipeline.py) calls `query_crtsh_subdomains`. Re-exported from [scan/__init__.py](backend/src/scan/__init__.py).

---

## Stage 3 — Permutation & Alterations Engine
**Path:** [backend/src/recon/permutation_engine.py](backend/src/recon/permutation_engine.py)
**Role in pipeline:** Sub-phase of Stage 3. Expands the merged subdomain set by prepending/appending common cloud/dev keywords (`dev`, `staging`, `api`, `s3`, `backup` …) with `-` and `.` separators, then DNS-resolves the new candidates.
**Main logic:** `generate_permutations(subdomains, target_domain, max_total)` generates up to `max_total` (default 2000) permuted FQDNs from `PERMUTATION_KEYWORDS × SEPARATORS`. `resolve_permutations()` resolves each candidate over `aiodns` with token-bucket rate limiting, returning the live ones (any host with an A record).
**Input:** A list of validated subdomains + the root target domain.
**Output:** A list of newly discovered live subdomains found via permutation.
**Connected to:** Called from Stage 3 of [recon_pipeline.py](backend/src/recon/recon_pipeline.py); shares concurrency primitives with [dns_config.py](backend/src/recon/dns_config.py).

---

## Stage 4 — JS Resource Scraping
**Path:** [backend/src/recon/js_scraper.py](backend/src/recon/js_scraper.py)
**Role in pipeline:** Stage 4 sub-phase. (a) Filters out wildcard/dead hosts using the wildcard IP intersection check, (b) discovers live subdomains over HTTP/S, and (c) scrapes JS / config / map / json / yaml / xml resources from those live hosts to extract S3 URLs and bucket names.
**Main logic:** `discover_live_subdomains(subdomains, wildcard_ips)` uses `aiohttp` with strict timeouts and bounded concurrency, skipping hosts whose A records intersect the wildcard IP set via `_host_resolves_to_wildcard`. `scrape_s3_urls_from_live_subdomains()` parses HTML for `<script src>` / `<link href>` and known resource extensions, fetches each one, and pulls out S3 URLs via `S3_URL_RE`. `extract_bucket_candidates_from_s3_urls()` lifts the bucket name from each URL and filters by target keyword/aliases.
**Input:** Merged subdomain list and the wildcard IP set from Stage 1's pre-stage detection.
**Output:** Live subdomains, extracted S3 URLs, and bucket-name candidates with strict domain-lineage filtering.
**Connected to:** Called from Stage 4 of [recon_pipeline.py](backend/src/recon/recon_pipeline.py) and from the DNS recon endpoint in [dns.py](backend/src/routers/dns.py).

---

## Stage 4 — Deterministic Candidate Generator
**Path:** [backend/src/recon/candidate_generator.py](backend/src/recon/candidate_generator.py)
**Role in pipeline:** Stage 4 sub-phase. Generates S3 bucket name candidates deterministically (no AI) by combining the target's base keyword with cloud/env wordlists and AWS naming patterns (`elasticbeanstalk-<region>-<org>`, `amplify-<org>-<env>`, etc.).
**Main logic:** `generate_deterministic_s3_candidates(domain, subdomains, discovered_bucket_hosts, max_items)` produces `<keyword>-<word>`, `<keyword>.<word>`, `<env>-<keyword>-<word>` permutations from `COMMON_S3_KEYWORDS`, `DEFAULT_ENVS`, and `DEFAULT_AWS_REGIONS`, plus appends JS-scraped buckets that contain the anchor token.
**Input:** Domain string, subdomains list, optional discovered bucket hosts.
**Output:** A capped, de-duplicated list of S3 bucket candidate names.
**Connected to:** Called from Stage 4 of [recon_pipeline.py](backend/src/recon/recon_pipeline.py); also exposed via the `/genai/buckets` endpoint in [genai.py](backend/src/routers/genai.py).

---

## Stage 6 — S3 Bucket Prober & Origin IP Probing
**Path:** [backend/src/scan/bucket_prober.py](backend/src/scan/bucket_prober.py)
**Role in pipeline:** Stage 6 of the pipeline. Probes every candidate bucket against AWS S3 with strict timeouts and bounded concurrency. Performs a DNS pre-filter, an HTTP HEAD → Range-GET reachability check, and on success either parses `ListBucketResult` XML to enumerate keys or falls back to direct reads of `COMMON_OBJECT_KEYS`. Also implements **SNI spoofing** to test candidate origin IPs from Stage 2 with `Host: <target>` injected.
**Main logic:** `probe_buckets_async(bucket_names)` runs `is_s3_bucket_hostname_resolvable` per bucket via aiodns over IPv4 (avoids Windows IPv6 `getaddrinfo` NXDOMAIN bugs), then dispatches `_probe_one_bucket()` against the live ones. `_head_or_ranged_get()` handles 403/404 fallback and DNS-NXDOMAIN classification. `_try_direct_object_reads()` walks `COMMON_OBJECT_KEYS` (`.env`, `config.json`, `secrets.json`, …) when listing is denied. `_fetch_one_key()` downloads and gzip-decompresses readable objects (≤ 1 MB cap). `probe_origin_ips()` connects to raw IPs with the target's domain in the `Host` header (SNI spoof) using a permissive SSL context to bypass CDN/WAF edge.
**Input:** A list of bucket-name candidates (Stage 6) and a list of candidate origin IPs (Stage 2).
**Output:** `BucketProbeResult` records with `exposed`, `http_status`, `aws_region`, `object_keys`, and `sampled_files`; `OriginProbeResult` records with reachability and Cloudflare detection.
**Connected to:** Called from Stage 6 of [recon_pipeline.py](backend/src/recon/recon_pipeline.py), the `/scan/probe-buckets` endpoint in [scanning.py](backend/src/routers/scanning.py), and the [`OursAdapter`](backend/evaluation/baselines/ours.py) baseline; also exercised by [populate_all.py](backend/evaluation/populate_all.py).

---

## Stage 7 — Hybrid Risk Analyzer (Static + GenAI)
**Path:** [backend/src/ai/hybrid_risk_analyzer.py](backend/src/ai/hybrid_risk_analyzer.py)
**Role in pipeline:** Stage 7 of the pipeline. For every EXPOSED bucket that returned a key listing, runs (Part A) zero-cost static triage against `SENSITIVE_PATTERNS` and only when sensitive files are found does it (Part B) ask Google Gemini for a contextualised risk level + remediation plan. This is the static pre-filter that the AI-validation framework audits.
**Main logic:** `analyze_bucket_risk(bucket_name, object_keys)` runs `_static_triage()` first; if the hit list is empty it returns a default LOW result. Otherwise `_call_gemini()` issues a JSON-only prompt and walks the configured Gemini model chain (with `_parse_gemini_json` to strip code fences). Result is a `BucketRiskAnalysis` with `risk_level`, `risk_score`, `summary`, `remediation`, and `analysis_source`.
**Input:** Bucket name and the list of object keys discovered by Stage 6.
**Output:** `BucketRiskAnalysis` dataclass.
**Connected to:** Called by Stage 7 of [recon_pipeline.py](backend/src/recon/recon_pipeline.py); reads model chain from [config.py](backend/src/config.py); audited by [ai_validation/token_audit.py](backend/evaluation/ai_validation/token_audit.py).

---

## DLP Sensitivity Analyzer
**Path:** [backend/src/dlp/sensitivity_analyzer.py](backend/src/dlp/sensitivity_analyzer.py)
**Role in pipeline:** Data-Loss-Prevention layer used by the `/scan/probe-buckets` endpoint. Runs MITRE ATT&CK-tagged regex rules over sampled file contents to detect leaked credentials, API keys, PEM private keys, DB connection strings, and PII. Optionally cascades to Gemini if no regex hits.
**Main logic:** `DLP_RULES` is a dict of `PatternRule` objects (regex + MITRE tactic / technique). `analyze_sensitivity(combined_text, use_genai, file_samples)` runs every regex and produces a `SensitivityResult` with matched categories and structured `MitreTag` records. `_classify_with_genai()` is an optional fallback. All MITRE IDs are logged with secrets redacted.
**Input:** Combined text from sampled files; optional list of `(key, size)` pairs for logging context.
**Output:** `SensitivityResult` with `has_sensitive_data`, `sensitivity_reason`, `matched_categories`, and `mitre_tags`.
**Connected to:** Called from the `/scan/probe-buckets` endpoint in [scanning.py](backend/src/routers/scanning.py); also referenced indirectly by [evaluation.py](backend/src/routers/evaluation.py) for dangerous-file matching heuristics.

---

# 2. Utilities and Helpers (shared tools used across stages)

## DNS Configuration & Wildcard Detection
**Path:** [backend/src/recon/dns_config.py](backend/src/recon/dns_config.py)
**Role in pipeline:** Cross-stage DNS toolkit. Provides custom public-DNS resolver creation, retry-with-backoff query helper, async token-bucket rate limiter, and the **Union Algorithm** wildcard-IP detector that defeats Cloudflare-style Round-Robin DNS rotation.
**Main logic:** `create_aiodns_resolver()` builds an `aiodns.DNSResolver` over shuffled public nameservers. `resolve_with_retry()` retries DNS queries with exponential backoff. `RateLimiter` is a token-bucket semaphore for queries-per-second. `detect_wildcard_ips(domain, probe_count)` resolves 5–10 high-entropy random subdomains and unions all returned IPs into a `WildcardDnsProfile`. `is_wildcard_hit(resolved_ips, wildcard_ips)` returns True when any resolved IP belongs to the wildcard union — used downstream to discard false-positive hosts.
**Input:** Domain strings and probe counts.
**Output:** Resolver objects, query results, rate-limited gates, and `WildcardDnsProfile` (frozenset of IPs).
**Connected to:** Used by [dns_resolver.py](backend/src/recon/dns_resolver.py), [permutation_engine.py](backend/src/recon/permutation_engine.py), [js_scraper.py](backend/src/recon/js_scraper.py), [bucket_prober.py](backend/src/scan/bucket_prober.py), and [recon_pipeline.py](backend/src/recon/recon_pipeline.py).

---

## Target Scope & Keyword Extraction
**Path:** [backend/src/recon/target_scope.py](backend/src/recon/target_scope.py)
**Role in pipeline:** Lightweight URL/domain normalisation and organisation-keyword extraction used to anchor candidate generation and scope filtering.
**Main logic:** `normalize_target_host(target)` strips schemes / paths / ports. `extract_base_keyword(target)` extracts the org token (e.g. `google.co.il → google`) using a `COMMON_SECOND_LEVEL_SUFFIXES` set. `build_target_aliases(target)` generates token variants for fuzzy matching. `is_host_in_target_scope(host, target_domain)` enforces strict suffix-based scope.
**Input:** Raw target strings (URLs, FQDNs, hostnames).
**Output:** Normalised hostnames, keyword tokens, alias lists, and scope booleans.
**Connected to:** Called from [recon_pipeline.py](backend/src/recon/recon_pipeline.py), [candidate_generator.py](backend/src/recon/candidate_generator.py), and [js_scraper.py](backend/src/recon/js_scraper.py).

---

## GreyNoise Enrichment
**Path:** [backend/src/recon/greynoise.py](backend/src/recon/greynoise.py)
**Role in pipeline:** Helper used by the `/scan/probe-buckets` endpoint to enrich resolved bucket IPs with GreyNoise Community classifications (background-noise scanners). Falls back to a deterministic heuristic when no API key is configured.
**Main logic:** `enrich_with_greynoise(ip)` queries `https://api.greynoise.io/v3/community/<ip>` if an API key exists; otherwise returns a deterministic mock based on common scanner CIDR prefixes (`3.x`, `18.x`, `52.x`).
**Input:** A single IPv4 address.
**Output:** A `GreyNoiseResult` dataclass (noise flag, classification, source, details).
**Connected to:** Called from [scanning.py](backend/src/routers/scanning.py) per resolved bucket IP.

---

## Input Validation
**Path:** [backend/src/validation.py](backend/src/validation.py)
**Role in pipeline:** Single source of truth for accepting user-supplied target inputs. Defends against NoSQL operator injection (`{"$ne": null}`), shell metacharacters, and malformed FQDNs / bucket names. Used by every Pydantic request model and every WebSocket / SSE handler.
**Main logic:** `ensure_plain_str` + `ensure_identifier_str` reject non-strings and forbidden characters. `validate_fqdn(value)` enforces RFC 1035 label rules and strips schemes/paths/ports. `validate_bucket_name(value)` enforces AWS S3 naming rules (lowercase, length, no IP-like names). `validate_bucket_list()` validates lists with caps. `sanitize_mongo_filter(raw)` rejects `$`-prefixed keys and dotted paths before any Mongo query.
**Input:** Untrusted user-supplied values from HTTP / WS / SSE.
**Output:** Normalised strings or `TargetValidationError`.
**Connected to:** Used by every router under [routers/](backend/src/routers/) and by `database.get_scan_results` for filter sanitisation.

---

## Database Layer
**Path:** [backend/src/database.py](backend/src/database.py)
**Role in pipeline:** Async MongoDB client wrapper around `motor.motor_asyncio.AsyncIOMotorClient`. Enforces a strict allow-list of writable collections so HTTP endpoints can never address arbitrary internal collections.
**Main logic:** `get_client()` lazily initialises the global `AsyncIOMotorClient`. `get_db()` returns the `cloud_security` DB. `_assert_collection(name)` enforces `_ALLOWED_COLLECTIONS` (`probe_scans`, `pipeline_scans`, `ground_truth_buckets`, `pipeline_stage_metrics`, `tool_benchmarks`, `ai_triage_audits`, `reliability_reports`, `evaluation_reports`). `save_scan_result()` and `get_scan_results()` are the only public read/write entry points; reads pass any caller-supplied filter through `sanitize_mongo_filter`.
**Input:** Collection names and document/filter dicts.
**Output:** Inserted IDs and document lists.
**Connected to:** Used by every router that persists or retrieves scan data, and by every `evaluation/*` script that touches Mongo.

---

# 3. Configuration and Constants

## Application Settings & Cloud Indicators
**Path:** [backend/src/config.py](backend/src/config.py)
**Role in pipeline:** Application-wide configuration loaded from `backend/.env` via `pydantic-settings`. Centralises API keys, performance knobs, server settings, CORS, and the Gemini model chain. Also exposes the `CLOUD_INDICATORS` map used to identify cloud providers from CNAME records.
**Main logic:** `Settings` (`pydantic-settings.BaseSettings`) defines `mongo_uri`, `gemini_api_key` / `google_api_key` / `chaos_api_key` / `shodan_api_key` / `greynoise_api_key`, `gemini_model` (comma-separated chain) and `gemini_audit_model`, plus performance / server / CORS settings with a custom validator for list/comma-separated `CORS_ORIGINS`. `get_gemini_key()`, `get_gemini_models()`, `get_gemini_client()` wrap key discovery and client construction. `get_cloud_provider(cname)` checks a CNAME against `CLOUD_INDICATORS` (AWS / Azure / GCP).
**Input:** Environment variables and the resolved `.env` file.
**Output:** A global `settings` instance and helper functions returning configured Gemini clients / cloud provider names.
**Connected to:** Imported almost everywhere — by [main.py](backend/src/main.py), every router, [recon_pipeline.py](backend/src/recon/recon_pipeline.py), [hybrid_risk_analyzer.py](backend/src/ai/hybrid_risk_analyzer.py), [chaos_client.py](backend/src/recon/chaos_client.py), [favicon_hasher.py](backend/src/recon/favicon_hasher.py), and various evaluation modules.

---

## Package `__init__` files
- [backend/src/recon/__init__.py](backend/src/recon/__init__.py) — package marker / docstring for the recon module.
- [backend/src/ai/__init__.py](backend/src/ai/__init__.py) — package marker for the AI helpers.
- [backend/src/dlp/__init__.py](backend/src/dlp/__init__.py) — re-exports `analyze_sensitivity` and `SensitivityResult` for convenience imports.
- [backend/src/scan/__init__.py](backend/src/scan/__init__.py) — re-exports public names from [bucket_prober.py](backend/src/scan/bucket_prober.py) and [crt_scanner.py](backend/src/scan/crt_scanner.py).
- [backend/src/routers/__init__.py](backend/src/routers/__init__.py) — empty package marker.

---

# 4. Entry Points and Orchestration

## FastAPI Application
**Path:** [backend/src/main.py](backend/src/main.py)
**Role in pipeline:** FastAPI application entry point. Registers every router, configures CORS, and exposes `/health` and `/` discovery endpoints.
**Main logic:** Creates the `FastAPI` app, mounts `CORSMiddleware` with `settings.cors_origins`, and `include_router`s `dns`, `pipeline`, `scanning`, `genai`, `analytics`, and `evaluation`. `startup_db()` warms the Mongo client. `run_server()` runs `uvicorn` on `settings.host:settings.port` (default 127.0.0.1:8010).
**Input:** HTTP requests from the frontend.
**Output:** JSON responses, SSE streams, and WebSocket frames.
**Connected to:** Every file under [routers/](backend/src/routers/); reads [config.py](backend/src/config.py) and bootstraps [database.py](backend/src/database.py).

---

## Pipeline Router
**Path:** [backend/src/routers/pipeline.py](backend/src/routers/pipeline.py)
**Role in pipeline:** HTTP/WS/SSE adapter for the 7-stage pipeline. Validates the incoming domain + scan profile, runs `run_s3_recon_pipeline`, persists every stage to `pipeline_scans`, and streams progress in real time via SSE or WebSocket.
**Main logic:** `ReconPipelineRequest` validates `domain` (via `validate_fqdn`) and `scan_profile` (`full` | `passive` | `dryrun`). `_save_pipeline_scan(domain, pipeline_result)` flattens the dataclass tree, computes a 0–100 risk score from exposed assets, and inserts the document. POST `/recon/s3-pipeline` returns the dict; POST `/recon/s3-pipeline/report` returns the structured JSON; WebSocket `/ws/scan` streams `progress` / `hit` / `complete` events; GET `/recon/s3-pipeline/stream` streams SSE events.
**Input:** Validated domain + scan_profile.
**Output:** Full pipeline result + persisted Mongo document; live event stream for the frontend.
**Connected to:** Calls `run_s3_recon_pipeline` in [recon_pipeline.py](backend/src/recon/recon_pipeline.py) and `save_scan_result` in [database.py](backend/src/database.py).

---

## DNS Router
**Path:** [backend/src/routers/dns.py](backend/src/routers/dns.py)
**Role in pipeline:** Standalone DNS reconnaissance endpoint (POST `/recon/dns`) — runs the active DNS enumerator + JS scraper without invoking the full 7-stage pipeline.
**Main logic:** `dns_reconnaissance(request)` calls `DNSResolver.discover_subdomains_async(domain)`, then `discover_live_subdomains` and `scrape_s3_hosts_from_live_subdomains`, returning `DNSReconResponse` with all three lists.
**Input:** `DNSReconRequest` with a validated domain.
**Output:** `DNSReconResponse` with subdomain records, live subdomains, and JS-extracted bucket hosts.
**Connected to:** Uses [dns_resolver.py](backend/src/recon/dns_resolver.py) and [js_scraper.py](backend/src/recon/js_scraper.py); validation via [validation.py](backend/src/validation.py).

---

## Scanning Router
**Path:** [backend/src/routers/scanning.py](backend/src/routers/scanning.py)
**Role in pipeline:** "Direct probe" endpoint POST `/scan/probe-buckets`. Probes a user-supplied list of bucket candidates, runs DLP analysis on sampled file contents, enriches with GreyNoise, computes a per-bucket severity, and asks the AI final reporter for a management summary. Also exposes GET `/scans` for paginated history retrieval.
**Main logic:** `ProbeBucketsRequest` validates the domain (or accepts the `DIRECT_BUCKET_SENTINEL`) and the candidate list. The endpoint chains `probe_buckets_async` → `analyze_sensitivity` (DLP/MITRE) → `_resolve_bucket_ips` + `enrich_with_greynoise` → `generate_management_report` (Gemini), persists to `probe_scans`, and returns a `ProbeBucketsResponse` with risk score, AI summary, and CLI remediation.
**Input:** Domain + candidate bucket list.
**Output:** Per-bucket findings, MITRE tags, GreyNoise enrichment, AI summary + remediation CLI, and a 0–100 risk score.
**Connected to:** [bucket_prober.py](backend/src/scan/bucket_prober.py), [sensitivity_analyzer.py](backend/src/dlp/sensitivity_analyzer.py), [greynoise.py](backend/src/recon/greynoise.py), [final_reporter.py](backend/src/ai/final_reporter.py), [database.py](backend/src/database.py).

---

## GenAI Router
**Path:** [backend/src/routers/genai.py](backend/src/routers/genai.py)
**Role in pipeline:** Two endpoints: POST `/genai/buckets` exposes the deterministic candidate generator (no AI), and POST `/genai/chat` (+ alias `/api/generate`) is a thin proxy to the Gemini text-generation client used by the frontend.
**Main logic:** `genai_buckets()` calls `generate_deterministic_s3_candidates`. `gemini_chat()` instantiates `GeminiClient` and returns the parsed line-list output.
**Input:** Validated domain + subdomains for `/genai/buckets`; raw prompt for `/genai/chat`.
**Output:** Generated candidate list, or Gemini text lines.
**Connected to:** [candidate_generator.py](backend/src/recon/candidate_generator.py) and [gemini_service.py](backend/src/ai/gemini_service.py).

---

# 5. Output and Reporting

## Analytics Router
**Path:** [backend/src/routers/analytics.py](backend/src/routers/analytics.py)
**Role in pipeline:** GET `/analytics/metrics` powers the System Analytics dashboard — aggregates real Mongo data into noise-reduction, precision, execution-time, stage-breakdown, and funnel metrics.
**Main logic:** `get_analytics_metrics()` queries `pipeline_scans` and `probe_scans` (projection-trimmed), computes `total_generated` / `actionable` / `filter_pct`; classifies each persisted result into TP/FP for precision; aggregates per-stage execution times by `STAGE_KEYS` for averages and trends; builds a Generated → Actionable → Exposed → Sensitive funnel; and reports dataset freshness.
**Input:** None (reads from MongoDB).
**Output:** Structured JSON dict with `noise`, `precision`, `execution`, `execution_trend`, `stage_breakdown`, `funnel`, `dataset` blocks.
**Connected to:** Reads from [database.py](backend/src/database.py); consumed by the frontend dashboard.

---

## Evaluation Router (v2 API)
**Path:** [backend/src/routers/evaluation.py](backend/src/routers/evaluation.py)
**Role in pipeline:** Read-only HTTP API at `/api/v2/evaluation/*` that surfaces the scientific evaluation collections to the frontend Evaluation tab. Returns empty-but-well-shaped payloads when collections aren't populated yet.
**Main logic:** `_count_dangerous_files_on_ground_truth()` matches `_DANGEROUS_KEY_RE` against sampled file keys. Endpoints: `/summary` (headline counts), `/benchmark` (latest tool benchmark with retired-tool filtering and capability flags), `/per-stage` (per-stage P/R/runtime + p50/p95/p99 + overall classification report), `/ai-audit`, `/reliability`, `/methodology`. `_overall_classification()` reuses `evaluation.metrics.classification_report` to compute headline metrics.
**Input:** None (reads from `ground_truth_buckets`, `pipeline_stage_metrics`, `tool_benchmarks`, `ai_triage_audits`, `reliability_reports`, `probe_scans`).
**Output:** JSON payloads for each evaluation tab.
**Connected to:** Reads from [database.py](backend/src/database.py); imports `classification_report` from [evaluation/metrics](backend/evaluation/metrics/classification.py).

---

## Gemini Service Wrapper
**Path:** [backend/src/ai/gemini_service.py](backend/src/ai/gemini_service.py)
**Role in pipeline:** Thin client around the `google-genai` SDK used by the GenAI chat endpoint and the final reporter.
**Main logic:** `GeminiClient(model)` reads the API key via `get_gemini_key()` and creates a `genai.Client`. `generate(prompt, max_items)` calls `client.models.generate_content(...)` and returns up to `max_items` cleaned non-empty lines.
**Input:** Prompt string and item cap.
**Output:** A list of trimmed text lines.
**Connected to:** Used by [final_reporter.py](backend/src/ai/final_reporter.py) and the GenAI chat endpoint in [genai.py](backend/src/routers/genai.py).

---

## Final Reporter (Management Summary + CLI Remediation)
**Path:** [backend/src/ai/final_reporter.py](backend/src/ai/final_reporter.py)
**Role in pipeline:** End-of-pipeline reporting helper used by the `/scan/probe-buckets` endpoint. Asks Gemini for (1) a management summary and (2) executable AWS CLI remediation. Falls back to a deterministic template if the model is unavailable.
**Main logic:** `generate_management_report(findings)` builds a single prompt and calls `GeminiClient.generate()`. Splits the response on `"AWS CLI"`. `_fallback_report()` produces a deterministic summary + standard `aws s3api put-public-access-block` template.
**Input:** A list of finding dicts (already classified, with `is_exposed` / `has_sensitive_data` / `greynoise`).
**Output:** A 3-tuple `(summary, remediation_cli, source)` where `source ∈ {"ai", "fallback"}`.
**Connected to:** Called from the `/scan/probe-buckets` endpoint in [scanning.py](backend/src/routers/scanning.py); uses [gemini_service.py](backend/src/ai/gemini_service.py).

---

# 6. Evaluation Framework

The `evaluation/` package is a self-contained scientific harness for measuring the pipeline's precision, recall, reproducibility, AI-triage cost, and head-to-head performance against third-party baselines.

## Evaluation Package Marker
**Path:** [backend/evaluation/__init__.py](backend/evaluation/__init__.py)
**Role in pipeline:** Package marker for the evaluation framework with version metadata and a docstring listing the four sub-packages (ground_truth, metrics, baselines, ai_validation, reliability) and the CLI entry point `python -m evaluation.run`.

---

## Evaluation CLI Entry Point
**Path:** [backend/evaluation/run.py](backend/evaluation/run.py)
**Role in pipeline:** Command-line front end for the classification-metrics flow: loads ground truth + flattens `probe_scans`/`pipeline_scans` into findings, computes `classification_report`, and prints a formatted summary or JSON.
**Main logic:** `load_ground_truth(targets)` and `load_findings(scan_kind, targets)` query Mongo; `format_report(report, as_json)` produces the human-readable confusion matrix + per-variant breakdown. `main()` parses argparse flags (`--targets`, `--scan-kind`, `--json`, `--save`).
**Input:** CLI flags.
**Output:** Console report and (optional) `evaluation_reports` Mongo doc.
**Connected to:** Reads from [database.py](backend/src/database.py) and `ground_truth.register.COLL_BUCKETS`; calls `evaluation.metrics.classification_report`.

---

## Populate-All Orchestrator
**Path:** [backend/evaluation/populate_all.py](backend/evaluation/populate_all.py)
**Role in pipeline:** End-to-end script (`python -m evaluation.populate_all`) that fills every evaluation Mongo collection in five steps: (1) probe ground-truth buckets + classification report, (2) baseline benchmark, (3) reproducibility + failure injection, (4) AI triage audit, (5) per-stage metrics derived from probe_scans (reads Step 4's audit so Stage 7 numbers are real).
**Main logic:** `step1_probe_and_classify` runs `probe_buckets_async` over all GT buckets, spreads stage timings across `execution_metrics`, and writes one upserted `probe_scans` doc per org. `step1b_per_stage_metrics` calls `extract_from_pipeline_scan` and `_patch_stage_7_from_audit` to write `pipeline_stage_metrics`. `step2_baseline_benchmark` runs `run_benchmark` and writes `tool_benchmarks`. `step3_reliability` runs `run_target_n_times` + `run_with_injection` per org and writes `reliability_reports`. `step4_ai_audit` calls `audit_filtered_sample` and writes `ai_triage_audits`.
**Input:** None (reads orgs/buckets from Mongo).
**Output:** Five collections populated with timestamped, sourced docs.
**Connected to:** Calls into every evaluation submodule plus `src.scan.bucket_prober` and `src.recon.dns_resolver`.

---

## Ground Truth — Package Init
**Path:** [backend/evaluation/ground_truth/__init__.py](backend/evaluation/ground_truth/__init__.py)
**Role in pipeline:** Re-exports the dataset Pydantic models so callers can `from evaluation.ground_truth import GroundTruthBucket, ...`.

## Ground Truth — Pydantic Models
**Path:** [backend/evaluation/ground_truth/models.py](backend/evaluation/ground_truth/models.py)
**Role in pipeline:** Authoritative schema for the controlled evaluation dataset persisted in Mongo.
**Main logic:** Defines `BucketVariant` enum (`PUBLIC_OPEN`, `PUBLIC_LISTABLE`, `FORBIDDEN_403`, `PREDICTABLE`, `MEDIUM`, `HARD_TO_GUESS`, `NON_EXISTENT`), `ExpectedState` enum (`EXPOSED`, `FORBIDDEN`, `NOT_FOUND`, `MIXED`), and the `FakeOrg`, `GroundTruthBucket`, `DisclosedFinding`, `GroundTruthSummary` models with `to_mongo()` serialisers.
**Input:** Dicts coming from Terraform output / disclosed-findings JSON.
**Output:** Validated Pydantic models for upsert.
**Connected to:** Used by [register.py](backend/evaluation/ground_truth/register.py), [seed_disclosed.py](backend/evaluation/ground_truth/seed_disclosed.py), and read by every classification scorer.

## Ground Truth — Terraform Registration
**Path:** [backend/evaluation/ground_truth/register.py](backend/evaluation/ground_truth/register.py)
**Role in pipeline:** Reads `terraform output -json` from `evaluation/ground_truth/terraform/`, augments with deterministic SHA-256-derived `NON_EXISTENT` synthetic entries (3 per org, used for TN/FP), and upserts into `ground_truth_orgs` / `ground_truth_buckets` with the right indexes.
**Main logic:** `run_terraform_output(tf_dir)` shells out to terraform; `parse_terraform_output()` builds typed models; `build_non_existent_entries(orgs, per_org)` adds synthetic ghost names; `upsert_orgs()` / `upsert_buckets()` / `ensure_indexes()` perform the Mongo writes; `register_from_terraform()` is the top-level entry.
**Input:** Path to the terraform directory.
**Output:** Counts dict + populated Mongo collections.
**Connected to:** Read by `populate_all`, `run.py`, `teardown.py`, and the `/api/v2/evaluation/*` endpoints. Writes the collection names exported as `COLL_BUCKETS` / `COLL_ORGS` and consumed by the rest of the framework.

## Ground Truth — Teardown
**Path:** [backend/evaluation/ground_truth/teardown.py](backend/evaluation/ground_truth/teardown.py)
**Role in pipeline:** Safe destruction of provisioned ground-truth resources. Runs `terraform destroy` and then scans S3 (via boto3) for any straggler bucket still tagged `Project=osint-eval`. Optionally purges the Mongo collections.
**Main logic:** `run_terraform_destroy(tf_dir, auto_approve)`, `find_stragglers(region)`, `drop_ground_truth_collections(confirm)`. CLI emits a JSON report and exits non-zero when stragglers remain.
**Input:** CLI flags (`--tf-dir`, `--region`, `--yes`, `--purge-mongo`).
**Output:** JSON report and exit code (2 = stragglers).
**Connected to:** Counterpart to [register.py](backend/evaluation/ground_truth/register.py).

## Ground Truth — Disclosed Findings Seeder
**Path:** [backend/evaluation/ground_truth/seed_disclosed.py](backend/evaluation/ground_truth/seed_disclosed.py)
**Role in pipeline:** Imports the curated `data/disclosed_findings.json` corpus (HackerOne / GitHub-public bucket exposures) into the read-only `ground_truth_disclosed` collection as a real-world validation set.
**Main logic:** `load_disclosed(path)` parses JSON into `DisclosedFinding` models; `seed(db, items)` upserts them.
**Input:** JSON path.
**Output:** Populated Mongo collection.
**Connected to:** Uses [models.py](backend/evaluation/ground_truth/models.py) `DisclosedFinding`.

## Ground Truth — Dangerous-File Seeder
**Path:** [backend/evaluation/ground_truth/seed_dangerous_files.py](backend/evaluation/ground_truth/seed_dangerous_files.py)
**Role in pipeline:** Uploads clearly-marked `FAKE_EVAL` content (fake `.env`, `backup.sql.gz`, `config.json`, `credentials.txt`, `internal_report.pdf.bak`) to every `public_open` ground-truth bucket. Each object is tagged `Project=osint-eval&AutoDestroy=true` so teardown removes it.
**Main logic:** `_list_public_open_buckets()` queries Mongo; per region a boto3 client uploads `_files_for_bucket(i)` (a 3-file shifted slice of `FAKE_FILES`) into each bucket.
**Input:** Pre-existing public_open buckets in `ground_truth_buckets`.
**Output:** Real S3 uploads for use by Stage 6 + Stage 7 evaluation.
**Connected to:** Counterpart to [diagnose_dangerous.py](backend/evaluation/ground_truth/diagnose_dangerous.py); fake content is the basis for the Stage-7 detection metric.

## Ground Truth — Diagnose Dangerous
**Path:** [backend/evaluation/ground_truth/diagnose_dangerous.py](backend/evaluation/ground_truth/diagnose_dangerous.py)
**Role in pipeline:** Diagnostic CLI that compares fake files actually present in S3 against what the pipeline sampled and what the dangerous-file regex flagged. Surfaces filter regressions (e.g. `.gz` filtered out, ext not in `PRIORITY_EXTENSIONS`).
**Main logic:** `_public_open_buckets()` lists buckets; `_list_fake_in_bucket(s3, bucket)` checks the actual S3 contents; `_sampled_files_per_bucket()` reads `probe_scans`; `_why_missed(key, sampled_keys)` classifies misses into "regex", "binary", "non-priority", or "not-sampled". Prints a table + totals.
**Input:** Fake-file inventory from [seed_dangerous_files.py](backend/evaluation/ground_truth/seed_dangerous_files.py); persisted scans from `probe_scans`.
**Output:** Console report.
**Connected to:** Reuses `_DANGEROUS_KEY_RE` from [evaluation.py](backend/src/routers/evaluation.py) and bucket-prober extension lists.

---

## Metrics — Package Init
**Path:** [backend/evaluation/metrics/__init__.py](backend/evaluation/metrics/__init__.py)
**Role in pipeline:** Re-exports the public stats API (`classification_report`, `wilson_interval`, `cohens_kappa`, `jaccard_*`, `mcnemar_test`, etc.).

## Metrics — Classification Stats
**Path:** [backend/evaluation/metrics/classification.py](backend/evaluation/metrics/classification.py)
**Role in pipeline:** Implements the precision/recall/F1/accuracy/specificity report with **Wilson score intervals** (95% CI). Defines the TP/FP/TN/FN semantics used by the entire evaluation framework.
**Main logic:** `wilson_interval(successes, n, z)` returns `(point, low, high)`; `_metric()` wraps it with Bernoulli stddev; `confusion_matrix(gt, findings)` enforces TP iff `belongs_to_org=True` AND `states_match(expected, classified)`. `_EQUIVALENT_STATES` is the equivalence map (e.g. `FORBIDDEN ↔ {FORBIDDEN, SECURE}`). `classification_report()` adds per-variant breakdown via `_per_variant_breakdown()`. `mean_std()` is the bootstrap helper used by reliability.
**Input:** Lists of ground-truth dicts and finding dicts.
**Output:** `ClassificationReport` (dataclass with `confusion`, `precision`, `recall`, `f1`, `accuracy`, `specificity`, `support`, `per_variant`).
**Connected to:** Used by [run.py](backend/evaluation/run.py), [populate_all.py](backend/evaluation/populate_all.py), [baselines/runner.py](backend/evaluation/baselines/runner.py), [routers/evaluation.py](backend/src/routers/evaluation.py).

## Metrics — Agreement Stats
**Path:** [backend/evaluation/metrics/agreement.py](backend/evaluation/metrics/agreement.py)
**Role in pipeline:** Inter-rater / inter-tool agreement statistics: Cohen's Kappa, Jaccard similarity (pairwise + matrix), McNemar's test, and unique-vs-shared decomposition.
**Main logic:** `cohens_kappa(labels_a, labels_b)` returns a `KappaResult` with observed/expected agreement (Landis & Koch interpretation). `jaccard_similarity()` and `jaccard_matrix()` produce per-pair overlap. `mcnemar_test(a, b, universe)` uses continuity-corrected χ² when discordant ≥ 25 else two-sided exact binomial; `_chi2_sf_df1` and `_binom_two_sided_pvalue` are local implementations. `unique_vs_shared()` builds the per-tool Venn-style summary.
**Input:** Sequences of labels / finding sets.
**Output:** `KappaResult`, `McNemarResult`, similarity matrices, and per-tool decomposition dicts.
**Connected to:** Used by [baselines/runner.py](backend/evaluation/baselines/runner.py), [ai_validation/kappa.py](backend/evaluation/ai_validation/kappa.py), and surfaced through [routers/evaluation.py](backend/src/routers/evaluation.py).

---

## Baselines — Package Init
**Path:** [backend/evaluation/baselines/__init__.py](backend/evaluation/baselines/__init__.py)
**Role in pipeline:** Re-exports the adapter classes, runner, and unified output schema.

## Baselines — Base Adapter
**Path:** [backend/evaluation/baselines/base.py](backend/evaluation/baselines/base.py)
**Role in pipeline:** Abstract base class for every baseline-tool adapter. Provides uniform timing, timeout enforcement, error capture, and the unified `BaselineFinding` schema so any tool can be scored with the same metrics pipeline.
**Main logic:** `BaselineAdapter` (ABC) defines `tool_name`, `binary_name`, `is_available()` (uses `shutil.which`), and `run(target, candidates)` which calls `_run()` under `asyncio.wait_for(timeout)`. Subclasses implement `_run`. `BaselineFinding` and `BaselineRunResult` are the unified output dataclasses; `ToolStatus` enum is `EXPOSED | FORBIDDEN | NOT_FOUND | UNKNOWN`.
**Input:** Target string + candidate list.
**Output:** `BaselineRunResult` per tool/target.
**Connected to:** Subclassed by [ours.py](backend/evaluation/baselines/ours.py), [s3scanner.py](backend/evaluation/baselines/s3scanner.py), [cloudbrute.py](backend/evaluation/baselines/cloudbrute.py); orchestrated by [runner.py](backend/evaluation/baselines/runner.py).

## Baselines — Shell Helpers
**Path:** [backend/evaluation/baselines/_shell.py](backend/evaluation/baselines/_shell.py)
**Role in pipeline:** Shared subprocess helpers used by adapters that shell out to external binaries (`s3scanner`, `cloudbrute`).
**Main logic:** `run_subprocess(args, stdin, cwd)` wraps `asyncio.create_subprocess_exec` and never raises. `write_wordlist(candidates)` materialises a tempfile so external CLIs can read candidates from disk.
**Input:** Argument list / candidate list.
**Output:** `(returncode, stdout, stderr)` tuple or wordlist `Path`.
**Connected to:** Used by [s3scanner.py](backend/evaluation/baselines/s3scanner.py) and [cloudbrute.py](backend/evaluation/baselines/cloudbrute.py).

## Baselines — Our Adapter
**Path:** [backend/evaluation/baselines/ours.py](backend/evaluation/baselines/ours.py)
**Role in pipeline:** Wraps our own `bucket_prober.probe_buckets_async` in the unified baseline schema so we appear on the same chart as the third-party tools.
**Main logic:** `OursAdapter._run()` calls `probe_buckets_async(bucket_names, max_concurrent=20)` and maps `BucketProbeResult.exposed/http_status` to `ToolStatus`.
**Input:** Target + candidates.
**Output:** List of `BaselineFinding`.
**Connected to:** Imported by [runner.py](backend/evaluation/baselines/runner.py) and listed in `ALL_ADAPTERS`.

## Baselines — S3Scanner Adapter
**Path:** [backend/evaluation/baselines/s3scanner.py](backend/evaluation/baselines/s3scanner.py)
**Role in pipeline:** Adapter for the upstream `sa7mon/S3Scanner` Python tool. Resolves the binary on PATH or in `<sys.prefix>/Scripts`, writes a wordlist tempfile, runs `s3scanner scan --buckets-file <path>`, and parses the textual output.
**Main logic:** `_resolve_binary()` finds the executable; `_parse_text(stdout)` matches `_EXIST_RE` / `_NOT_EXIST_RE` and tags any bucket whose `AllUsers` perms intersect `_PUBLIC_PERMS` (READ/FULLCONTROL/READACP) as EXPOSED, otherwise FORBIDDEN.
**Input:** Target + candidate list.
**Output:** List of `BaselineFinding`.
**Connected to:** Listed in `ALL_ADAPTERS` in [runner.py](backend/evaluation/baselines/runner.py).

## Baselines — CloudBrute Adapter
**Path:** [backend/evaluation/baselines/cloudbrute.py](backend/evaluation/baselines/cloudbrute.py)
**Role in pipeline:** Adapter for `0xsha/CloudBrute` (v1.0.7). Locates the install dir (env var `CLOUDBRUTE_DIR` or known defaults), splits candidates into a CloudBrute-friendly `keyword + suffix wordlist`, and invokes `cloudbrute -d example.com -k <kw> -w <suffixes> -m storage -c amazon -o <outfile>` with a 90s wall-clock cap.
**Main logic:** `_resolve_install()` locates the binary + `config/`+`data/` assets. `_split_keyword_and_suffixes()` derives a longest-common-prefix keyword and trims at the last delimiter. `_read_findings()` parses both the `-o` output file and stderr (CloudBrute logs hits to both). `_parse_output()` matches both new (`403: Protected - ...`) and old (`[FOUND] https://...`) result line formats and maps codes to `ToolStatus`.
**Input:** Target + candidate list.
**Output:** List of `BaselineFinding`.
**Connected to:** Listed in `ALL_ADAPTERS` in [runner.py](backend/evaluation/baselines/runner.py).

## Baselines — Runner / Orchestrator
**Path:** [backend/evaluation/baselines/runner.py](backend/evaluation/baselines/runner.py)
**Role in pipeline:** Runs every adapter in `ALL_ADAPTERS` against the same target list, scores them with the same `classification_report`, and produces a head-to-head `BenchmarkReport` with Jaccard overlap matrix and unique-vs-shared decomposition.
**Main logic:** `run_benchmark(ground_truth, targets, candidates_by_target, ...)` iterates each adapter, gathers per-target runs concurrently, flattens findings via `_flatten_findings`, calls `classification_report`, computes `jaccard_matrix` + `unique_vs_shared`, and assembles the `BenchmarkReport`.
**Input:** Ground truth + targets + candidates-by-target.
**Output:** `BenchmarkReport` dataclass (consumed by [populate_all.py](backend/evaluation/populate_all.py) and [report.py](backend/evaluation/baselines/report.py)).
**Connected to:** Used by [populate_all.py](backend/evaluation/populate_all.py) (Step 2); imports `OursAdapter`, `S3ScannerAdapter`, `CloudBruteAdapter`.

## Baselines — Report Serialisers
**Path:** [backend/evaluation/baselines/report.py](backend/evaluation/baselines/report.py)
**Role in pipeline:** Serialises a `BenchmarkReport` into CSV (for spreadsheets) and Markdown (for `docs/EVALUATION_METHODOLOGY.md`). The React dashboard already consumes the JSON form via `/api/v2/evaluation/benchmark`.
**Main logic:** `to_csv(report)` writes one row per tool with precision/recall/F1 + CIs + confusion matrix. `to_markdown(report)` produces a per-tool table, the Jaccard similarity matrix, and the unique-vs-shared summary table.
**Input:** A `BenchmarkReport`.
**Output:** CSV / Markdown strings.
**Connected to:** Standalone serialiser; reads from [runner.py](backend/evaluation/baselines/runner.py).

---

## Per-Stage — Package Init
**Path:** [backend/evaluation/per_stage/__init__.py](backend/evaluation/per_stage/__init__.py)
**Role in pipeline:** Re-exports the per-stage scoring API + collector.

## Per-Stage — Stage Metrics & Scorers
**Path:** [backend/evaluation/per_stage/metrics.py](backend/evaluation/per_stage/metrics.py)
**Role in pipeline:** Defines per-stage metric dataclasses (`StageMetrics`, `PipelineRunMetrics`) and a domain-specific scoring function for each of the 7 stages (DNS enum discovery rate, Cloudflare bypass rate, wildcard-DNS detection, fuzzing hit rate, CNAME accuracy, S3 signal-to-noise, AI triage tokens-saved).
**Main logic:** `StageId` enum maps numeric → slug. `StageMetrics` holds `tp/fp/tn/fn`, runtime, and an `extra` dict for stage-specific KPIs; properties compute `precision`, `recall`, and Wilson CIs. Per-stage scorers `score_stage_1_dns_enum` … `score_stage_7_ai_triage`. `score_stage(stage_id, **kwargs)` is the dispatcher; `score_pipeline_run()` is the bulk version.
**Input:** Per-stage payloads (input counts, output counts, runtime).
**Output:** `StageMetrics` / `PipelineRunMetrics` dataclasses.
**Connected to:** Used by [collector.py](backend/evaluation/per_stage/collector.py) and [integration.py](backend/evaluation/per_stage/integration.py).

## Per-Stage — Live Collector
**Path:** [backend/evaluation/per_stage/collector.py](backend/evaluation/per_stage/collector.py)
**Role in pipeline:** Async context-manager that the pipeline can wrap around each stage to capture timing and metric inputs in real time, then persist to `pipeline_stage_metrics` on `__aexit__`.
**Main logic:** `PipelineMetricsCollector(target, run_id)` exposes `mc.stage(stage_id)` as a context manager returning `_StageContext`; the caller invokes `s.record(**kwargs)` with the stage's expected inputs. `build_run()` finalises the run; `persist_run()` saves via `src.database.save_scan_result`.
**Input:** Live pipeline events.
**Output:** A `PipelineRunMetrics` document persisted to Mongo.
**Connected to:** Designed for future integration with [recon_pipeline.py](backend/src/recon/recon_pipeline.py); currently the [integration.py](backend/evaluation/per_stage/integration.py) post-hoc extractor fills the same shape from already-persisted documents.

## Per-Stage — Post-Hoc Extractor
**Path:** [backend/evaluation/per_stage/integration.py](backend/evaluation/per_stage/integration.py)
**Role in pipeline:** Best-effort reconstruction of per-stage metrics from already-persisted `pipeline_scans` / `probe_scans` documents — feeds the `/api/v2/evaluation/per-stage` endpoint without requiring a pipeline rewrite.
**Main logic:** `extract_from_pipeline_scan(doc)` walks the persisted dict and produces a `PipelineRunMetrics` with one `StageMetrics` per stage. Stages that the eval harness can't honestly measure (Stage 2 origin-discovery, Stage 3 wildcard-DNS, Stage 5 CNAME) are flagged with `extra={"not_measured": True, "reason": ...}` so the dashboard renders "—". `aggregate_runs()` averages across runs for the dashboard.
**Input:** A persisted scan document (typically from `probe_scans`).
**Output:** A `PipelineRunMetrics` dataclass.
**Connected to:** Called by Step 1b of [populate_all.py](backend/evaluation/populate_all.py); the result feeds the `/api/v2/evaluation/per-stage` endpoint in [routers/evaluation.py](backend/src/routers/evaluation.py).

---

## AI Validation — Package Init
**Path:** [backend/evaluation/ai_validation/__init__.py](backend/evaluation/ai_validation/__init__.py)
**Role in pipeline:** Re-exports `audit_filtered_sample`, `gemini_vs_human_kappa`, and supporting types.

## AI Validation — Token-Saving Audit
**Path:** [backend/evaluation/ai_validation/token_audit.py](backend/evaluation/ai_validation/token_audit.py)
**Role in pipeline:** Measures the *true* recall cost of Stage 7's static pre-filter. Samples cases the filter rejected, sends each one to Gemini with the production triage prompt, and reports "we saved X% of tokens at the cost of missing Y% of medium+ findings".
**Main logic:** `FilteredCase.to_prompt()` formats the case identically to the production prompt. `stratified_sample(cases, n)` keeps rare severity classes represented. `audit_filtered_sample()` runs Gemini concurrently (semaphore-bounded), counts AI-flagged cases, and returns an `AuditResult` with `missed_recall_estimate`, `token_savings_ratio_actual`, and `format_headline()`. `load_rejected_cases_from_db()` pulls candidates from `probe_scans` where no `ai_severity` was attached.
**Input:** A list of `FilteredCase` plus probe totals.
**Output:** `AuditResult` (persisted into `ai_triage_audits`).
**Connected to:** Step 4 of [populate_all.py](backend/evaluation/populate_all.py); read by Stage 7 patcher in `_patch_stage_7_from_audit`.

## AI Validation — Cohen's Kappa
**Path:** [backend/evaluation/ai_validation/kappa.py](backend/evaluation/ai_validation/kappa.py)
**Role in pipeline:** Quantifies how well Gemini's triage labels agree with a human analyst's labels (≥50 jointly-labelled cases per spec).
**Main logic:** `load_human_labels(path)` reads `data/human_labels.json`. `gemini_vs_human_kappa(labels)` re-queries Gemini on each case using `_call_gemini` (shared with `token_audit`), then computes `cohens_kappa(human, gemini)` over usable (non-error) responses.
**Input:** A list of human-labelled dicts.
**Output:** Dict with `KappaResult` + per-case label triples.
**Connected to:** Uses [metrics/agreement.py](backend/evaluation/metrics/agreement.py) and shares the Gemini call wrapper with [token_audit.py](backend/evaluation/ai_validation/token_audit.py).

---

## Reliability — Package Init
**Path:** [backend/evaluation/reliability/__init__.py](backend/evaluation/reliability/__init__.py)
**Role in pipeline:** Re-exports the reproducibility, failure-injection, and aggregator APIs and explains the three headline reliability scores.

## Reliability — Failure Injection
**Path:** [backend/evaluation/reliability/failure_injection.py](backend/evaluation/reliability/failure_injection.py)
**Role in pipeline:** Probabilistic fault injector that wraps async functions to inject DNS timeouts, HTTP timeouts, HTTP 429s, and Shodan errors at a configurable per-call rate. Tracks attempts / triggered / recovered / crashed counts per failure mode.
**Main logic:** `FailureMode` enum, `InjectionPlan` (per-mode rates + RNG seed), `InjectionResult` (`recovery_rate` property). `FailureInjector.wrap(fn, mode)` returns a coroutine that may raise `asyncio.TimeoutError` / `RuntimeError`; the test harness must call `record_caller_recovery(mode, crashed=False)` once it has handled the exception. `run_with_injection(target, run_fn, plan)` is the top-level entry point that returns a `RunInjectionReport`.
**Input:** A target, a runner function, and an `InjectionPlan`.
**Output:** `RunInjectionReport` per target.
**Connected to:** Step 3 of [populate_all.py](backend/evaluation/populate_all.py); aggregated by [scores.py](backend/evaluation/reliability/scores.py).

## Reliability — Reproducibility
**Path:** [backend/evaluation/reliability/reproducibility.py](backend/evaluation/reliability/reproducibility.py)
**Role in pipeline:** Runs the same target N times serially and computes the **Jaccard reproducibility score** = |intersection| / |union| of the bucket sets across all runs (1.0 = perfectly stable). Also tracks runtime mean/stdev/CV and pulls per-run silent-failure counters from `recon_pipeline.snapshot_silent_failures`.
**Main logic:** `RunSnapshot` captures one run; `run_target_n_times(target, run_fn, n, delay_between_seconds)` runs sequentially (parallel runs would mask cache/rate-limit behaviour). `_jaccard(sets)` computes the reproducibility metric. `compute_reproducibility(target, snapshots)` returns a `ReproducibilityReport`.
**Input:** A target and a runner coroutine.
**Output:** `ReproducibilityReport` per target.
**Connected to:** Step 3 of [populate_all.py](backend/evaluation/populate_all.py); reads `snapshot_silent_failures` from [recon_pipeline.py](backend/src/recon/recon_pipeline.py).

## Reliability — Score Aggregator
**Path:** [backend/evaluation/reliability/scores.py](backend/evaluation/reliability/scores.py)
**Role in pipeline:** Combines per-target reproducibility + injection reports into the three headline metrics surfaced on the Evaluation tab: `reproducibility_score`, `timeout_recovery_rate`, `rate_limit_handling_score`.
**Main logic:** `aggregate_scores(repro_reports, injection_reports)` averages reproducibility across targets and pools timeout / rate-limit triggered/recovered counts to produce `ReliabilityScores`.
**Input:** Sequences of `ReproducibilityReport` and `RunInjectionReport`.
**Output:** A single `ReliabilityScores` dataclass.
**Connected to:** Used by Step 3 of [populate_all.py](backend/evaluation/populate_all.py) before insert into `reliability_reports`; surfaced via the `/api/v2/evaluation/reliability` endpoint.

---

# Putting It All Together

A typical end-to-end run flows like this:

1. The frontend POSTs a domain to [pipeline.py](backend/src/routers/pipeline.py) (or opens a `/ws/scan` WebSocket).
2. The router validates the domain through [validation.py](backend/src/validation.py) and calls `run_s3_recon_pipeline` in [recon_pipeline.py](backend/src/recon/recon_pipeline.py).
3. The orchestrator chains Stages 1 → 7 by calling [dns_resolver.py](backend/src/recon/dns_resolver.py) + [chaos_client.py](backend/src/recon/chaos_client.py) (S1), [favicon_hasher.py](backend/src/recon/favicon_hasher.py) (S2), [crt_scanner.py](backend/src/scan/crt_scanner.py) + wayback + [permutation_engine.py](backend/src/recon/permutation_engine.py) (S3), [js_scraper.py](backend/src/recon/js_scraper.py) + [candidate_generator.py](backend/src/recon/candidate_generator.py) (S4), shared resolvers from [dns_config.py](backend/src/recon/dns_config.py) (S5), [bucket_prober.py](backend/src/scan/bucket_prober.py) (S6), and [hybrid_risk_analyzer.py](backend/src/ai/hybrid_risk_analyzer.py) (S7), keeping wildcard-DNS false positives out via the Union Algorithm.
4. The result is serialised, persisted to `pipeline_scans` via [database.py](backend/src/database.py), summarised into Markdown by Gemini, and returned to the frontend.
5. The Analytics tab reads aggregated history through [analytics.py](backend/src/routers/analytics.py); the Evaluation tab reads scientific metrics through [evaluation.py](backend/src/routers/evaluation.py), which are produced offline by [populate_all.py](backend/evaluation/populate_all.py) using the ground-truth dataset, baseline benchmarks, AI-triage audit, and reliability tests.

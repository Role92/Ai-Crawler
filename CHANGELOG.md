# Changelog

All notable changes to Deep Web Scanner are documented here.

---

## [3.0] – 2026-06-02

### Added – Frontend / Build
- **Vite build system** – replaced the deprecated Create React App; dev start <1 s, production bundle split into per-tab lazy-loaded chunks (`React.lazy` + `Suspense`)
- **Precompiled Tailwind** – dropped the runtime `cdn.tailwindcss.com` script (a ~300 KB blocking download) for a build-time PostCSS pipeline; emitted CSS is ~6 KB gzipped
- **Refined-dark UI redesign** – full visual overhaul of all 9 pages: shared design-system component layer (`index.css`), new sidebar + sticky topbar with live scan status, card-based layouts, themed scrollbars
- **nginx gzip + immutable asset caching**; **FastAPI `GZipMiddleware`** for JSON responses

### Added – Scanner / Detection
- **Selectable vuln checks** – "Check for Vulnerabilities" checkbox panel in the scan config; `GET /api/vuln-checks` lists them; the `vuln_checks` scan parameter runs all / a subset / none
- **Single-IP scan field** – target-mode selector (Input file / IP range / Single IPs); `single_ips` scan parameter
- **Inline + linked-JS secret scanning** – every discovered page's HTML and same-origin `.js` bundles are scanned for secrets (`scan_text_for_secrets`, `scan_page_and_assets`), not just directory listings
- **Tech fingerprinting** – Wappalyzer-lite stack detection (headers + body) exposed as `technologies` per result
- **Sensitive-path probes** – `.env`, `/actuator/env`, `/.git/config`, `wp-config.php.bak`, etc. exposed as `exposed_paths`; leaked file bodies are scanned for secrets and auto-ingested
- **Generic env/config credential extraction** (`extract_credential_pairs`) – captures `DB_PASSWORD`, `APP_KEY`, `MAIL_PASSWORD`, `DATABASE_URL`, … even when the value has no vendor prefix
- **12 new RCE / LFI active probes for widely-deployed software:** Apache HTTP path traversal (CVE-2021-41773), PHPUnit eval-stdin (CVE-2017-9841), ThinkPHP invokefunction (CVE-2018-20062), Apache Struts2 OGNL (CVE-2017-5638), Oracle WebLogic wls-wsat (CVE-2017-10271), Spring Boot Actuator heapdump/env, Laravel Ignition (CVE-2021-3129), Citrix ADC/Gateway (CVE-2019-19781), F5 BIG-IP TMUI (CVE-2020-5902), Metabase setup-token (CVE-2023-38646), GitLab ExifTool (CVE-2021-22205), Grafana plugin LFI (CVE-2021-43798) — all non-destructive detection (read-only file reads, benign markers, header-reflection proofs)

### Added – Hashes
- **Hash identification** – `POST /api/hashes/identify` (name-that-hash style) returns candidate types with hashcat `-m` mode and John format
- **Centralized `HASH_METADATA`** – single source of truth for regex + hashcat mode + John format; `GET /api/hashes/modes` (frontend no longer hardcodes modes)
- **Hash cracking** – hashcat (CPU via POCL OpenCL) primary + John the Ripper fallback; background jobs with status polling (`POST /api/hashes/{id}/crack-start`, `GET /api/hashes/{id}/crack-status`); built-in wordlist (override with `CRACK_WORDLIST`); "Crack" button in the Hash Manager

### Added – API Keys
- **Expanded live validators** – added Slack, DigitalOcean, npm, and Google API testers (now 14 providers)

### Changed
- **Credentials page URL scanner** now detects generic `.env`/config credentials (not only vendor-prefixed keys) and **ingests found API keys into the API Keys tab with live validation** (hashes → Hashes, Telegram tokens → Telegram); response reports an ingestion summary
- **WebSocket URL** is now origin-relative (`wss://` under HTTPS) so it routes through nginx / the dev proxy instead of a hardcoded `:8000`
- **Status polling** only re-renders when stats actually change (was re-rendering the whole app every 2 s)
- Backend image now installs `john` + `hashcat` + `pocl-opencl-icd`

### Fixed
- **Long secrets were silently dropped** – values >50 chars were truncated to `…`, and auto-ingest skipped anything containing `…`, so most modern keys (OpenAI project, Anthropic, Groq, GitHub fine-grained, SendGrid, …) were detected but never stored or validated; findings now carry an untruncated `full_value`
- **Capturing-group key mangling** – patterns with a group (Stripe `sk_(live|test)_…`, GitHub `(ghu|ghs)_…`) returned only the group (e.g. `live`); full key value is now preserved, so live validation works
- **`$6$rounds=N$` crypt variant** now identified by the hash detector
- Finding deduplication across the detection pipeline

### Removed
- **Default credential testing** – removed `test_default_credentials()`, the `test_credentials` scan parameter, the Scanner-page checkbox, and the "Default Creds" results filter

---

## [2.1] – 2026-05-08 *(in progress)*

### Added
- **Credentials page** (`🔐` nav item) – dedicated view for found default credentials (with proof URL, username, password, login URL) and intercepted config/credential/backup files with full raw content, secrets summary, and expandable viewer
- **Config file persistence** – scanner saves full raw content (up to 500 KB) of every crawled `config`, `credentials`, and `backup` file to a new `config_files` DB table; accessible via `/api/credentials`
- **Discord confirmed-vuln alert** – `send_discord_vuln_alert()` fires immediately when an active probe confirms a CVE, separate from directory-listing notifications; includes proof URL
- **Favicon** – SVG crosshair icon embedded as `data:` URI in `index.html`
- **Persistent scan config** – threads, ports, IP range, input file, and credential-testing checkbox survive page refresh (stored in `localStorage` via `updateConfig()`)

### Fixed
- **WP-DEBUG-LOG false positives** – probe now requires ≥ 2 PHP log patterns (`PHP Fatal/Warning/Notice`, `Stack trace:`, ` on line `, `wp-content/`, etc.) before confirming; a normal page returning HTTP 200 no longer triggers it
- **Credentials page crash** (React error #310) – `CredentialsView` extracted as a proper top-level React component; hooks can no longer be called inside a render helper function
- **Git exposure false positives** – fallback path checks now validate content against expected signatures per path (`[core]` + git keys for config; `ref: refs/heads/` or 40-char hex for HEAD; `DIRC` magic for index; hex-pair regex for logs; `# pack-refs` for packed-refs); a plain HTTP 200 with HTML content no longer triggers a git-exposure finding
- **Vulns page restructured** – three distinct sections with headers: ✅ Confirmed Exploitable / ⚠️ Likely Vulnerable / 🔍 CVE Version Matches, each with host count badge; confirmed always rendered first
- **Version stamp removed** from sidebar footer
- **Toast auto-dismiss** extended from 5 s to 10 s
- **API Key Manager – Purge Invalid** button tests all untested keys and deletes every invalid key in one click; backend endpoint `POST /api/apikeys/purge-invalid`
- **API Key Manager – full response viewer** per key: collapsible `▼ show response` panel shows complete `test_result` JSON after testing; no more truncation
- **Telegram – Purge Invalid** button validates all stored tokens against the Telegram API and removes revoked ones; backend `POST /api/telegram/tokens/purge-invalid` + `get_telegram_tokens_with_values()` DB method
- **Credentials page – URL scanner** input field: enter any URL, the backend fetches it, runs the full secrets scanner, and shows found secrets inline + saves the content to Config Files

---

## [2.1] – 2026-05-07

### Added
- **Active CVE Probe Module** (`cve_prober.py`) – fingerprints running software and sends targeted, non-destructive HTTP requests to confirm 2024/2025 vulnerabilities
- **2024/2025 CVE coverage:** CVE-2025-24813 (Tomcat Partial PUT RCE), CVE-2025-29927 (Next.js middleware bypass), CVE-2025-0282 & CVE-2024-21887 (Ivanti RCE), CVE-2024-0012 (PAN-OS auth bypass), CVE-2024-38856 & CVE-2024-45195 (OFBiz auth bypass/RCE), CVE-2024-23897 & CVE-2024-43044 (Jenkins file read), CVE-2024-4040 (CrushFTP VFS escape), CVE-2024-21683 (Confluence RCE)
- **WordPress deep-scan:** user enumeration via REST API, exposed `debug.log`, config backups (`.bak`, `~`, `.swp`), `xmlrpc.php` detection
- **Active `.env` file probing:** 14 common paths checked on every target independently of directory listings
- **New API key patterns:** `gitlab_pat` (`glpat-`), `groq_api_key` (`gsk_`), `supabase_service_key` (`sbp_`), `databricks_token` (`dapi`), `cloudinary_url`, `twilio_account_sid` (`AC`)
- **New API key validators:** GitLab, Groq, Cloudflare, Twilio (all tested against vendor read-only endpoints)
- **`active_probe_findings` field** in scan results and Discord notifications (with ✅ confirmed / ⚠️ likely indicators)

### Changed
- **CVE database:** removed all DoS-only, XSS-only, and MEDIUM severity entries – only CRITICAL/HIGH RCE, LFI, and auth-bypass CVEs remain
- **Caddy removed** from CVE database (too rare, no exploitable CVEs for version detection)
- **Azure storage key pattern** now requires `AccountKey=` context instead of matching any 86-char base64 string

### Fixed – False Positives
- Removed `des_crypt_hash` pattern (`\b[./A-Za-z0-9]{13}\b`) – matched any 13-character word (e.g. "conspicuously")
- Removed `mysql_old_hash` pattern – 16 hex chars appear in too many non-hash contexts
- Removed 9 overly generic API key patterns with no vendor prefix: `cohere_api_key`, `algolia_api`, `datadog_api`, `linode_token`, `vultr_api_key`, `paypal_client_id`, `twilio_auth_token`, `ngrok_authtoken`, `azure_storage_key` (old form)
- Fixed broken `heroku_api` regex (character class `[h|H]` was literal, never matched)
- JWT, BasicAuth, and Bearer token patterns now only trigger in files with sensitive names (`.env`, `config*`, `secret*`, `token*`, etc.)
- File scanner now skips: `license.txt`, `readme.*`, `changelog.*`, `authors`, `copying`, `contributing`
- File scanner now skips URLs containing `/sample/`, `/demo/`, `/test/`, `/docs/`, `/fixture/`, `/mock/`

---

## [2.0] – 2026-01-30

### Added
- **PostgreSQL backend** – migrated from SQLite, connection pooling via psycopg2
- **Telegram token auto-ingestion** – found bot tokens are validated and stored automatically
- **Telegram media download** – photos, videos, documents, audio from bot conversations
- **API Key Manager UI** – centralized storage, validity testing, one-click copy, auto-cleanup of invalid keys
- **Responsive sidebar navigation** – Scanner, SMB, Telegram, Database, API Keys, Hashes, Logs
- **System logs dashboard** – ERROR/WARN/INFO with component filtering and 24h overview
- **ngrok API key detection** – pattern + auto-detection via ngrok API
- **Auto-detect unknown key type** – test an unknown key against all supported APIs
- **Screenshots attached to Discord notifications**
- **Copy button** for all API keys and hashes

### Fixed
- DB connection pool exhaustion under heavy concurrent scanning
- Scan crash on malformed HTTP responses
- Cracked hash plaintext display in hash manager

---

## [1.1] – 2025-11-16

### Added
- **Watchdog timer** – automatically restarts scans that are stuck for more than 5 minutes

---

## [1.0] – 2025-11-15

### Added
- **Core IP range scanner** – CIDR, start-end ranges, single IPs; randomized order
- **Multi-port scanning** – 40+ common web service ports
- **Directory listing detection and crawler** – crawls open directories recursively, extracts interesting files
- **Secrets detection** – 40+ API key patterns (AWS, GitHub, Stripe, OpenAI, Anthropic, etc.)
- **Password hash detection** – bcrypt, SHA-512/256 crypt, MD5 crypt, Argon2, scrypt, phpass, Django PBKDF2, MySQL, MSSQL, NTLM, APR1
- **Default credential testing** – 50+ common username/password combos, opt-in with confirmation
- **CVE version detection** – Apache, Nginx, IIS, Lighttpd, Tomcat, Jetty, HAProxy, PHP, WebLogic, JBoss, ColdFusion
- **Git exposure detection** – checks for accessible `.git/HEAD`, config, index, packed-refs
- **Telegram Bot Token Manager** – validate tokens, fetch messages and message counts
- **SMB Scanner** – share discovery, permission testing, file enumeration
- **Playwright screenshots** – automatic screenshots of directory listings
- **Discord notifications** – real-time alerts with file listings and secrets
- **SQLite persistence** – findings saved across sessions
- **Real-time WebSocket stats** – live IP progress in the browser
- **React frontend** – scanner UI with result filtering and export (JSON/CSV)

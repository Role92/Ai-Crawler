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

            # Telegram tokens table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS telegram_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token TEXT NOT NULL UNIQUE,
                    bot_username TEXT,
                    bot_id INTEGER,
                    bot_name TEXT,
                    capabilities TEXT,
                    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_checked TIMESTAMP,
                    is_valid BOOLEAN DEFAULT 1,
                    notes TEXT
                )
            ''')

            # Telegram messages table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS telegram_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token_id INTEGER,
                    update_id INTEGER UNIQUE,
                    message_id INTEGER,
                    from_user_id INTEGER,
                    from_username TEXT,
                    from_first_name TEXT,
                    chat_id INTEGER,
                    chat_type TEXT,
                    chat_title TEXT,
                    message_text TEXT,
                    message_date INTEGER,
                    has_media BOOLEAN DEFAULT 0,
                    fetched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (token_id) REFERENCES telegram_tokens(id)
                )
            ''')

            # API Keys table for storing found/tested API keys
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS api_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_type TEXT NOT NULL,
                    key_value TEXT NOT NULL,
                    key_name TEXT,
                    is_valid BOOLEAN DEFAULT NULL,
                    test_result TEXT,
                    source TEXT,
                    found_at TEXT,
                    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_tested TIMESTAMP,
                    notes TEXT,
                    UNIQUE(key_type, key_value)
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

    # Telegram Token Management Methods

    def save_telegram_token(self, token: str, bot_info: Dict[str, Any], capabilities: Dict[str, Any]) -> bool:
        """Save a Telegram bot token"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                INSERT OR REPLACE INTO telegram_tokens
                (token, bot_username, bot_id, bot_name, capabilities, last_checked, is_valid)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, 1)
            ''', (
                token,
                bot_info.get('username'),
                bot_info.get('id'),
                bot_info.get('first_name'),
                json.dumps(capabilities)
            ))

            conn.commit()
            return True
        except Exception as e:
            print(f"[DB ERROR] Failed to save telegram token: {e}")
            return False
        finally:
            if conn:
                conn.close()

    def get_telegram_tokens(self) -> List[Dict[str, Any]]:
        """Get all stored Telegram tokens"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("SELECT * FROM telegram_tokens ORDER BY added_at DESC")
            rows = cursor.fetchall()

            tokens = []
            for row in rows:
                token_data = dict(row)
                if token_data['capabilities']:
                    token_data['capabilities'] = json.loads(token_data['capabilities'])
                tokens.append(token_data)

            return tokens
        except Exception as e:
            print(f"[DB ERROR] Failed to get telegram tokens: {e}")
            return []
        finally:
            if conn:
                conn.close()

    def delete_telegram_token(self, token_id: int) -> bool:
        """Delete a Telegram token and its messages"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            # Delete associated messages first
            cursor.execute("DELETE FROM telegram_messages WHERE token_id = ?", (token_id,))

            # Delete token
            cursor.execute("DELETE FROM telegram_tokens WHERE id = ?", (token_id,))

            conn.commit()
            return True
        except Exception as e:
            print(f"[DB ERROR] Failed to delete telegram token: {e}")
            return False
        finally:
            if conn:
                conn.close()

    def save_telegram_messages(self, token_id: int, messages: List[Dict[str, Any]]) -> int:
        """Save Telegram messages to database"""
        conn = None
        saved_count = 0
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            for msg in messages:
                try:
                    cursor.execute('''
                        INSERT OR IGNORE INTO telegram_messages
                        (token_id, update_id, message_id, from_user_id, from_username,
                         from_first_name, chat_id, chat_type, chat_title, message_text,
                         message_date, has_media)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        token_id,
                        msg.get('update_id'),
                        msg.get('message_id'),
                        msg.get('from', {}).get('id'),
                        msg.get('from', {}).get('username'),
                        msg.get('from', {}).get('first_name'),
                        msg.get('chat', {}).get('id'),
                        msg.get('chat', {}).get('type'),
                        msg.get('chat', {}).get('title'),
                        msg.get('text'),
                        msg.get('date'),
                        msg.get('has_photo') or msg.get('has_document') or msg.get('has_video')
                    ))
                    saved_count += 1
                except:
                    continue

            conn.commit()
            return saved_count
        except Exception as e:
            print(f"[DB ERROR] Failed to save telegram messages: {e}")
            return 0
        finally:
            if conn:
                conn.close()

    def get_telegram_messages(self, token_id: Optional[int] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Get Telegram messages from database"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            if token_id:
                cursor.execute('''
                    SELECT * FROM telegram_messages
                    WHERE token_id = ?
                    ORDER BY message_date DESC
                    LIMIT ?
                ''', (token_id, limit))
            else:
                cursor.execute('''
                    SELECT * FROM telegram_messages
                    ORDER BY message_date DESC
                    LIMIT ?
                ''', (limit,))

            rows = cursor.fetchall()
            return [dict(row) for row in rows]
        except Exception as e:
            print(f"[DB ERROR] Failed to get telegram messages: {e}")
            return []
        finally:
            if conn:
                conn.close()

    # API Keys Management Methods

    def save_api_key(self, key_type: str, key_value: str, key_name: str = None,
                     source: str = None, found_at: str = None, notes: str = None) -> bool:
        """Save an API key to the database"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                INSERT OR REPLACE INTO api_keys
                (key_type, key_value, key_name, source, found_at, notes)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (key_type, key_value, key_name, source, found_at, notes))

            conn.commit()
            return True
        except Exception as e:
            print(f"[DB ERROR] Failed to save API key: {e}")
            return False
        finally:
            if conn:
                conn.close()

    def get_api_keys(self, key_type: str = None, is_valid: bool = None) -> List[Dict[str, Any]]:
        """Get API keys from database with optional filters"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            query = "SELECT * FROM api_keys"
            params = []
            conditions = []

            if key_type:
                conditions.append("key_type = ?")
                params.append(key_type)

            if is_valid is not None:
                conditions.append("is_valid = ?")
                params.append(1 if is_valid else 0)

            if conditions:
                query += " WHERE " + " AND ".join(conditions)

            query += " ORDER BY added_at DESC"

            cursor.execute(query, params)
            rows = cursor.fetchall()

            keys = []
            for row in rows:
                key_data = dict(row)
                if key_data['test_result']:
                    key_data['test_result'] = json.loads(key_data['test_result'])
                keys.append(key_data)

            return keys
        except Exception as e:
            print(f"[DB ERROR] Failed to get API keys: {e}")
            return []
        finally:
            if conn:
                conn.close()

    def get_api_key_by_id(self, key_id: int) -> Optional[Dict[str, Any]]:
        """Get a specific API key by ID"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,))
            row = cursor.fetchone()

            if row:
                key_data = dict(row)
                if key_data['test_result']:
                    key_data['test_result'] = json.loads(key_data['test_result'])
                return key_data
            return None
        except Exception as e:
            print(f"[DB ERROR] Failed to get API key: {e}")
            return None
        finally:
            if conn:
                conn.close()

    def update_api_key_test_result(self, key_id: int, is_valid: bool, test_result: Dict[str, Any]) -> bool:
        """Update the test result for an API key"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                UPDATE api_keys
                SET is_valid = ?, test_result = ?, last_tested = CURRENT_TIMESTAMP
                WHERE id = ?
            ''', (1 if is_valid else 0, json.dumps(test_result), key_id))

            conn.commit()
            return True
        except Exception as e:
            print(f"[DB ERROR] Failed to update API key test result: {e}")
            return False
        finally:
            if conn:
                conn.close()

    def delete_api_key(self, key_id: int) -> bool:
        """Delete an API key from the database"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
            conn.commit()
            return True
        except Exception as e:
            print(f"[DB ERROR] Failed to delete API key: {e}")
            return False
        finally:
            if conn:
                conn.close()

    def get_api_keys_summary(self) -> Dict[str, Any]:
        """Get summary statistics for API keys"""
        conn = None
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            # Count by type
            cursor.execute('''
                SELECT key_type, COUNT(*) as count,
                       SUM(CASE WHEN is_valid = 1 THEN 1 ELSE 0 END) as valid_count,
                       SUM(CASE WHEN is_valid = 0 THEN 1 ELSE 0 END) as invalid_count,
                       SUM(CASE WHEN is_valid IS NULL THEN 1 ELSE 0 END) as untested_count
                FROM api_keys
                GROUP BY key_type
                ORDER BY count DESC
            ''')

            by_type = {}
            for row in cursor.fetchall():
                by_type[row[0]] = {
                    'total': row[1],
                    'valid': row[2],
                    'invalid': row[3],
                    'untested': row[4]
                }

            # Total counts
            cursor.execute("SELECT COUNT(*) FROM api_keys")
            total = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM api_keys WHERE is_valid = 1")
            valid = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM api_keys WHERE is_valid = 0")
            invalid = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM api_keys WHERE is_valid IS NULL")
            untested = cursor.fetchone()[0]

            return {
                'total': total,
                'valid': valid,
                'invalid': invalid,
                'untested': untested,
                'by_type': by_type
            }
        except Exception as e:
            print(f"[DB ERROR] Failed to get API keys summary: {e}")
            return {'total': 0, 'valid': 0, 'invalid': 0, 'untested': 0, 'by_type': {}}
        finally:
            if conn:
                conn.close()


# Global database instance
db = DatabaseManager()

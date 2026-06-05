import json
import os
from datetime import datetime
from typing import List, Dict, Any, Optional
from contextlib import contextmanager
import threading

import psycopg2
from psycopg2 import pool
from psycopg2.extras import RealDictCursor

class DatabaseManager:
    def __init__(self):
        self.database_url = os.getenv('DATABASE_URL', 'postgresql://scanner:scanner_secret_2024@localhost:5432/deepweb_scanner')
        self.pool = None
        self.lock = threading.Lock()
        self._init_pool()
        self._init_db()

    def _init_pool(self):
        """Initialize connection pool"""
        try:
            self.pool = pool.ThreadedConnectionPool(
                minconn=2,
                maxconn=50,
                dsn=self.database_url
            )
            print("[DB] Connection pool initialized")
        except Exception as e:
            print(f"[DB ERROR] Failed to initialize pool: {e}")
            raise

    @contextmanager
    def _get_connection(self):
        """Get a connection from the pool with retry"""
        conn = None
        try:
            for attempt in range(3):
                try:
                    conn = self.pool.getconn()
                    break
                except pool.PoolError:
                    if attempt < 2:
                        import time
                        time.sleep(0.1 * (attempt + 1))
                    else:
                        raise
            yield conn
        finally:
            if conn:
                try:
                    self.pool.putconn(conn)
                except Exception:
                    pass

    def _init_db(self):
        """Initialize database tables"""
        with self._get_connection() as conn:
            try:
                cursor = conn.cursor()

                # Findings table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS findings (
                        id SERIAL PRIMARY KEY,
                        url TEXT NOT NULL UNIQUE,
                        ip TEXT NOT NULL,
                        category TEXT NOT NULL,
                        server_info TEXT,
                        title TEXT,
                        has_vulnerability BOOLEAN DEFAULT FALSE,
                        has_login_form BOOLEAN DEFAULT FALSE,
                        has_default_creds BOOLEAN DEFAULT FALSE,
                        has_secrets BOOLEAN DEFAULT FALSE,
                        vulnerabilities JSONB,
                        login_forms JSONB,
                        default_credentials JSONB,
                        secrets JSONB,
                        directory_listing JSONB,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')

                # Create indexes for faster queries
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_findings_ip ON findings(ip)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_findings_created_at ON findings(created_at DESC)')

                # Config files table – stores full raw content of interesting config/credential files
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS config_files (
                        id SERIAL PRIMARY KEY,
                        url TEXT NOT NULL UNIQUE,
                        filename TEXT NOT NULL,
                        category TEXT NOT NULL,
                        source_host TEXT,
                        content TEXT,
                        size_bytes INTEGER,
                        secrets JSONB,
                        has_secrets BOOLEAN DEFAULT FALSE,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_config_files_category ON config_files(category)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_config_files_created_at ON config_files(created_at DESC)')

                # Scan statistics table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS scan_stats (
                        id SERIAL PRIMARY KEY,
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
                        id SERIAL PRIMARY KEY,
                        started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        ended_at TIMESTAMP,
                        status TEXT DEFAULT 'running',
                        total_findings INTEGER DEFAULT 0
                    )
                ''')

                # Telegram tokens table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS telegram_tokens (
                        id SERIAL PRIMARY KEY,
                        token TEXT NOT NULL UNIQUE,
                        bot_username TEXT,
                        bot_id BIGINT,
                        bot_name TEXT,
                        capabilities JSONB,
                        added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_checked TIMESTAMP,
                        is_valid BOOLEAN DEFAULT TRUE,
                        notes TEXT
                    )
                ''')

                # Telegram messages table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS telegram_messages (
                        id SERIAL PRIMARY KEY,
                        token_id INTEGER REFERENCES telegram_tokens(id) ON DELETE CASCADE,
                        update_id BIGINT UNIQUE,
                        message_id BIGINT,
                        from_user_id BIGINT,
                        from_username TEXT,
                        from_first_name TEXT,
                        chat_id BIGINT,
                        chat_type TEXT,
                        chat_title TEXT,
                        message_text TEXT,
                        message_date BIGINT,
                        has_media BOOLEAN DEFAULT FALSE,
                        media_info JSONB,
                        media_path TEXT,
                        fetched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_telegram_messages_token_id ON telegram_messages(token_id)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_telegram_messages_date ON telegram_messages(message_date DESC)')

                # Add media columns if they don't exist (for existing databases)
                cursor.execute('''
                    DO $$
                    BEGIN
                        IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                                       WHERE table_name='telegram_messages' AND column_name='media_info') THEN
                            ALTER TABLE telegram_messages ADD COLUMN media_info JSONB;
                        END IF;
                        IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                                       WHERE table_name='telegram_messages' AND column_name='media_path') THEN
                            ALTER TABLE telegram_messages ADD COLUMN media_path TEXT;
                        END IF;
                    END $$;
                ''')

                # API Keys table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS api_keys (
                        id SERIAL PRIMARY KEY,
                        key_type TEXT NOT NULL,
                        key_value TEXT NOT NULL,
                        key_name TEXT,
                        is_valid BOOLEAN DEFAULT NULL,
                        test_result JSONB,
                        source TEXT,
                        found_at TEXT,
                        added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_tested TIMESTAMP,
                        notes TEXT,
                        UNIQUE(key_type, key_value)
                    )
                ''')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_api_keys_type ON api_keys(key_type)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_api_keys_valid ON api_keys(is_valid)')

                # Password hashes table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS password_hashes (
                        id SERIAL PRIMARY KEY,
                        hash_type TEXT NOT NULL,
                        hash_value TEXT NOT NULL,
                        username TEXT,
                        plaintext TEXT,
                        is_cracked BOOLEAN DEFAULT FALSE,
                        source TEXT,
                        found_at TEXT,
                        added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        cracked_at TIMESTAMP,
                        notes TEXT,
                        UNIQUE(hash_type, hash_value)
                    )
                ''')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_password_hashes_type ON password_hashes(hash_type)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_password_hashes_cracked ON password_hashes(is_cracked)')

                # System logs table for error tracking
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS system_logs (
                        id SERIAL PRIMARY KEY,
                        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        level TEXT NOT NULL,
                        component TEXT NOT NULL,
                        message TEXT NOT NULL,
                        details TEXT,
                        ip_range TEXT,
                        error_type TEXT
                    )
                ''')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON system_logs(timestamp DESC)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_level ON system_logs(level)')
                cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_component ON system_logs(component)')

                conn.commit()
                print("[DB] Tables initialized successfully")
            except Exception as e:
                conn.rollback()
                print(f"[DB ERROR] Failed to initialize tables: {e}")
                raise

    def save_finding(self, finding: Dict[str, Any]) -> bool:
        """Save a finding to the database"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                cursor.execute('''
                    INSERT INTO findings (
                        url, ip, category, server_info, title,
                        has_vulnerability, has_login_form, has_default_creds, has_secrets,
                        vulnerabilities, login_forms, default_credentials, secrets,
                        directory_listing
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (url) DO UPDATE SET
                        ip = EXCLUDED.ip,
                        category = EXCLUDED.category,
                        server_info = EXCLUDED.server_info,
                        title = EXCLUDED.title,
                        has_vulnerability = EXCLUDED.has_vulnerability,
                        has_login_form = EXCLUDED.has_login_form,
                        has_default_creds = EXCLUDED.has_default_creds,
                        has_secrets = EXCLUDED.has_secrets,
                        vulnerabilities = EXCLUDED.vulnerabilities,
                        login_forms = EXCLUDED.login_forms,
                        default_credentials = EXCLUDED.default_credentials,
                        secrets = EXCLUDED.secrets,
                        directory_listing = EXCLUDED.directory_listing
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

    def get_all_findings(self, limit: Optional[int] = None, offset: int = 0,
                        category: Optional[str] = None, search: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve all findings from database with optional search filter"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)

                query = "SELECT * FROM findings"
                params = []
                conditions = []

                if category:
                    conditions.append("category = %s")
                    params.append(category)

                if search:
                    # Search in url, title, and server_info
                    conditions.append("(url ILIKE %s OR title ILIKE %s OR server_info ILIKE %s)")
                    search_pattern = f"%{search}%"
                    params.extend([search_pattern, search_pattern, search_pattern])

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY created_at DESC"

                if limit:
                    query += " LIMIT %s OFFSET %s"
                    params.extend([limit, offset])

                cursor.execute(query, params)
                rows = cursor.fetchall()

                return [dict(row) for row in rows]
        except Exception as e:
            print(f"[DB ERROR] Failed to retrieve findings: {e}")
            return []

    def get_findings_count(self, category: Optional[str] = None, search: Optional[str] = None) -> int:
        """Get total count of findings with optional search filter"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                query = "SELECT COUNT(*) FROM findings"
                params = []
                conditions = []

                if category:
                    conditions.append("category = %s")
                    params.append(category)

                if search:
                    conditions.append("(url ILIKE %s OR title ILIKE %s OR server_info ILIKE %s)")
                    search_pattern = f"%{search}%"
                    params.extend([search_pattern, search_pattern, search_pattern])

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                cursor.execute(query, params)
                return cursor.fetchone()[0]
        except Exception as e:
            print(f"[DB ERROR] Failed to get findings count: {e}")
            return 0

    def update_scan_stats(self, stats: Dict[str, Any]) -> bool:
        """Update scan statistics"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                cursor.execute("SELECT id FROM scan_stats ORDER BY id DESC LIMIT 1")
                row = cursor.fetchone()

                if row:
                    cursor.execute('''
                        UPDATE scan_stats SET
                            total_checked = %s,
                            open_ports = %s,
                            findings_count = %s,
                            current_ip_range = %s,
                            current_ip = %s,
                            updated_at = CURRENT_TIMESTAMP
                        WHERE id = %s
                    ''', (
                        stats.get('total_checked', 0),
                        stats.get('open_ports', 0),
                        stats.get('findings', 0),
                        stats.get('current_ip_range'),
                        stats.get('current_ip'),
                        row[0]
                    ))
                else:
                    cursor.execute('''
                        INSERT INTO scan_stats (
                            total_checked, open_ports, findings_count,
                            current_ip_range, current_ip, started_at
                        ) VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP)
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

    def get_scan_stats(self) -> Dict[str, Any]:
        """Get current scan statistics"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)
                cursor.execute("SELECT * FROM scan_stats ORDER BY id DESC LIMIT 1")
                row = cursor.fetchone()
                return dict(row) if row else {}
        except Exception as e:
            print(f"[DB ERROR] Failed to get scan stats: {e}")
            return {}

    def clear_findings(self) -> bool:
        """Clear all findings"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM findings")
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to clear findings: {e}")
            return False

    # ------------------------------------------------------------------ #
    #  Config files                                                        #
    # ------------------------------------------------------------------ #

    def save_config_file(self, url: str, filename: str, category: str,
                         source_host: str, content: str,
                         secrets: dict = None) -> bool:
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                has_secrets = bool(secrets and secrets.get('findings'))
                cursor.execute('''
                    INSERT INTO config_files
                        (url, filename, category, source_host, content, size_bytes, secrets, has_secrets)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (url) DO UPDATE SET
                        content      = EXCLUDED.content,
                        size_bytes   = EXCLUDED.size_bytes,
                        secrets      = EXCLUDED.secrets,
                        has_secrets  = EXCLUDED.has_secrets
                ''', (
                    url, filename, category, source_host,
                    content[:500_000],          # hard cap – avoid huge blobs
                    len(content.encode()),
                    json.dumps(secrets) if secrets else None,
                    has_secrets,
                ))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to save config file {url}: {e}")
            return False

    def get_config_files(self, limit: int = 200) -> list:
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id, url, filename, category, source_host,
                           content, size_bytes, secrets, has_secrets, created_at
                    FROM config_files
                    ORDER BY created_at DESC
                    LIMIT %s
                ''', (limit,))
                rows = cursor.fetchall()
                return [{
                    'id': r[0], 'url': r[1], 'filename': r[2],
                    'category': r[3], 'source_host': r[4],
                    'content': r[5], 'size_bytes': r[6],
                    'secrets': r[7], 'has_secrets': r[8],
                    'created_at': r[9].isoformat() if r[9] else None,
                } for r in rows]
        except Exception as e:
            print(f"[DB ERROR] get_config_files: {e}")
            return []

    def get_credentials(self) -> list:
        """Return all findings that have default_credentials set."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT url, ip, server_info, title, default_credentials, created_at
                    FROM findings
                    WHERE has_default_creds = TRUE
                    ORDER BY created_at DESC
                ''')
                rows = cursor.fetchall()
                return [{
                    'url': r[0], 'ip': r[1], 'server': r[2], 'title': r[3],
                    'credentials': r[4],
                    'found_at': r[5].isoformat() if r[5] else None,
                } for r in rows]
        except Exception as e:
            print(f"[DB ERROR] get_credentials: {e}")
            return []

    def get_categories_summary(self) -> Dict[str, int]:
        """Get count of findings per category"""
        try:
            with self._get_connection() as conn:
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

    # ========================================================================
    # Telegram Token Management
    # ========================================================================

    def save_telegram_token(self, token: str, bot_info: Dict[str, Any], capabilities: Dict[str, Any]) -> bool:
        """Save a Telegram bot token"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO telegram_tokens
                    (token, bot_username, bot_id, bot_name, capabilities, last_checked, is_valid)
                    VALUES (%s, %s, %s, %s, %s, CURRENT_TIMESTAMP, TRUE)
                    ON CONFLICT (token) DO UPDATE SET
                        bot_username = EXCLUDED.bot_username,
                        bot_id = EXCLUDED.bot_id,
                        bot_name = EXCLUDED.bot_name,
                        capabilities = EXCLUDED.capabilities,
                        last_checked = CURRENT_TIMESTAMP,
                        is_valid = TRUE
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

    def get_telegram_tokens(self) -> List[Dict[str, Any]]:
        """Get all stored Telegram tokens with message counts"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)
                cursor.execute('''
                    SELECT t.*,
                           COALESCE(m.message_count, 0) as message_count,
                           COALESCE(m.media_count, 0) as media_count
                    FROM telegram_tokens t
                    LEFT JOIN (
                        SELECT token_id,
                               COUNT(*) as message_count,
                               SUM(CASE WHEN has_media THEN 1 ELSE 0 END) as media_count
                        FROM telegram_messages
                        GROUP BY token_id
                    ) m ON t.id = m.token_id
                    ORDER BY t.added_at DESC
                ''')
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] Failed to get telegram tokens: {e}")
            return []

    def get_telegram_token_by_id(self, token_id: int) -> Optional[Dict[str, Any]]:
        """Get a specific Telegram token by ID (includes full token)"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)
                cursor.execute("SELECT * FROM telegram_tokens WHERE id = %s", (token_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            print(f"[DB ERROR] Failed to get telegram token: {e}")
            return None

    def get_telegram_token_value(self, token_id: int) -> Optional[str]:
        """Get the raw token value for a specific token ID"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT token FROM telegram_tokens WHERE id = %s", (token_id,))
                row = cursor.fetchone()
                return row[0] if row else None
        except Exception as e:
            print(f"[DB ERROR] Failed to get telegram token value: {e}")
            return None

    def get_telegram_tokens_with_values(self) -> List[Dict[str, Any]]:
        """Return all tokens including the full unmasked token value (for internal use only)."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT id, token, bot_username FROM telegram_tokens ORDER BY id")
                return [{'id': r[0], 'token': r[1], 'bot_username': r[2]} for r in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] get_telegram_tokens_with_values: {e}")
            return []

    def delete_telegram_token(self, token_id: int) -> bool:
        """Delete a Telegram token and its messages"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM telegram_tokens WHERE id = %s", (token_id,))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to delete telegram token: {e}")
            return False

    def save_telegram_messages(self, token_id: int, messages: List[Dict[str, Any]]) -> int:
        """Save Telegram messages to database"""
        saved_count = 0
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                for msg in messages:
                    try:
                        has_media = msg.get('has_photo') or msg.get('has_document') or msg.get('has_video') or msg.get('has_audio')
                        media_info = msg.get('media_info')

                        cursor.execute('''
                            INSERT INTO telegram_messages
                            (token_id, update_id, message_id, from_user_id, from_username,
                             from_first_name, chat_id, chat_type, chat_title, message_text,
                             message_date, has_media, media_info)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (update_id) DO UPDATE SET
                                media_info = COALESCE(EXCLUDED.media_info, telegram_messages.media_info)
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
                            has_media,
                            json.dumps(media_info) if media_info else None
                        ))
                        if cursor.rowcount > 0:
                            saved_count += 1
                    except:
                        continue

                conn.commit()
                return saved_count
        except Exception as e:
            print(f"[DB ERROR] Failed to save telegram messages: {e}")
            return 0

    def update_telegram_message_media_path(self, message_id: int, media_path: str) -> bool:
        """Update the media_path for a downloaded media file"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE telegram_messages
                    SET media_path = %s
                    WHERE id = %s
                ''', (media_path, message_id))
                conn.commit()
                return cursor.rowcount > 0
        except Exception as e:
            print(f"[DB ERROR] Failed to update media path: {e}")
            return False

    def get_telegram_message_by_id(self, message_id: int) -> Optional[Dict[str, Any]]:
        """Get a single telegram message by database ID"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)
                cursor.execute('''
                    SELECT tm.*, tt.token
                    FROM telegram_messages tm
                    JOIN telegram_tokens tt ON tm.token_id = tt.id
                    WHERE tm.id = %s
                ''', (message_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            print(f"[DB ERROR] Failed to get telegram message: {e}")
            return None

    def get_telegram_messages(self, token_id: Optional[int] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Get Telegram messages from database"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)

                if token_id:
                    cursor.execute('''
                        SELECT * FROM telegram_messages
                        WHERE token_id = %s
                        ORDER BY message_date DESC
                        LIMIT %s
                    ''', (token_id, limit))
                else:
                    cursor.execute('''
                        SELECT * FROM telegram_messages
                        ORDER BY message_date DESC
                        LIMIT %s
                    ''', (limit,))

                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] Failed to get telegram messages: {e}")
            return []

    def get_telegram_feed(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Unified recent-message feed across all bots, with bot identity."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)
                cursor.execute('''
                    SELECT m.id, m.token_id, m.message_text, m.message_date,
                           m.from_username, m.from_first_name, m.chat_title, m.chat_type,
                           m.has_media, m.media_info, m.media_path, m.fetched_at,
                           t.bot_username, t.bot_name
                    FROM telegram_messages m
                    JOIN telegram_tokens t ON t.id = m.token_id
                    ORDER BY m.fetched_at DESC, m.message_date DESC
                    LIMIT %s
                ''', (limit,))
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] Failed to get telegram feed: {e}")
            return []

    # ========================================================================
    # API Keys Management
    # ========================================================================

    def save_api_key(self, key_type: str, key_value: str, key_name: str = None,
                     source: str = None, found_at: str = None, notes: str = None) -> bool:
        """Save an API key to the database"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO api_keys
                    (key_type, key_value, key_name, source, found_at, notes)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (key_type, key_value) DO UPDATE SET
                        key_name = COALESCE(EXCLUDED.key_name, api_keys.key_name),
                        source = COALESCE(EXCLUDED.source, api_keys.source),
                        found_at = COALESCE(EXCLUDED.found_at, api_keys.found_at),
                        notes = COALESCE(EXCLUDED.notes, api_keys.notes)
                ''', (key_type, key_value, key_name, source, found_at, notes))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to save API key: {e}")
            return False

    def get_api_keys(self, key_type: str = None, is_valid: bool = None) -> List[Dict[str, Any]]:
        """Get API keys from database with optional filters"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)

                query = "SELECT * FROM api_keys"
                params = []
                conditions = []

                if key_type:
                    conditions.append("key_type = %s")
                    params.append(key_type)

                if is_valid is not None:
                    conditions.append("is_valid = %s")
                    params.append(is_valid)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY added_at DESC"

                cursor.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] Failed to get API keys: {e}")
            return []

    def get_api_key_by_id(self, key_id: int) -> Optional[Dict[str, Any]]:
        """Get a specific API key by ID"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)
                cursor.execute("SELECT * FROM api_keys WHERE id = %s", (key_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            print(f"[DB ERROR] Failed to get API key: {e}")
            return None

    def update_api_key_test_result(self, key_id: int, is_valid: bool, test_result: Dict[str, Any]) -> bool:
        """Update the test result for an API key"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE api_keys
                    SET is_valid = %s, test_result = %s, last_tested = CURRENT_TIMESTAMP
                    WHERE id = %s
                ''', (is_valid, json.dumps(test_result), key_id))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to update API key test result: {e}")
            return False

    def update_api_key_type(self, key_id: int, key_type: str) -> bool:
        """Update the type of an API key"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('UPDATE api_keys SET key_type = %s WHERE id = %s', (key_type, key_id))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to update API key type: {e}")
            return False

    def delete_api_key(self, key_id: int) -> bool:
        """Delete an API key from the database"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM api_keys WHERE id = %s", (key_id,))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to delete API key: {e}")
            return False

    def get_api_keys_summary(self) -> Dict[str, Any]:
        """Get summary statistics for API keys"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                cursor.execute('''
                    SELECT key_type, COUNT(*) as count,
                           SUM(CASE WHEN is_valid = TRUE THEN 1 ELSE 0 END) as valid_count,
                           SUM(CASE WHEN is_valid = FALSE THEN 1 ELSE 0 END) as invalid_count,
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

                cursor.execute("SELECT COUNT(*) FROM api_keys")
                total = cursor.fetchone()[0]

                cursor.execute("SELECT COUNT(*) FROM api_keys WHERE is_valid = TRUE")
                valid = cursor.fetchone()[0]

                cursor.execute("SELECT COUNT(*) FROM api_keys WHERE is_valid = FALSE")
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

    # ========================================================================
    # Password Hash Management
    # ========================================================================

    def save_password_hash(self, hash_type: str, hash_value: str, username: str = None,
                           source: str = None, found_at: str = None, notes: str = None) -> bool:
        """Save a password hash to the database"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO password_hashes
                    (hash_type, hash_value, username, source, found_at, notes)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (hash_type, hash_value) DO NOTHING
                ''', (hash_type, hash_value, username, source, found_at, notes))
                conn.commit()
                return cursor.rowcount > 0
        except Exception as e:
            print(f"[DB ERROR] Failed to save password hash: {e}")
            return False

    def get_password_hashes(self, hash_type: str = None, is_cracked: bool = None) -> List[Dict[str, Any]]:
        """Get password hashes from database with optional filters"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)

                query = "SELECT * FROM password_hashes"
                params = []
                conditions = []

                if hash_type:
                    conditions.append("hash_type = %s")
                    params.append(hash_type)

                if is_cracked is not None:
                    conditions.append("is_cracked = %s")
                    params.append(is_cracked)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY added_at DESC"

                cursor.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] Failed to get password hashes: {e}")
            return []

    def get_password_hash_by_id(self, hash_id: int) -> Optional[Dict[str, Any]]:
        """Get a specific password hash by ID"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)
                cursor.execute("SELECT * FROM password_hashes WHERE id = %s", (hash_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            print(f"[DB ERROR] Failed to get password hash: {e}")
            return None

    def update_password_hash_cracked(self, hash_id: int, plaintext: str) -> bool:
        """Mark a password hash as cracked and store the plaintext"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    UPDATE password_hashes
                    SET is_cracked = TRUE, plaintext = %s, cracked_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                ''', (plaintext, hash_id))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to update password hash: {e}")
            return False

    def delete_password_hash(self, hash_id: int) -> bool:
        """Delete a password hash from the database"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM password_hashes WHERE id = %s", (hash_id,))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to delete password hash: {e}")
            return False

    def get_password_hashes_summary(self) -> Dict[str, Any]:
        """Get summary statistics for password hashes"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                cursor.execute('''
                    SELECT hash_type, COUNT(*) as count,
                           SUM(CASE WHEN is_cracked = TRUE THEN 1 ELSE 0 END) as cracked_count
                    FROM password_hashes
                    GROUP BY hash_type
                    ORDER BY count DESC
                ''')

                by_type = {}
                for row in cursor.fetchall():
                    by_type[row[0]] = {
                        'total': row[1],
                        'cracked': row[2],
                        'uncracked': row[1] - row[2]
                    }

                cursor.execute("SELECT COUNT(*) FROM password_hashes")
                total = cursor.fetchone()[0]

                cursor.execute("SELECT COUNT(*) FROM password_hashes WHERE is_cracked = TRUE")
                cracked = cursor.fetchone()[0]

                return {
                    'total': total,
                    'cracked': cracked,
                    'uncracked': total - cracked,
                    'by_type': by_type
                }
        except Exception as e:
            print(f"[DB ERROR] Failed to get password hashes summary: {e}")
            return {'total': 0, 'cracked': 0, 'uncracked': 0, 'by_type': {}}

    def export_hashes_for_cracking(self, hash_type: str = None) -> str:
        """Export hashes in a format suitable for hashcat/john"""
        hashes = self.get_password_hashes(hash_type=hash_type, is_cracked=False)
        lines = []
        for h in hashes:
            if h.get('username'):
                lines.append(f"{h['username']}:{h['hash_value']}")
            else:
                lines.append(h['hash_value'])
        return '\n'.join(lines)

    # ========================================================================
    # System Logging
    # ========================================================================

    _log_count = 0
    _log_skip_threshold = 100  # After this many logs per session, only log every 10th

    def log(self, level: str, component: str, message: str, details: str = None,
            ip_range: str = None, error_type: str = None) -> bool:
        """Save a log entry to the database with throttling to protect connection pool"""
        DatabaseManager._log_count += 1
        # Throttle non-critical logs to avoid exhausting the connection pool
        if level != 'ERROR' and DatabaseManager._log_count > self._log_skip_threshold:
            if DatabaseManager._log_count % 10 != 0:
                return True

        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO system_logs (level, component, message, details, ip_range, error_type)
                    VALUES (%s, %s, %s, %s, %s, %s)
                ''', (level, component, message, details, ip_range, error_type))
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to save log: {e}")
            return False

    def log_error(self, component: str, message: str, details: str = None,
                  ip_range: str = None, error_type: str = None) -> bool:
        """Log an error"""
        print(f"[ERROR] [{component}] {message}")
        return self.log('ERROR', component, message, details, ip_range, error_type)

    def log_warning(self, component: str, message: str, details: str = None,
                    ip_range: str = None) -> bool:
        """Log a warning"""
        print(f"[WARNING] [{component}] {message}")
        return self.log('WARNING', component, message, details, ip_range)

    def log_info(self, component: str, message: str, details: str = None,
                 ip_range: str = None) -> bool:
        """Log an info message"""
        return self.log('INFO', component, message, details, ip_range)

    def get_logs(self, level: str = None, component: str = None, limit: int = 100,
                 offset: int = 0) -> List[Dict[str, Any]]:
        """Retrieve system logs with optional filtering"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor(cursor_factory=RealDictCursor)

                query = "SELECT * FROM system_logs"
                params = []
                conditions = []

                if level:
                    conditions.append("level = %s")
                    params.append(level)

                if component:
                    conditions.append("component = %s")
                    params.append(component)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY timestamp DESC"

                if limit:
                    query += " LIMIT %s OFFSET %s"
                    params.extend([limit, offset])

                cursor.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            print(f"[DB ERROR] Failed to retrieve logs: {e}")
            return []

    def get_logs_count(self, level: str = None, component: str = None) -> int:
        """Get total count of logs with optional filtering"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                query = "SELECT COUNT(*) FROM system_logs"
                params = []
                conditions = []

                if level:
                    conditions.append("level = %s")
                    params.append(level)

                if component:
                    conditions.append("component = %s")
                    params.append(component)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                cursor.execute(query, params)
                return cursor.fetchone()[0]
        except Exception as e:
            print(f"[DB ERROR] Failed to get logs count: {e}")
            return 0

    def get_logs_summary(self) -> Dict[str, Any]:
        """Get summary of logs by level and component"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                # By level
                cursor.execute('''
                    SELECT level, COUNT(*) as count FROM system_logs
                    GROUP BY level ORDER BY count DESC
                ''')
                by_level = {row[0]: row[1] for row in cursor.fetchall()}

                # By component
                cursor.execute('''
                    SELECT component, COUNT(*) as count FROM system_logs
                    GROUP BY component ORDER BY count DESC
                ''')
                by_component = {row[0]: row[1] for row in cursor.fetchall()}

                # Recent errors (last 24 hours)
                cursor.execute('''
                    SELECT COUNT(*) FROM system_logs
                    WHERE level = 'ERROR' AND timestamp > NOW() - INTERVAL '24 hours'
                ''')
                recent_errors = cursor.fetchone()[0]

                return {
                    'by_level': by_level,
                    'by_component': by_component,
                    'recent_errors_24h': recent_errors,
                    'total': sum(by_level.values()) if by_level else 0
                }
        except Exception as e:
            print(f"[DB ERROR] Failed to get logs summary: {e}")
            return {'by_level': {}, 'by_component': {}, 'recent_errors_24h': 0, 'total': 0}

    def clear_logs(self, older_than_days: int = None) -> bool:
        """Clear logs, optionally only those older than X days"""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                if older_than_days:
                    cursor.execute(
                        "DELETE FROM system_logs WHERE timestamp < NOW() - INTERVAL '%s days'",
                        (older_than_days,)
                    )
                else:
                    cursor.execute("DELETE FROM system_logs")
                conn.commit()
                return True
        except Exception as e:
            print(f"[DB ERROR] Failed to clear logs: {e}")
            return False


# Global database instance
db = DatabaseManager()

#!/usr/bin/env python3
"""
Migration script to move data from SQLite to PostgreSQL.
Run this after starting the PostgreSQL container but before regular use.

Usage:
    python migrate_to_postgres.py
"""

import sqlite3
import psycopg2
from psycopg2.extras import execute_values
import json
import os
import sys

# Configuration
SQLITE_PATH = "data/scanner.db"
POSTGRES_URL = os.getenv('DATABASE_URL', 'postgresql://scanner:scanner_secret_2024@localhost:5432/deepweb_scanner')


def get_sqlite_connection():
    """Connect to SQLite database"""
    if not os.path.exists(SQLITE_PATH):
        print(f"[ERROR] SQLite database not found at {SQLITE_PATH}")
        return None
    conn = sqlite3.connect(SQLITE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_postgres_connection():
    """Connect to PostgreSQL database"""
    return psycopg2.connect(POSTGRES_URL)


def migrate_findings(sqlite_conn, pg_conn):
    """Migrate findings table"""
    print("[MIGRATE] Migrating findings...")

    sqlite_cursor = sqlite_conn.cursor()
    sqlite_cursor.execute("SELECT * FROM findings")
    rows = sqlite_cursor.fetchall()

    if not rows:
        print("[MIGRATE] No findings to migrate")
        return 0

    pg_cursor = pg_conn.cursor()

    count = 0
    for row in rows:
        try:
            pg_cursor.execute('''
                INSERT INTO findings (
                    url, ip, category, server_info, title,
                    has_vulnerability, has_login_form, has_default_creds, has_secrets,
                    vulnerabilities, login_forms, default_credentials, secrets,
                    directory_listing, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (url) DO NOTHING
            ''', (
                row['url'],
                row['ip'],
                row['category'],
                row['server_info'],
                row['title'],
                bool(row['has_vulnerability']) if row['has_vulnerability'] is not None else False,
                bool(row['has_login_form']) if row['has_login_form'] is not None else False,
                bool(row['has_default_creds']) if row['has_default_creds'] is not None else False,
                bool(row['has_secrets']) if row['has_secrets'] is not None else False,
                row['vulnerabilities'],
                row['login_forms'],
                row['default_credentials'],
                row['secrets'],
                row['directory_listing'],
                row['created_at']
            ))
            pg_conn.commit()  # Commit after each row to avoid transaction issues
            count += 1
        except Exception as e:
            pg_conn.rollback()  # Rollback failed transaction
            print(f"[WARN] Failed to migrate finding {row['url']}: {e}")

    print(f"[MIGRATE] Migrated {count} findings")
    return count


def migrate_telegram_tokens(sqlite_conn, pg_conn):
    """Migrate telegram_tokens table"""
    print("[MIGRATE] Migrating telegram tokens...")

    sqlite_cursor = sqlite_conn.cursor()
    sqlite_cursor.execute("SELECT * FROM telegram_tokens")
    rows = sqlite_cursor.fetchall()

    if not rows:
        print("[MIGRATE] No telegram tokens to migrate")
        return 0

    pg_cursor = pg_conn.cursor()

    count = 0
    id_mapping = {}  # Map old IDs to new IDs

    for row in rows:
        try:
            pg_cursor.execute('''
                INSERT INTO telegram_tokens (
                    token, bot_username, bot_id, bot_name, capabilities,
                    added_at, last_checked, is_valid, notes
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (token) DO UPDATE SET
                    bot_username = EXCLUDED.bot_username
                RETURNING id
            ''', (
                row['token'],
                row['bot_username'],
                row['bot_id'],
                row['bot_name'],
                row['capabilities'],
                row['added_at'],
                row['last_checked'],
                bool(row['is_valid']) if row['is_valid'] is not None else True,
                row['notes']
            ))
            new_id = pg_cursor.fetchone()[0]
            id_mapping[row['id']] = new_id
            count += 1
        except Exception as e:
            print(f"[WARN] Failed to migrate telegram token {row['id']}: {e}")

    pg_conn.commit()
    print(f"[MIGRATE] Migrated {count} telegram tokens")
    return count, id_mapping


def migrate_telegram_messages(sqlite_conn, pg_conn, token_id_mapping):
    """Migrate telegram_messages table"""
    print("[MIGRATE] Migrating telegram messages...")

    sqlite_cursor = sqlite_conn.cursor()
    sqlite_cursor.execute("SELECT * FROM telegram_messages")
    rows = sqlite_cursor.fetchall()

    if not rows:
        print("[MIGRATE] No telegram messages to migrate")
        return 0

    pg_cursor = pg_conn.cursor()

    count = 0
    for row in rows:
        try:
            # Map old token_id to new token_id
            new_token_id = token_id_mapping.get(row['token_id'])
            if not new_token_id:
                continue

            pg_cursor.execute('''
                INSERT INTO telegram_messages (
                    token_id, update_id, message_id, from_user_id, from_username,
                    from_first_name, chat_id, chat_type, chat_title, message_text,
                    message_date, has_media, fetched_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (update_id) DO NOTHING
            ''', (
                new_token_id,
                row['update_id'],
                row['message_id'],
                row['from_user_id'],
                row['from_username'],
                row['from_first_name'],
                row['chat_id'],
                row['chat_type'],
                row['chat_title'],
                row['message_text'],
                row['message_date'],
                bool(row['has_media']) if row['has_media'] is not None else False,
                row['fetched_at']
            ))
            count += 1
        except Exception as e:
            print(f"[WARN] Failed to migrate telegram message {row['id']}: {e}")

    pg_conn.commit()
    print(f"[MIGRATE] Migrated {count} telegram messages")
    return count


def migrate_api_keys(sqlite_conn, pg_conn):
    """Migrate api_keys table"""
    print("[MIGRATE] Migrating API keys...")

    sqlite_cursor = sqlite_conn.cursor()
    sqlite_cursor.execute("SELECT * FROM api_keys")
    rows = sqlite_cursor.fetchall()

    if not rows:
        print("[MIGRATE] No API keys to migrate")
        return 0

    pg_cursor = pg_conn.cursor()

    count = 0
    for row in rows:
        try:
            pg_cursor.execute('''
                INSERT INTO api_keys (
                    key_type, key_value, key_name, is_valid, test_result,
                    source, found_at, added_at, last_tested, notes
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (key_type, key_value) DO NOTHING
            ''', (
                row['key_type'],
                row['key_value'],
                row['key_name'],
                bool(row['is_valid']) if row['is_valid'] is not None else None,
                row['test_result'],
                row['source'],
                row['found_at'],
                row['added_at'],
                row['last_tested'],
                row['notes']
            ))
            count += 1
        except Exception as e:
            print(f"[WARN] Failed to migrate API key {row['id']}: {e}")

    pg_conn.commit()
    print(f"[MIGRATE] Migrated {count} API keys")
    return count


def migrate_password_hashes(sqlite_conn, pg_conn):
    """Migrate password_hashes table"""
    print("[MIGRATE] Migrating password hashes...")

    sqlite_cursor = sqlite_conn.cursor()
    sqlite_cursor.execute("SELECT * FROM password_hashes")
    rows = sqlite_cursor.fetchall()

    if not rows:
        print("[MIGRATE] No password hashes to migrate")
        return 0

    pg_cursor = pg_conn.cursor()

    count = 0
    for row in rows:
        try:
            pg_cursor.execute('''
                INSERT INTO password_hashes (
                    hash_type, hash_value, username, plaintext, is_cracked,
                    source, found_at, added_at, cracked_at, notes
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (hash_type, hash_value) DO NOTHING
            ''', (
                row['hash_type'],
                row['hash_value'],
                row['username'],
                row['plaintext'],
                bool(row['is_cracked']) if row['is_cracked'] is not None else False,
                row['source'],
                row['found_at'],
                row['added_at'],
                row['cracked_at'],
                row['notes']
            ))
            count += 1
        except Exception as e:
            print(f"[WARN] Failed to migrate password hash {row['id']}: {e}")

    pg_conn.commit()
    print(f"[MIGRATE] Migrated {count} password hashes")
    return count


def migrate_scan_stats(sqlite_conn, pg_conn):
    """Migrate scan_stats table"""
    print("[MIGRATE] Migrating scan stats...")

    sqlite_cursor = sqlite_conn.cursor()
    sqlite_cursor.execute("SELECT * FROM scan_stats ORDER BY id DESC LIMIT 1")
    row = sqlite_cursor.fetchone()

    if not row:
        print("[MIGRATE] No scan stats to migrate")
        return 0

    pg_cursor = pg_conn.cursor()

    try:
        pg_cursor.execute('''
            INSERT INTO scan_stats (
                total_checked, open_ports, findings_count,
                current_ip_range, current_ip, started_at, updated_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s)
        ''', (
            row['total_checked'],
            row['open_ports'],
            row['findings_count'],
            row['current_ip_range'],
            row['current_ip'],
            row['started_at'],
            row['updated_at']
        ))
        pg_conn.commit()
        print("[MIGRATE] Migrated scan stats")
        return 1
    except Exception as e:
        print(f"[WARN] Failed to migrate scan stats: {e}")
        return 0


def main():
    print("=" * 60)
    print("SQLite to PostgreSQL Migration")
    print("=" * 60)

    # Check if SQLite database exists
    if not os.path.exists(SQLITE_PATH):
        print(f"[INFO] No SQLite database found at {SQLITE_PATH}")
        print("[INFO] Nothing to migrate - starting fresh with PostgreSQL")
        return 0

    # Connect to databases
    print("\n[CONNECT] Connecting to SQLite...")
    sqlite_conn = get_sqlite_connection()
    if not sqlite_conn:
        return 1

    print("[CONNECT] Connecting to PostgreSQL...")
    try:
        pg_conn = get_postgres_connection()
    except Exception as e:
        print(f"[ERROR] Failed to connect to PostgreSQL: {e}")
        return 1

    print("\n[MIGRATE] Starting migration...")

    try:
        # Migrate all tables
        migrate_findings(sqlite_conn, pg_conn)

        token_count, token_id_mapping = migrate_telegram_tokens(sqlite_conn, pg_conn)
        if token_id_mapping:
            migrate_telegram_messages(sqlite_conn, pg_conn, token_id_mapping)

        migrate_api_keys(sqlite_conn, pg_conn)
        migrate_password_hashes(sqlite_conn, pg_conn)
        migrate_scan_stats(sqlite_conn, pg_conn)

        print("\n" + "=" * 60)
        print("Migration completed successfully!")
        print("=" * 60)

        # Rename old SQLite database
        backup_path = SQLITE_PATH + ".backup"
        os.rename(SQLITE_PATH, backup_path)
        print(f"\n[INFO] Old SQLite database backed up to: {backup_path}")

    except Exception as e:
        print(f"\n[ERROR] Migration failed: {e}")
        pg_conn.rollback()
        return 1
    finally:
        sqlite_conn.close()
        pg_conn.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())

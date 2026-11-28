import sqlite3
import hashlib
import os
import binascii
from datetime import datetime
from pathlib import Path
from config import Config
from scanner.crypto import encrypt_credential, decrypt_credential

def get_db_connection():
    Path(Config.DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_password(password: str, salt: str = None) -> tuple[str, str]:
    """
    Hashes a password using PBKDF2-HMAC-SHA256 with 100,000 iterations and a 16-byte salt.
    Returns (hex_hash, hex_salt).
    """
    if not salt:
        salt_bytes = os.urandom(16)
        salt = binascii.hexlify(salt_bytes).decode("utf-8")
    else:
        salt_bytes = binascii.unhexlify(salt.encode("utf-8"))
    
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100000)
    pwd_hash = binascii.hexlify(key).decode("utf-8")
    return pwd_hash, salt

def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    """Verifies a password against the stored PBKDF2 hash and salt."""
    if not stored_hash or not salt or stored_hash.startswith("oauth_"):
        return False
    computed_hash, _ = hash_password(password, salt)
    return hashlib.sha256(computed_hash.encode()).hexdigest() == hashlib.sha256(stored_hash.encode()).hexdigest()

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Users Table (Dual Auth: Local Email/Password + Google OAuth 2.0)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT,
        salt TEXT,
        name TEXT,
        avatar_url TEXT,
        google_id TEXT UNIQUE,
        auth_provider TEXT DEFAULT 'local',
        role TEXT DEFAULT 'analyst',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_login TIMESTAMP
    )
    """)

    # 2. User Mailboxes Table (Envelope Encrypted Credentials for Mailbox Sync)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS user_mailboxes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        provider TEXT NOT NULL,
        email_address TEXT NOT NULL,
        encrypted_credentials TEXT NOT NULL,
        imap_host TEXT,
        imap_port INTEGER DEFAULT 993,
        is_active INTEGER DEFAULT 1,
        connected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_sync_at TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # 3. ScanHistory Table (Privacy: ZERO full body stored!)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        sender TEXT NOT NULL,
        sender_domain TEXT,
        subject TEXT NOT NULL,
        final_risk_score REAL NOT NULL,
        verdict TEXT NOT NULL,
        input_type TEXT NOT NULL,
        technical_score REAL DEFAULT 0,
        link_score REAL DEFAULT 0,
        ai_score REAL DEFAULT 0,
        override_applied INTEGER DEFAULT 0,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
    )
    """)

    # 4. ThreatIndicators Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS threat_indicators (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        indicator_type TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL,
        FOREIGN KEY(scan_id) REFERENCES scan_history(id) ON DELETE CASCADE
    )
    """)

    # 5. ReportedDomains Table (Local Blacklist / Threat Intel Feed)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS reported_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT UNIQUE NOT NULL,
        reason TEXT NOT NULL,
        reported_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        risk_level TEXT DEFAULT 'High',
        is_global INTEGER DEFAULT 1,
        user_id INTEGER,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # Ensure schema migrations if tables already existed with older schemas
    migrations = [
        ("users", "ALTER TABLE users ADD COLUMN username TEXT"),
        ("users", "ALTER TABLE users ADD COLUMN email TEXT"),
        ("users", "ALTER TABLE users ADD COLUMN salt TEXT"),
        ("users", "ALTER TABLE users ADD COLUMN name TEXT"),
        ("users", "ALTER TABLE users ADD COLUMN avatar_url TEXT"),
        ("users", "ALTER TABLE users ADD COLUMN google_id TEXT"),
        ("users", "ALTER TABLE users ADD COLUMN auth_provider TEXT DEFAULT 'local'"),
        ("users", "ALTER TABLE users ADD COLUMN last_login TIMESTAMP"),
        ("reported_domains", "ALTER TABLE reported_domains ADD COLUMN is_global INTEGER DEFAULT 1"),
        ("reported_domains", "ALTER TABLE reported_domains ADD COLUMN user_id INTEGER"),
        ("scan_history", "ALTER TABLE scan_history ADD COLUMN user_id INTEGER"),
        ("scan_history", "ALTER TABLE scan_history ADD COLUMN technical_score REAL DEFAULT 0"),
        ("scan_history", "ALTER TABLE scan_history ADD COLUMN link_score REAL DEFAULT 0"),
        ("scan_history", "ALTER TABLE scan_history ADD COLUMN ai_score REAL DEFAULT 0"),
        ("scan_history", "ALTER TABLE scan_history ADD COLUMN override_applied INTEGER DEFAULT 0"),
    ]
    for table, query in migrations:
        try:
            cursor.execute(query)
        except sqlite3.OperationalError:
            pass
    try:
        cursor.execute("UPDATE users SET email = username WHERE (email IS NULL OR email = '') AND username IS NOT NULL")
    except sqlite3.OperationalError:
        pass

    # Seed default analyst user if not exists
    cursor.execute("SELECT id FROM users WHERE email = ? OR username = ?", ("analyst@soc.security", "analyst@soc.security"))
    if not cursor.fetchone():
        p_hash, p_salt = hash_password("admin123")
        cursor.execute(
            """INSERT INTO users (username, email, password_hash, salt, name, role, auth_provider)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            ("analyst@soc.security", "analyst@soc.security", p_hash, p_salt, "SOC Security Analyst", "analyst", "local")
        )

    # Seed known threat domains / lookalikes (Global Threat Intelligence Feed)
    sample_blacklists = [
        ("arnazon.com", "Typosquatting lookalike targeting Amazon customers ('rn' simulates 'm')", "High"),
        ("paypai.com", "Typosquatting lookalike targeting PayPal (capital 'I' simulates lowercase 'l')", "High"),
        ("login-verify-account.xyz", "Credential harvesting portal identified in credential stuffing campaigns", "Critical"),
        ("darkmail.ru", "Known bulletproof mail exchanger hosting spear-phishing reply-to relays", "Critical"),
        ("security-update-microsoft365.online", "Fake Office 365 OAuth consent and token phishing portal", "High"),
        ("bank-auth-verify.top", "Banking credential phishing site targeting 2FA codes", "High"),
        ("urgent-wire-transfer.cc", "Business Email Compromise (BEC) wire redirection gateway", "High"),
        ("micros0ft.com", "Typosquatting lookalike replacing letter 'o' with digit '0'", "High")
    ]

    for domain, reason, risk in sample_blacklists:
        cursor.execute(
            """INSERT OR IGNORE INTO reported_domains (domain, reason, risk_level, is_global)
               VALUES (?, ?, ?, 1)""",
            (domain.lower(), reason, risk)
        )

    conn.commit()
    conn.close()

# ----------------- User Management -----------------

def create_user(email: str, password: str = None, name: str = None, auth_provider: str = "local", google_id: str = None, avatar_url: str = None) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor()
    email_clean = email.lower().strip()
    
    pwd_hash = None
    salt = None
    if password:
        pwd_hash, salt = hash_password(password)
    else:
        # OAuth / external accounts satisfy legacy NOT NULL constraint
        pwd_hash = f"oauth_{auth_provider}_{binascii.hexlify(os.urandom(16)).decode('utf-8')}"
        salt = binascii.hexlify(os.urandom(16)).decode("utf-8")
    
    display_name = name or email_clean.split("@")[0].title()

    cursor.execute("""
        INSERT INTO users (username, email, password_hash, salt, name, avatar_url, google_id, auth_provider)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (email_clean, email_clean, pwd_hash, salt, display_name, avatar_url, google_id, auth_provider))
    user_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return get_user_by_id(user_id)

def get_user_by_email(email: str) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor()
    clean_email = email.lower().strip()
    cursor.execute("SELECT * FROM users WHERE email = ? OR username = ?", (clean_email, clean_email))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_user_by_id(user_id: int) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, name, avatar_url, google_id, auth_provider, role, created_at, last_login FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_or_create_google_user(email: str, google_id: str, name: str, avatar_url: str) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor()
    clean_email = email.lower().strip()
    cursor.execute("SELECT * FROM users WHERE google_id = ? OR email = ? OR username = ?", (google_id, clean_email, clean_email))
    row = cursor.fetchone()
    
    if row:
        user = dict(row)
        # Update google_id and avatar if missing
        cursor.execute("""
            UPDATE users SET google_id = ?, avatar_url = COALESCE(?, avatar_url),
            name = COALESCE(?, name), last_login = CURRENT_TIMESTAMP WHERE id = ?
        """, (google_id, avatar_url, name, user["id"]))
        conn.commit()
        conn.close()
        return get_user_by_id(user["id"])
    else:
        conn.close()
        return create_user(
            email=email,
            password=None,
            name=name,
            auth_provider="google",
            google_id=google_id,
            avatar_url=avatar_url
        )

def update_user_last_login(user_id: int):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

# ----------------- User Mailboxes (Encrypted) -----------------

def add_user_mailbox(user_id: int, provider: str, email_address: str, plaintext_creds: str, imap_host: str = None, imap_port: int = 993) -> int:
    """Stores mailbox with Envelope Encryption (AES-256-GCM). Plaintext is never saved."""
    encrypted_creds = encrypt_credential(plaintext_creds)
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Check if mailbox already connected for this user
    cursor.execute("SELECT id FROM user_mailboxes WHERE user_id = ? AND email_address = ?", (user_id, email_address.lower().strip()))
    existing = cursor.fetchone()
    if existing:
        cursor.execute("""
            UPDATE user_mailboxes 
            SET encrypted_credentials = ?, imap_host = ?, imap_port = ?, is_active = 1, connected_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (encrypted_creds, imap_host, imap_port, existing["id"]))
        mb_id = existing["id"]
    else:
        cursor.execute("""
            INSERT INTO user_mailboxes (user_id, provider, email_address, encrypted_credentials, imap_host, imap_port)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (user_id, provider, email_address.lower().strip(), encrypted_creds, imap_host, imap_port))
        mb_id = cursor.lastrowid
        
    conn.commit()
    conn.close()
    return mb_id

def get_user_mailboxes(user_id: int) -> list:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, user_id, provider, email_address, imap_host, imap_port, is_active, connected_at, last_sync_at
        FROM user_mailboxes WHERE user_id = ? ORDER BY connected_at DESC
    """, (user_id,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_mailbox_with_decrypted_creds(mailbox_id: int, user_id: int = None) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor()
    if user_id:
        cursor.execute("SELECT * FROM user_mailboxes WHERE id = ? AND user_id = ?", (mailbox_id, user_id))
    else:
        cursor.execute("SELECT * FROM user_mailboxes WHERE id = ?", (mailbox_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    
    mb = dict(row)
    mb["credentials"] = decrypt_credential(mb["encrypted_credentials"])
    return mb

def delete_user_mailbox(mailbox_id: int, user_id: int) -> bool:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM user_mailboxes WHERE id = ? AND user_id = ?", (mailbox_id, user_id))
    affected = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return affected

# ----------------- Scan History & Audit Log -----------------

def save_scan_result(sender, subject, risk_score, verdict, input_type, technical_score, link_score, ai_score, indicators, override_applied=False, user_id=None):
    """
    Saves scan metadata and threat indicators adhering to Zero Body Storage policy.
    Raw email text is NOT saved.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # Extract domain from sender
    sender_domain = ""
    if "@" in sender:
        sender_domain = sender.split("@")[-1].strip().strip(">").strip()

    cursor.execute("""
        INSERT INTO scan_history (
            user_id, sender, sender_domain, subject, final_risk_score,
            verdict, input_type, technical_score, link_score, ai_score, override_applied
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id, sender, sender_domain, subject, risk_score,
        verdict, input_type, technical_score, link_score, ai_score, 1 if override_applied else 0
    ))
    scan_id = cursor.lastrowid

    for ind in indicators:
        cursor.execute("""
            INSERT INTO threat_indicators (scan_id, indicator_type, description, severity)
            VALUES (?, ?, ?, ?)
        """, (
            scan_id,
            ind.get("type", "General Threat"),
            ind.get("description", ""),
            ind.get("severity", "Medium")
        ))

    conn.commit()
    conn.close()
    return scan_id

def get_scan_history(limit=50, user_id=None):
    """Fetches scan history with tenant isolation. If user_id is provided, filters by user."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if user_id:
        cursor.execute("""
            SELECT h.*, COUNT(t.id) as threat_count
            FROM scan_history h
            LEFT JOIN threat_indicators t ON h.id = t.scan_id
            WHERE h.user_id = ?
            GROUP BY h.id
            ORDER BY h.scan_date DESC
            LIMIT ?
        """, (user_id, limit))
    else:
        cursor.execute("""
            SELECT h.*, COUNT(t.id) as threat_count
            FROM scan_history h
            LEFT JOIN threat_indicators t ON h.id = t.scan_id
            GROUP BY h.id
            ORDER BY h.scan_date DESC
            LIMIT ?
        """, (limit,))
    rows = cursor.fetchall()
    history = [dict(row) for row in rows]
    conn.close()
    return history

def clear_scan_history(user_id=None):
    """Purge scan records and threat indicators. Scoped to user_id if provided."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if user_id:
        cursor.execute("""
            DELETE FROM threat_indicators WHERE scan_id IN (
                SELECT id FROM scan_history WHERE user_id = ?
            )
        """, (user_id,))
        cursor.execute("DELETE FROM scan_history WHERE user_id = ?", (user_id,))
    else:
        cursor.execute("DELETE FROM threat_indicators")
        cursor.execute("DELETE FROM scan_history")
    conn.commit()
    conn.close()

def get_scan_details(scan_id, user_id=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    if user_id:
        cursor.execute("SELECT * FROM scan_history WHERE id = ? AND (user_id = ? OR user_id IS NULL)", (scan_id, user_id))
    else:
        cursor.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,))
    scan = cursor.fetchone()
    if not scan:
        conn.close()
        return None
    
    cursor.execute("SELECT * FROM threat_indicators WHERE scan_id = ?", (scan_id,))
    indicators = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    result = dict(scan)
    result["indicators"] = indicators
    return result

# ----------------- Threat DB (Reported Domains) -----------------

def get_reported_domains(user_id=None):
    """Returns global threat intelligence feed along with user's personal blacklist."""
    conn = get_db_connection()
    cursor = conn.cursor()
    if user_id:
        cursor.execute("""
            SELECT * FROM reported_domains 
            WHERE is_global = 1 OR user_id = ? 
            ORDER BY is_global DESC, reported_at DESC
        """, (user_id,))
    else:
        cursor.execute("SELECT * FROM reported_domains ORDER BY is_global DESC, reported_at DESC")
    domains = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return domains

def add_reported_domain(domain, reason, risk_level="High", is_global=False, user_id=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    domain = domain.lower().strip()
    cursor.execute("""
        INSERT OR REPLACE INTO reported_domains (domain, reason, risk_level, is_global, user_id, reported_at)
        VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    """, (domain, reason, risk_level, 1 if is_global else 0, user_id))
    conn.commit()
    conn.close()

def delete_reported_domain(domain_id, user_id=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    if user_id:
        # Non-admin users can only delete their own entries, not global feeds
        cursor.execute("DELETE FROM reported_domains WHERE id = ? AND (user_id = ? OR is_global = 0)", (domain_id, user_id))
    else:
        cursor.execute("DELETE FROM reported_domains WHERE id = ?", (domain_id,))
    conn.commit()
    conn.close()

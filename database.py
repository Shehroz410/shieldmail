import os
import json
import sqlite3
import hashlib
import binascii
import re
import uuid
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from config import Config
from scanner.crypto import encrypt_credential, decrypt_credential

# Try importing bcrypt for modern hashing
try:
    import bcrypt
    HAS_BCRYPT = True
except ImportError:
    HAS_BCRYPT = False

# Try importing psycopg2 for PostgreSQL (Supabase / Neon)
try:
    import psycopg2
    import psycopg2.extras
    HAS_PSYCOPG2 = True
except ImportError:
    HAS_PSYCOPG2 = False

def parse_timestamp(value):
    """Parse DB/API/email timestamps into an aware UTC datetime.

    SQLite CURRENT_TIMESTAMP and older ShieldMail rows are naive UTC
    strings (``YYYY-MM-DD HH:MM:SS``). Browsers parse those as local
    time, which shifted inbox rows by the user's UTC offset while
    manual rows already carried a ``Z`` suffix. Treat naive values as
    UTC here and always emit an explicit ``Z`` from the API.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text or text.lower() in ("recent", "none", "null"):
            return None
        dt = None
        iso_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            dt = datetime.fromisoformat(iso_text)
        except ValueError:
            try:
                dt = parsedate_to_datetime(text)
            except (TypeError, ValueError, IndexError, OverflowError):
                return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_timestamp(value):
    """Return an unambiguous ISO-8601 UTC timestamp (``...Z``) or None."""
    dt = parse_timestamp(value)
    if dt is None:
        return None
    return dt.isoformat().replace("+00:00", "Z")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def mailbox_scan_uid(user_id, external_message_id) -> str:
    """Deterministic scan UID for one mailbox message.

    Re-syncing/re-scanning the same Gmail/Outlook/IMAP message on any
    ephemeral instance produces the same UID, so the browser cache and
    server history de-duplicate it instead of adding a Log row per sync.
    """
    return str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"shieldmail:mailbox:{user_id}:{external_message_id}"))


def is_postgres() -> bool:
    return bool(Config.DATABASE_URL and Config.DATABASE_URL.startswith(("postgres://", "postgresql://")) and HAS_PSYCOPG2)

def get_db_connection():
    """
    Returns an active database connection.
    If DATABASE_URL is configured (Supabase/Neon) and psycopg2 is installed, connects to PostgreSQL.
    Otherwise connects to local SQLite (/tmp/email_scanner.db on Vercel or local root).
    """
    if is_postgres():
        try:
            # Fix postgres:// URL to postgresql:// if needed for newer psycopg2
            pg_url = Config.DATABASE_URL
            if pg_url.startswith("postgres://"):
                pg_url = "postgresql://" + pg_url[len("postgres://"):]
            
            # Ensure sslmode=require for cloud PostgreSQL (Neon, Supabase)
            if "?" not in pg_url and "sslmode=" not in pg_url:
                pg_url += "?sslmode=require"
            elif "sslmode=" not in pg_url:
                pg_url += "&sslmode=require"
                
            conn = psycopg2.connect(pg_url, cursor_factory=psycopg2.extras.RealDictCursor)
            return conn
        except Exception as e:
            print(f"[WARN] Failed to connect to PostgreSQL via DATABASE_URL ({e}). Falling back to SQLite.")

    # SQLite fallback
    Path(Config.DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def execute_sql(query: str, params=(), fetchone=False, fetchall=False, commit=True, return_lastrowid=False):
    """
    Unified SQL query executor supporting both SQLite and PostgreSQL.
    Automatically adapts placeholders (? -> %s for PostgreSQL).
    Returns list of dicts or single dict.
    """
    conn = get_db_connection()
    is_pg = hasattr(conn, "cursor_factory") # RealDictCursor for Postgres
    cursor = conn.cursor()
    
    # Adapt SQL query for Postgres if needed
    adapted_query = query
    if is_pg:
        # Replace ? with %s outside strings
        adapted_query = query.replace("?", "%s")
        # Replace AUTOINCREMENT with SERIAL / IDENTITY in CREATE TABLE if present
        adapted_query = adapted_query.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
        adapted_query = adapted_query.replace("INSERT OR IGNORE INTO", "INSERT INTO")
        adapted_query = adapted_query.replace("INSERT OR REPLACE INTO", "INSERT INTO")
        adapted_query = adapted_query.replace("date(scan_date)", "CAST(scan_date AS DATE)")
        if return_lastrowid and "RETURNING id" not in adapted_query:
            adapted_query += " RETURNING id"

    try:
        cursor.execute(adapted_query, params)
        last_id = None
        if return_lastrowid:
            if is_pg:
                res = cursor.fetchone()
                last_id = res["id"] if res else None
            else:
                last_id = cursor.lastrowid

        result = None
        if fetchone:
            row = cursor.fetchone()
            result = dict(row) if row else None
        elif fetchall:
            rows = cursor.fetchall()
            result = [dict(r) for r in rows]

        rowcount = cursor.rowcount
        if commit:
            conn.commit()

        if return_lastrowid:
            return last_id
        if not fetchone and not fetchall:
            return rowcount
        return result
    except Exception as e:
        if commit:
            try:
                conn.rollback()
            except Exception:
                pass
        raise e
    finally:
        cursor.close()
        conn.close()

# ----------------- Password Hashing (bcrypt + PBKDF2) -----------------

def hash_password(password: str, salt: str = None) -> tuple[str, str]:
    """
    Hashes a password using bcrypt if available, or PBKDF2-HMAC-SHA256 (100,000 iterations).
    Returns (hash_string, salt_string).
    """
    if HAS_BCRYPT:
        # bcrypt only uses the first 72 bytes (and newer versions raise on
        # longer input): pre-hash long passwords so they work and differ.
        if len(password.encode("utf-8")) > 72:
            password = hashlib.sha256(password.encode("utf-8")).hexdigest()
        salt_bytes = bcrypt.gensalt(rounds=12)
        pwd_hash = bcrypt.hashpw(password.encode("utf-8"), salt_bytes).decode("utf-8")
        return pwd_hash, salt_bytes.decode("utf-8")
    
    # NIST & OWASP Approved Fallback: PBKDF2-HMAC-SHA256 with 100,000 iterations
    if not salt:
        salt_bytes = os.urandom(16)
        salt = binascii.hexlify(salt_bytes).decode("utf-8")
    else:
        salt_bytes = binascii.unhexlify(salt.encode("utf-8"))
    
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 100000)
    pwd_hash = binascii.hexlify(key).decode("utf-8")
    return pwd_hash, salt

def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    """Verifies a password against stored bcrypt or PBKDF2 hash."""
    if not stored_hash or stored_hash.startswith("oauth_"):
        return False
    
    if stored_hash.startswith("$2b$") or stored_hash.startswith("$2a$"):
        if HAS_BCRYPT:
            try:
                if len(password.encode("utf-8")) > 72:
                    password = hashlib.sha256(password.encode("utf-8")).hexdigest()
                return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
            except Exception:
                return False
    
    # PBKDF2 verification
    if not salt:
        return False
    computed_hash, _ = hash_password(password, salt)
    return hashlib.sha256(computed_hash.encode()).hexdigest() == hashlib.sha256(stored_hash.encode()).hexdigest()

# ----------------- Database Initialization -----------------

def init_db():
    conn = get_db_connection()
    is_pg = hasattr(conn, "cursor_factory")
    cursor = conn.cursor()

    id_type = "SERIAL PRIMARY KEY" if is_pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
    timestamp_type = "TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP" if is_pg else "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"

    # 1. Users Table (Dual Auth: Local Email/Password + Google OAuth 2.0)
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS users (
        id {id_type},
        username TEXT,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT,
        salt TEXT,
        name TEXT,
        avatar_url TEXT,
        google_id TEXT UNIQUE,
        auth_provider TEXT DEFAULT 'local',
        role TEXT DEFAULT 'analyst',
        created_at {timestamp_type},
        last_login {timestamp_type}
    )
    """)

    # 2. User Mailboxes Table (Envelope Encrypted Credentials for Mailbox Sync)
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS user_mailboxes (
        id {id_type},
        user_id INTEGER NOT NULL,
        provider TEXT NOT NULL,
        email_address TEXT NOT NULL,
        encrypted_credentials TEXT NOT NULL,
        imap_host TEXT,
        imap_port INTEGER DEFAULT 993,
        is_active INTEGER DEFAULT 1,
        connected_at {timestamp_type},
        last_sync_at {timestamp_type},
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # 3. ScanHistory Table (ZERO BODY STORAGE: Email bodies are NEVER stored!)
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS scan_history (
        id {id_type},
        user_id INTEGER,
        scan_date {timestamp_type},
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
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS threat_indicators (
        id {id_type},
        scan_id INTEGER NOT NULL,
        indicator_type TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL,
        FOREIGN KEY(scan_id) REFERENCES scan_history(id) ON DELETE CASCADE
    )
    """)

    # 5. ReportedDomains Table (Global Feed vs Personal Blacklist)
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS reported_domains (
        id {id_type},
        domain TEXT NOT NULL,
        reason TEXT NOT NULL,
        reported_at {timestamp_type},
        risk_level TEXT DEFAULT 'High',
        is_global INTEGER DEFAULT 1,
        user_id INTEGER,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # 6. Synced Mailbox Message Metadata (ZERO BODY STORAGE: no body_text or body_html stored)
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS mailbox_messages (
        id {id_type},
        user_id INTEGER NOT NULL,
        mailbox_id INTEGER,
        external_message_id TEXT NOT NULL,
        provider TEXT DEFAULT 'gmail_oauth',
        sender TEXT NOT NULL,
        reply_to TEXT,
        subject TEXT NOT NULL,
        message_date TEXT,
        risk_score REAL DEFAULT 0,
        verdict TEXT,
        badges_json TEXT DEFAULT '[]',
        links_count INTEGER DEFAULT 0,
        attachments_json TEXT DEFAULT '[]',
        deep_scanned INTEGER DEFAULT 0,
        synced_at {timestamp_type},
        UNIQUE(user_id, external_message_id),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # 7. Trusted Sender Allowlist (per-user; mirrors personal blacklist)
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS trusted_senders (
        id {id_type},
        user_id INTEGER NOT NULL,
        entry TEXT NOT NULL,
        entry_type TEXT DEFAULT 'domain',
        reason TEXT DEFAULT 'Trusted sender',
        created_at {timestamp_type},
        UNIQUE(user_id, entry),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # 8. Manual bank-transfer payment requests (admin-approved plans)
    cursor.execute(f"""
    CREATE TABLE IF NOT EXISTS payment_requests (
        id {id_type},
        user_id INTEGER NOT NULL,
        plan TEXT NOT NULL,
        amount REAL NOT NULL,
        sender_name TEXT NOT NULL,
        transaction_id TEXT NOT NULL,
        note TEXT DEFAULT '',
        status TEXT DEFAULT 'pending',
        created_at {timestamp_type},
        reviewed_at TEXT,
        reviewed_by TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # Schema migrations for backward compatibility
    add_col = "ADD COLUMN IF NOT EXISTS" if is_pg else "ADD COLUMN"
    migrations = [
        ("users", f"ALTER TABLE users {add_col} username TEXT"),
        ("users", f"ALTER TABLE users {add_col} email TEXT"),
        ("users", f"ALTER TABLE users {add_col} salt TEXT"),
        ("users", f"ALTER TABLE users {add_col} name TEXT"),
        ("users", f"ALTER TABLE users {add_col} avatar_url TEXT"),
        ("users", f"ALTER TABLE users {add_col} google_id TEXT"),
        ("users", f"ALTER TABLE users {add_col} auth_provider TEXT DEFAULT 'local'"),
        ("users", f"ALTER TABLE users {add_col} last_login {timestamp_type}"),
        ("users", f"ALTER TABLE users {add_col} plan TEXT DEFAULT 'free'"),
        ("users", f"ALTER TABLE users {add_col} plan_expires_at TEXT"),
        ("user_mailboxes", f"ALTER TABLE user_mailboxes {add_col} last_sync_status TEXT"),
        ("user_mailboxes", f"ALTER TABLE user_mailboxes {add_col} last_sync_count INTEGER DEFAULT 0"),
        ("user_mailboxes", f"ALTER TABLE user_mailboxes {add_col} last_sync_error TEXT"),
        ("user_mailboxes", f"ALTER TABLE user_mailboxes {add_col} last_error_at {timestamp_type}"),
        ("reported_domains", f"ALTER TABLE reported_domains {add_col} is_global INTEGER DEFAULT 1"),
        ("reported_domains", f"ALTER TABLE reported_domains {add_col} user_id INTEGER"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} user_id INTEGER"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} technical_score REAL DEFAULT 0"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} link_score REAL DEFAULT 0"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} ai_score REAL DEFAULT 0"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} override_applied INTEGER DEFAULT 0"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} deep_scanned INTEGER DEFAULT 0"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} action TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} ai_summary TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} ai_analysis_json TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} action TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} scan_uid TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} external_message_id TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} message_id TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} message_date TEXT"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} message_id TEXT"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} deep_scanned_at TEXT"),
        ("threat_indicators", f"ALTER TABLE threat_indicators {add_col} rule_id TEXT"),
        ("threat_indicators", f"ALTER TABLE threat_indicators {add_col} weight INTEGER DEFAULT 0"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} spf_status TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} dkim_status TEXT"),
        ("scan_history", f"ALTER TABLE scan_history {add_col} dmarc_status TEXT"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} technical_score REAL"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} link_score REAL"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} ai_score REAL"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} indicators_json TEXT"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} spf_status TEXT"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} dkim_status TEXT"),
        ("mailbox_messages", f"ALTER TABLE mailbox_messages {add_col} dmarc_status TEXT"),
    ]
    for table, query in migrations:
        try:
            cursor.execute(query)
            conn.commit()
        except Exception:
            if not is_pg:
                pass
            else:
                try:
                    conn.rollback()
                except Exception:
                    pass
                conn.rollback()

    try:
        cursor.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_history_scan_uid "
            "ON scan_history(scan_uid)")
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_history_mailbox_identity "
            "ON scan_history(user_id, external_message_id)")
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass

    try:
        cursor.execute("UPDATE users SET email = username WHERE (email IS NULL OR email = '') AND username IS NOT NULL")
        conn.commit()
    except Exception:
        pass

    # Demo analyst user is opt-in only: seeding a known-password account by
    # default in a public repo is an open door. Set
    # SHIELDMAIL_SEED_DEMO_USER=true and SHIELDMAIL_DEMO_PASSWORD to enable.
    if os.environ.get("SHIELDMAIL_SEED_DEMO_USER", "").lower() == "true":
        demo_password = os.environ.get("SHIELDMAIL_DEMO_PASSWORD", "")
        if demo_password:
            cursor.execute("SELECT id FROM users WHERE email = ? OR username = ?" if not is_pg else "SELECT id FROM users WHERE email = %s OR username = %s", ("analyst@soc.security", "analyst@soc.security"))
            if not cursor.fetchone():
                p_hash, p_salt = hash_password(demo_password)
                ins_user = "INSERT INTO users (username, email, password_hash, salt, name, role, auth_provider) VALUES (?, ?, ?, ?, ?, ?, ?)"
                if is_pg:
                    ins_user = ins_user.replace("?", "%s")
                cursor.execute(ins_user, ("analyst@soc.security", "analyst@soc.security", p_hash, p_salt, "SOC Security Analyst", "analyst", "local"))
                conn.commit()

    # Seed known threat domains into GLOBAL feed only (is_global = 1, user_id = NULL)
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
        check_q = "SELECT id FROM reported_domains WHERE domain = ? AND is_global = 1" if not is_pg else "SELECT id FROM reported_domains WHERE domain = %s AND is_global = 1"
        cursor.execute(check_q, (domain.lower(),))
        if not cursor.fetchone():
            ins_dom = "INSERT INTO reported_domains (domain, reason, risk_level, is_global, user_id) VALUES (?, ?, ?, 1, NULL)"
            if is_pg:
                ins_dom = ins_dom.replace("?", "%s")
            cursor.execute(ins_dom, (domain.lower(), reason, risk))
            conn.commit()

    conn.commit()
    cursor.close()
    conn.close()

# ----------------- User Management -----------------

def create_user(email: str, password: str = None, name: str = None, auth_provider: str = "local", google_id: str = None, avatar_url: str = None) -> dict:
    email_clean = email.lower().strip()
    pwd_hash = None
    salt = None
    if password:
        pwd_hash, salt = hash_password(password)
    else:
        pwd_hash = f"oauth_{auth_provider}_{binascii.hexlify(os.urandom(16)).decode('utf-8')}"
        salt = binascii.hexlify(os.urandom(16)).decode("utf-8")
    
    display_name = name or email_clean.split("@")[0].title()
    query = """
        INSERT INTO users (username, email, password_hash, salt, name, avatar_url, google_id, auth_provider)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """
    user_id = execute_sql(query, (email_clean, email_clean, pwd_hash, salt, display_name, avatar_url, google_id, auth_provider), return_lastrowid=True)
    return get_user_by_id(user_id)

def get_user_by_email(email: str) -> dict:
    clean_email = email.lower().strip()
    return execute_sql("SELECT * FROM users WHERE email = ? OR username = ?", (clean_email, clean_email), fetchone=True)

def get_user_by_id(user_id: int) -> dict:
    return execute_sql(
        "SELECT id, username, email, name, avatar_url, google_id, auth_provider, role, created_at, last_login, plan, plan_expires_at FROM users WHERE id = ?",
        (user_id,), fetchone=True
    )

def get_or_create_google_user(email: str, google_id: str, name: str, avatar_url: str) -> dict:
    clean_email = email.lower().strip()
    user = execute_sql("SELECT * FROM users WHERE google_id = ? OR email = ? OR username = ?", (google_id, clean_email, clean_email), fetchone=True)
    if user:
        execute_sql("""
            UPDATE users SET google_id = ?, avatar_url = COALESCE(?, avatar_url),
            name = COALESCE(?, name), last_login = CURRENT_TIMESTAMP WHERE id = ?
        """, (google_id, avatar_url, name, user["id"]))
        return get_user_by_id(user["id"])
    else:
        return create_user(
            email=clean_email,
            password=None,
            name=name,
            auth_provider="google",
            google_id=google_id,
            avatar_url=avatar_url
        )

def update_user_last_login(user_id: int):
    execute_sql("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (user_id,))

# ----------------- Plans & Manual Payment Requests -----------------

def _payment_row(row):
    if not row:
        return None
    row = dict(row)
    for field in ("created_at", "reviewed_at"):
        row[field] = normalize_timestamp(row.get(field))
    if row.get("amount") is not None:
        amount = float(row["amount"])
        row["amount"] = int(amount) if amount.is_integer() else amount
    return row

def create_payment_request(user_id, plan, amount, sender_name,
                           transaction_id, note=""):
    request_id = execute_sql(
        """INSERT INTO payment_requests
           (user_id, plan, amount, sender_name, transaction_id, note, status)
           VALUES (?, ?, ?, ?, ?, ?, 'pending')""",
        (user_id, plan, amount, sender_name, transaction_id, note),
        return_lastrowid=True)
    return get_payment_request(request_id)

def get_payment_request(request_id):
    row = execute_sql(
        """SELECT pr.*, u.email AS user_email, u.name AS user_name
           FROM payment_requests pr JOIN users u ON u.id = pr.user_id
           WHERE pr.id = ?""", (request_id,), fetchone=True)
    return _payment_row(row)

def get_user_payment_requests(user_id, limit=20):
    rows = execute_sql(
        """SELECT pr.*, u.email AS user_email, u.name AS user_name
           FROM payment_requests pr JOIN users u ON u.id = pr.user_id
           WHERE pr.user_id = ? ORDER BY pr.id DESC LIMIT ?""",
        (user_id, int(limit)), fetchall=True) or []
    return [_payment_row(r) for r in rows]

def list_payment_requests(limit=200):
    rows = execute_sql(
        """SELECT pr.*, u.email AS user_email, u.name AS user_name
           FROM payment_requests pr JOIN users u ON u.id = pr.user_id
           ORDER BY CASE pr.status WHEN 'pending' THEN 0 ELSE 1 END,
                    pr.id DESC LIMIT ?""",
        (int(limit),), fetchall=True) or []
    return [_payment_row(r) for r in rows]

def list_users_with_plans(limit=500):
    rows = execute_sql(
        """SELECT id, email, name, role, auth_provider, created_at,
                  last_login, plan, plan_expires_at
           FROM users ORDER BY id DESC LIMIT ?""",
        (int(limit),), fetchall=True) or []
    for row in rows:
        for field in ("created_at", "last_login", "plan_expires_at"):
            row[field] = normalize_timestamp(row.get(field))
        row["plan"] = row.get("plan") or "free"
    return rows

def admin_payment_stats():
    users = list_users_with_plans(limit=100000)
    payments = list_payment_requests(limit=100000)
    now = datetime.now(timezone.utc)
    active_paid = 0
    for user in users:
        expiry = parse_timestamp(user.get("plan_expires_at"))
        if (user.get("plan") in ("pro", "business")
                and expiry and expiry > now):
            active_paid += 1
    return {
        "total_users": len(users),
        "pending_payments": sum(
            1 for p in payments if p.get("status") == "pending"),
        "active_paid_plans": active_paid,
        "approved_revenue": sum(
            float(p.get("amount") or 0) for p in payments
            if p.get("status") == "approved"),
    }

def review_payment_request(request_id, admin_email, approve=True):
    """Approve/reject once, atomically. Returns (request, outcome).

    outcome: 'approved'/'rejected' when this call transitioned the
    request, 'already_approved'/'already_rejected' for idempotent
    repeats, 'conflict' when the opposite decision already happened,
    or None when the request does not exist. Approving extends the
    user's plan by 30 days from max(now, current expiry).
    """
    conn = get_db_connection()
    is_pg = hasattr(conn, "cursor_factory")
    ph = "%s" if is_pg else "?"
    cursor = conn.cursor()
    try:
        cursor.execute(
            f"SELECT * FROM payment_requests WHERE id = {ph}",
            (request_id,))
        row = cursor.fetchone()
        if not row:
            conn.rollback()
            return None, None
        req = dict(row)
        status = req.get("status") or "pending"
        wanted = "approved" if approve else "rejected"
        if status == wanted:
            conn.rollback()
            return get_payment_request(request_id), f"already_{wanted}"
        if status != "pending":
            conn.rollback()
            return get_payment_request(request_id), "conflict"
        reviewed_at = utc_now_iso()
        cursor.execute(
            f"""UPDATE payment_requests
                SET status = {ph}, reviewed_at = {ph}, reviewed_by = {ph}
                WHERE id = {ph} AND status = 'pending'""",
            (wanted, reviewed_at, admin_email, request_id))
        if cursor.rowcount != 1:
            conn.rollback()
            current = get_payment_request(request_id)
            if current and current.get("status") == wanted:
                return current, f"already_{wanted}"
            return current, "conflict"
        if approve:
            cursor.execute(
                f"SELECT plan, plan_expires_at FROM users WHERE id = {ph}",
                (req["user_id"],))
            user = dict(cursor.fetchone() or {})
            now = datetime.now(timezone.utc)
            current_expiry = parse_timestamp(user.get("plan_expires_at"))
            base = current_expiry if current_expiry and current_expiry > now else now
            new_expiry = (base + timedelta(days=30)).isoformat().replace(
                "+00:00", "Z")
            cursor.execute(
                f"""UPDATE users SET plan = {ph}, plan_expires_at = {ph}
                    WHERE id = {ph}""",
                (req["plan"], new_expiry, req["user_id"]))
        conn.commit()
        return get_payment_request(request_id), wanted
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    finally:
        cursor.close()
        conn.close()

# ----------------- User Mailboxes (AES-256-GCM Envelope Encrypted) -----------------

def add_user_mailbox(user_id: int, provider: str, email_address: str, plaintext_creds: str, imap_host: str = None, imap_port: int = 993) -> int:
    """Stores mailbox with Envelope Encryption (AES-256-GCM). Plaintext is never saved."""
    encrypted_creds = encrypt_credential(plaintext_creds)
    clean_email = email_address.lower().strip()
    existing = execute_sql("SELECT id FROM user_mailboxes WHERE user_id = ? AND email_address = ?", (user_id, clean_email), fetchone=True)
    if existing:
        execute_sql("""
            UPDATE user_mailboxes 
            SET provider = ?, encrypted_credentials = ?, imap_host = ?, imap_port = ?, is_active = 1, connected_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (provider, encrypted_creds, imap_host, imap_port, existing["id"]))
        return existing["id"]
    else:
        mb_id = execute_sql("""
            INSERT INTO user_mailboxes (user_id, provider, email_address, encrypted_credentials, imap_host, imap_port)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (user_id, provider, clean_email, encrypted_creds, imap_host, imap_port), return_lastrowid=True)
        return mb_id

def get_user_mailboxes(user_id: int) -> list:
    rows = execute_sql("""
        SELECT id, user_id, provider, email_address, imap_host, imap_port, is_active,
               connected_at, last_sync_at, last_sync_status, last_sync_count, last_sync_error, last_error_at
        FROM user_mailboxes WHERE user_id = ? ORDER BY connected_at DESC
    """, (user_id,), fetchall=True) or []
    for row in rows:
        for field in ("connected_at", "last_sync_at", "last_error_at"):
            row[field] = normalize_timestamp(row.get(field))
    return rows

def update_mailbox_credentials(mailbox_id: int, user_id: int, plaintext_creds: str) -> bool:
    encrypted_creds = encrypt_credential(plaintext_creds)
    execute_sql("""
        UPDATE user_mailboxes
        SET encrypted_credentials = ?
        WHERE id = ? AND user_id = ?
    """, (encrypted_creds, mailbox_id, user_id))
    return True

def update_mailbox_sync_status(mailbox_id: int, user_id: int, status: str, count: int = None, error: str = None):
    """Records latest sync outcome. Failed attempts preserve last_sync_at and last_sync_count."""
    if not mailbox_id or not user_id:
        return
    if status in ("ok", "completed", "empty", "no_new_messages"):
        execute_sql("""
            UPDATE user_mailboxes
            SET last_sync_at = ?,
                last_sync_status = ?,
                last_sync_count = ?,
                last_sync_error = NULL
            WHERE id = ? AND user_id = ?
        """, (utc_now_iso(), status, count if count is not None else 0, mailbox_id, user_id))
    else:
        execute_sql("""
            UPDATE user_mailboxes
            SET last_sync_status = ?,
                last_sync_error = ?,
                last_error_at = ?
            WHERE id = ? AND user_id = ?
        """, (status, (error or "")[:500], utc_now_iso(), mailbox_id, user_id))

def upsert_mailbox_messages(user_id: int, mailbox_id: int, messages: list) -> tuple[int, int]:
    """
    Persists synced message header metadata (Zero Body Storage: no body text/HTML saved).
    Deduplicates on (user_id, external_message_id).
    Returns (saved_count, new_count).
    """
    if not user_id or not messages:
        return 0, 0
    saved_count = 0
    new_count = 0
    for m in messages:
        ext_id = m.get("id")
        if not ext_id:
            continue
        existing = execute_sql(
            "SELECT id, risk_score, verdict, deep_scanned FROM mailbox_messages WHERE user_id = ? AND external_message_id = ?",
            (user_id, ext_id),
            fetchone=True,
        )
        badges_json = json.dumps(m.get("badges", []))
        att_json = json.dumps(m.get("attachments", []))
        risk_val = float(m.get("risk", 0) or 0)
        verdict_val = m.get("verdict") or ("High Risk / Phishing" if risk_val >= 70 else ("Suspicious" if risk_val >= 31 else "Safe"))
        message_date = normalize_timestamp(m.get("message_date") or m.get("date"))
        message_id = str(m.get("message_id") or "").strip().strip("<>").lower() or None
        synced_at = utc_now_iso()

        if existing:
            if existing.get("deep_scanned"):
                risk_val = float(existing.get("risk_score") or 0)
                verdict_val = existing.get("verdict") or verdict_val
            execute_sql("""
                UPDATE mailbox_messages
                SET mailbox_id = ?, sender = ?, reply_to = ?, subject = ?, message_date = ?,
                    message_id = COALESCE(?, message_id),
                    risk_score = ?, verdict = ?, badges_json = ?, links_count = ?, attachments_json = ?,
                    synced_at = CASE WHEN deep_scanned = 1 THEN synced_at ELSE ? END
                WHERE id = ?
            """, (
                mailbox_id,
                m.get("sender", "Unknown"),
                m.get("reply_to", ""),
                m.get("subject", "(No Subject)"),
                message_date,
                message_id,
                risk_val,
                verdict_val,
                badges_json,
                int(m.get("links_count", 0) or 0),
                att_json,
                synced_at,
                existing["id"],
            ))
            saved_count += 1
        else:
            execute_sql("""
                INSERT INTO mailbox_messages (
                    user_id, mailbox_id, external_message_id, provider, sender, reply_to,
                    subject, message_date, message_id, risk_score, verdict, badges_json,
                    links_count, attachments_json, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                user_id,
                mailbox_id,
                ext_id,
                m.get("provider", "gmail_oauth"),
                m.get("sender", "Unknown"),
                m.get("reply_to", ""),
                m.get("subject", "(No Subject)"),
                message_date,
                message_id,
                risk_val,
                verdict_val,
                badges_json,
                int(m.get("links_count", 0) or 0),
                att_json,
                synced_at,
            ))
            saved_count += 1
            new_count += 1
    return saved_count, new_count

def get_mailbox_messages(user_id: int, limit: int = 50) -> list:
    if not user_id:
        return []
    rows = execute_sql("""
        SELECT external_message_id, provider, sender, reply_to, subject, message_date, message_id,
               risk_score, verdict, badges_json, links_count, attachments_json, deep_scanned, action, synced_at
        FROM mailbox_messages
        WHERE user_id = ?
        ORDER BY synced_at DESC, id DESC
        LIMIT ?
    """, (user_id, limit), fetchall=True)
    result = []
    for r in rows or []:
        try:
            badges = json.loads(r.get("badges_json") or "[]")
        except Exception:
            badges = []
        try:
            attachments = json.loads(r.get("attachments_json") or "[]")
        except Exception:
            attachments = []
        result.append({
            "id": r["external_message_id"],
            "provider": r.get("provider", "gmail_oauth"),
            "sender": r.get("sender", "Unknown"),
            "reply_to": r.get("reply_to", ""),
            "subject": r.get("subject", "(No Subject)"),
            "date": normalize_timestamp(r.get("message_date")) or "Recent",
            "message_date": normalize_timestamp(r.get("message_date")),
            "message_id": r.get("message_id"),
            "synced_at": normalize_timestamp(r.get("synced_at")),
            "risk": float(r.get("risk_score") or 0),
            "verdict": r.get("verdict") or "Safe",
            "badges": badges,
            "links_count": int(r.get("links_count") or 0),
            "attachments": attachments,
            "deep_scanned": bool(r.get("deep_scanned")),
            "action": r.get("action"),
        })
    return result

def get_unscanned_mailbox_message_ids(user_id: int, external_message_ids: list, limit: int = 3) -> list:
    if not user_id or not external_message_ids or limit <= 0:
        return []
    message_ids = list(dict.fromkeys(message_id for message_id in external_message_ids if message_id))
    if not message_ids:
        return []
    placeholders = ", ".join("?" for _ in message_ids)
    rows = execute_sql(f"""
        SELECT external_message_id
        FROM mailbox_messages
        WHERE user_id = ? AND deep_scanned = 0
          AND external_message_id IN ({placeholders})
        ORDER BY synced_at DESC, id DESC
        LIMIT ?
    """, (user_id, *message_ids, limit), fetchall=True)
    return [row["external_message_id"] for row in rows or []]

def update_mailbox_message_risk(user_id: int, external_message_id: str, risk_score: float, verdict: str, action: str = None, technical_score=None, link_score=None, ai_score=None, indicators=None, spf_status=None, dkim_status=None, dmarc_status=None):
    if not user_id or not external_message_id:
        return
    if action is None:
        action = default_action_for_score(risk_score)
    # Persist sub-scores + named signals with the mailbox row so a
    # synthesized Log explanation can never show a high score with
    # zero signals when scan_history lives on another instance.
    indicators_json = None
    if indicators is not None:
        try:
            indicators_json = json.dumps([{
                "rule_id": i.get("rule_id"), "type": i.get("type"),
                "description": i.get("description"),
                "severity": i.get("severity"),
                "weight": i.get("weight") or 0,
            } for i in indicators][:20])
        except (TypeError, ValueError, AttributeError):
            indicators_json = None
    execute_sql("""
        UPDATE mailbox_messages
        SET risk_score = ?, verdict = ?, deep_scanned = 1, action = ?,
            technical_score = COALESCE(?, technical_score),
            link_score = COALESCE(?, link_score),
            ai_score = COALESCE(?, ai_score),
            indicators_json = COALESCE(?, indicators_json),
            spf_status = COALESCE(?, spf_status),
            dkim_status = COALESCE(?, dkim_status),
            dmarc_status = COALESCE(?, dmarc_status),
            deep_scanned_at = COALESCE(deep_scanned_at, ?)
        WHERE user_id = ? AND external_message_id = ?
    """, (float(risk_score or 0), consistent_verdict(verdict, risk_score),
          action, technical_score, link_score, ai_score, indicators_json,
          spf_status, dkim_status, dmarc_status,
          utc_now_iso(), user_id, external_message_id))

def default_action_for_score(risk_score) -> str:
    """Truthful action label: mailbox access is read-only, mail is never moved."""
    try:
        score = float(risk_score or 0)
    except (TypeError, ValueError):
        score = 0
    if score >= 70:
        return "Flagged high risk (not moved — read-only mailbox)"
    if score >= 31:
        return "Flagged for review"
    return "Allowed"

def flag_mailbox_messages(user_id: int, external_message_ids: list, action: str) -> int:
    """Record a flag action on synced messages. Does not move real mail."""
    if not user_id or not external_message_ids:
        return 0
    count = 0
    for ext_id in external_message_ids:
        existing = execute_sql(
            "SELECT id FROM mailbox_messages WHERE user_id = ? AND external_message_id = ?",
            (user_id, ext_id), fetchone=True,
        )
        if existing:
            execute_sql("UPDATE mailbox_messages SET action = ? WHERE id = ?", (action, existing["id"]))
            count += 1
    return count

def clear_user_mailbox_messages(user_id: int):
    if not user_id:
        return
    execute_sql("DELETE FROM mailbox_messages WHERE user_id = ?", (user_id,))

def get_mailbox_with_decrypted_creds(mailbox_id: int, user_id: int = None) -> dict:
    if user_id:
        mb = execute_sql("SELECT * FROM user_mailboxes WHERE id = ? AND user_id = ?", (mailbox_id, user_id), fetchone=True)
    else:
        mb = execute_sql("SELECT * FROM user_mailboxes WHERE id = ?", (mailbox_id,), fetchone=True)
    if not mb:
        return None
    mb["credentials"] = decrypt_credential(mb["encrypted_credentials"])
    return mb

def delete_user_mailbox(mailbox_id: int, user_id: int) -> bool:
    return bool(execute_sql(
        "DELETE FROM user_mailboxes WHERE id = ? AND user_id = ?", (mailbox_id, user_id)))

# ----------------- Scan History & Audit Log (Tenant-Isolated, Zero Body Storage) -----------------

def consistent_verdict(verdict, risk_score) -> str:
    """Verdict label that always matches the stored score's category.

    Legacy rows can carry a label from an older scoring build that
    disagrees with the score (e.g. 75% labelled Safe). Keep the
    original wording when its category already matches the score;
    otherwise relabel from the score so score, verdict and counters
    can never contradict each other on screen.
    """
    try:
        score = float(risk_score or 0)
    except (TypeError, ValueError):
        score = 0
    v = str(verdict or "").strip().lower()
    if score >= 70:
        return verdict if ("high" in v or "phish" in v) else "High Risk / Phishing"
    if score >= 31:
        return verdict if ("suspicious" in v or "warning" in v) else "Suspicious / Warning"
    return verdict if v == "safe" else "Safe"


def legacy_consistency_indicators(row) -> list:
    """Named signal(s) for a stored row whose original indicators
    were never persisted (pre-fix history/cache/mailbox rows).

    A High Risk row must never reopen as "no suspicious indicators":
    name the dimension that drove the stored score and tell the user
    a rescan refreshes the full explanation.
    """
    try:
        score = float(row.get("final_risk_score", row.get("risk_score", 0)) or 0)
    except (TypeError, ValueError):
        score = 0
    if score < 31:
        return []
    dims = [
        ("header/sender analysis", float(row.get("technical_score") or 0)),
        ("link/attachment analysis", float(row.get("link_score") or 0)),
        ("AI threat-intent analysis", float(row.get("ai_score") or 0)),
    ]
    driver, driver_score = max(dims, key=lambda d: d[1])
    if driver_score > 0:
        basis = f"the stored {driver} sub-score was {driver_score:.0f}/100"
    else:
        basis = "the original signal details were not saved with this older record"
    return [{
        "rule_id": "RULE-CONSISTENCY-20",
        "type": "Stored Verdict Basis (legacy record)",
        "description": (
            f"This older record scored {score:.0f}% because {basis}. "
            "Rescan the email to refresh the full signal-by-signal "
            "explanation with current rules."),
        "severity": "High" if score >= 70 else "Medium",
        "weight": 0,
    }]


def _attach_indicators(rows, user_id):
    """Attach persisted threat indicators to scan_history rows.

    History rows previously carried only threat_count, so the
    browser cache (and any explanation opened from it) lost the
    named signals while keeping score/sub-scores — a 75% High Risk
    verdict reopened with "Glass-Box Signals (0)"."""
    ids = [r["id"] for r in rows if r.get("source") == "scan" and r.get("id")]
    by_scan = {}
    if ids:
        placeholders = ", ".join("?" for _ in ids)
        ind_rows = execute_sql(f"""
            SELECT scan_id, indicator_type, description, severity, rule_id, weight
            FROM threat_indicators WHERE scan_id IN ({placeholders})
            ORDER BY id
        """, tuple(ids), fetchall=True) or []
        for ind in ind_rows:
            by_scan.setdefault(ind["scan_id"], []).append({
                "rule_id": ind.get("rule_id"),
                "type": ind.get("indicator_type"),
                "description": ind.get("description"),
                "severity": ind.get("severity"),
                "weight": ind.get("weight") or 0,
            })
    for row in rows:
        if row.get("source") == "scan":
            row["indicators"] = by_scan.get(row["id"], [])
            if not row["indicators"]:
                row["indicators"] = legacy_consistency_indicators(row)
            row["threat_count"] = len(row["indicators"])
    return rows

def save_scan_result(sender, subject, risk_score, verdict, input_type, technical_score, link_score, ai_score, indicators, override_applied=False, user_id=None, ai_summary=None, ai_analysis=None, action=None, scan_uid=None, external_message_id=None, message_id=None, message_date=None, scan_date=None, spf_status=None, dkim_status=None, dmarc_status=None):
    """
    Saves scan metadata and threat indicators adhering to Zero Body Storage policy.
    Raw email text is NOT saved. The AI rationale/signals ARE saved so reopening
    a stored verdict shows the original explanation, not a regenerated one.

    Mailbox deep scans are idempotent: re-syncing or re-scanning the same
    external message updates its one history row (stable scan_uid)
    instead of appending a duplicate Log row on every reload/sync.
    """
    sender_domain = ""
    if "@" in sender:
        sender_domain = sender.split("@")[-1].strip().strip(">").strip()
    if action is None:
        action = default_action_for_score(risk_score)
    ai_analysis_json = None
    if ai_analysis is not None:
        try:
            ai_analysis_json = json.dumps(ai_analysis)
        except (TypeError, ValueError):
            ai_analysis_json = None

    external_message_id = str(external_message_id or "").strip() or None
    message_id = str(message_id or "").strip().strip("<>").lower() or None
    message_date = normalize_timestamp(message_date)
    scan_date = normalize_timestamp(scan_date) or utc_now_iso()
    if not scan_uid:
        if input_type == "mailbox_sync" and external_message_id:
            scan_uid = mailbox_scan_uid(user_id, external_message_id)
        else:
            scan_uid = str(uuid.uuid4())

    existing = None
    if scan_uid:
        existing = execute_sql(
            "SELECT id, scan_date FROM scan_history WHERE scan_uid = ? AND "
            "((user_id IS NULL AND ? IS NULL) OR user_id = ?)",
            (scan_uid, user_id, user_id), fetchone=True)
    if not existing and user_id and input_type == "mailbox_sync" and external_message_id:
        existing = execute_sql(
            "SELECT id, scan_date FROM scan_history WHERE user_id = ? AND "
            "input_type = 'mailbox_sync' AND external_message_id = ? "
            "ORDER BY scan_date DESC, id DESC",
            (user_id, external_message_id), fetchone=True)
    if existing and input_type == "mailbox_sync":
        # First deep-scan time stands; re-syncs must not reorder the Log.
        scan_date = normalize_timestamp(existing.get("scan_date")) or scan_date

    verdict = consistent_verdict(verdict, risk_score)
    values = (
        scan_date, sender, sender_domain, subject, risk_score,
        verdict, input_type, technical_score, link_score, ai_score,
        1 if override_applied else 0, ai_summary, ai_analysis_json,
        action, scan_uid, external_message_id, message_id, message_date,
        spf_status, dkim_status, dmarc_status,
    )
    if existing:
        scan_id = existing["id"]
        execute_sql("""
            UPDATE scan_history SET
                scan_date = ?, sender = ?, sender_domain = ?, subject = ?,
                final_risk_score = ?, verdict = ?, input_type = ?,
                technical_score = ?, link_score = ?, ai_score = ?,
                override_applied = ?, ai_summary = ?, ai_analysis_json = ?,
                action = ?, scan_uid = ?, external_message_id = ?,
                message_id = COALESCE(?, message_id),
                message_date = COALESCE(?, message_date),
                spf_status = ?, dkim_status = ?, dmarc_status = ?
            WHERE id = ?
        """, values + (scan_id,))
        execute_sql("DELETE FROM threat_indicators WHERE scan_id = ?", (scan_id,))
    else:
        scan_id = execute_sql("""
            INSERT INTO scan_history (
                user_id, scan_date, sender, sender_domain, subject, final_risk_score,
                verdict, input_type, technical_score, link_score, ai_score, override_applied,
                ai_summary, ai_analysis_json, action, scan_uid,
                external_message_id, message_id, message_date,
                spf_status, dkim_status, dmarc_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id,) + values, return_lastrowid=True)

    for ind in indicators:
        execute_sql("""
            INSERT INTO threat_indicators (scan_id, indicator_type, description, severity, rule_id, weight)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            ind.get("type", "General Threat"),
            ind.get("description", ""),
            ind.get("severity", "Medium"),
            ind.get("rule_id"),
            int(ind.get("weight") or 0),
        ))

    return scan_id

def get_mailbox_scan_log(user_id: int, limit: int = 50) -> list:
    """Deep-scanned mailbox messages shaped as audit-log rows.

    Used when scan_history has no rows for the user (e.g. ephemeral
    serverless SQLite lost the history table between instances) so the
    dashboard/log still reflect the inbox deep scans that did happen.
    IDs are negated mailbox row IDs to avoid colliding with scan IDs;
    the stable identity is external_message_id + deterministic scan_uid.
    """
    if not user_id:
        return []
    rows = execute_sql("""
        SELECT id, external_message_id, message_id, message_date, sender,
               subject, risk_score, verdict, action, synced_at, deep_scanned_at,
               technical_score, link_score, ai_score, indicators_json,
               spf_status, dkim_status, dmarc_status
        FROM mailbox_messages
        WHERE user_id = ? AND deep_scanned = 1
        ORDER BY synced_at DESC, id DESC
        LIMIT ?
    """, (user_id, limit), fetchall=True) or []
    result = []
    for r in rows:
        try:
            indicators = json.loads(r.get("indicators_json") or "[]")
            if not isinstance(indicators, list):
                indicators = []
        except (TypeError, ValueError):
            indicators = []
        row = {
            "id": -int(r["id"]),
            "scan_uid": mailbox_scan_uid(user_id, r.get("external_message_id")),
            "external_message_id": r.get("external_message_id"),
            "message_id": r.get("message_id"),
            "message_date": normalize_timestamp(r.get("message_date")),
            "sender": r.get("sender") or "Unknown",
            "subject": r.get("subject") or "(No Subject)",
            "final_risk_score": float(r.get("risk_score") or 0),
            "technical_score": float(r.get("technical_score") or 0),
            "link_score": float(r.get("link_score") or 0),
            "ai_score": float(r.get("ai_score") or 0),
            "spf_status": r.get("spf_status") or "NOT PROVIDED",
            "dkim_status": r.get("dkim_status") or "NOT PROVIDED",
            "dmarc_status": r.get("dmarc_status") or "NOT PROVIDED",
            "action": r.get("action"),
            "scan_date": normalize_timestamp(
                r.get("deep_scanned_at") or r.get("synced_at")),
            "input_type": "mailbox_sync",
            "indicators": indicators,
            "source": "mailbox",
        }
        row["verdict"] = consistent_verdict(r.get("verdict"), row["final_risk_score"])
        if not row["indicators"]:
            row["indicators"] = legacy_consistency_indicators(row)
        row["threat_count"] = len(row["indicators"])
        result.append(row)
    return result

def get_mailbox_scan_counts(user_id: int) -> dict:
    if not user_id:
        return {"total": 0, "phishing": 0, "suspicious": 0, "safe": 0}
    rows = execute_sql("""
        SELECT risk_score FROM mailbox_messages
        WHERE user_id = ? AND deep_scanned = 1
    """, (user_id,), fetchall=True) or []
    counts = {"total": len(rows), "phishing": 0, "suspicious": 0, "safe": 0}
    for r in rows:
        score = float(r.get("risk_score") or 0)
        if score >= 70:
            counts["phishing"] += 1
        elif score >= 31:
            counts["suspicious"] += 1
        else:
            counts["safe"] += 1
    return counts

def _history_match_key(sender, subject) -> tuple:
    """Sender+subject grouping key for inbox deep scans."""
    s = str(sender or "").strip().lower()
    if "<" in s and ">" in s:
        s = s.split("<", 1)[1].split(">", 1)[0].strip()
    return (s, str(subject or "").strip().lower())


def _mailbox_identity(row):
    """Stable per-email identity, strongest first.

    Gmail/Outlook/IMAP external id, then RFC Message-ID, then the
    email's own Date header (distinguishes two same-subject alerts).
    Legacy rows with none of these return None and are handled by
    batch collapse in _dedupe_mailbox_rows.
    """
    external = str(row.get("external_message_id") or "").strip()
    if external:
        return ("external", external)
    message_id = str(row.get("message_id") or "").strip().strip("<>").lower()
    if message_id:
        return ("message_id", message_id)
    message_date = normalize_timestamp(row.get("message_date"))
    if message_date:
        return ("message_date", message_date)
    return None


def _row_epoch(row) -> float:
    dt = parse_timestamp(row.get("scan_date"))
    return dt.timestamp() if dt else 0.0


def _row_richness(row) -> int:
    score = int(row.get("threat_count") or 0) * 2
    if row.get("ai_summary"):
        score += 2
    if row.get("source") == "scan":
        score += 3
    elif row.get("source") == "mailbox":
        score += 1
    if _mailbox_identity(row):
        score += 2
    return score


def _dedupe_mailbox_rows(rows) -> list:
    """Collapse inbox deep-scan duplicates to one row per email.

    Identity-backed rows group by external id / Message-ID / email
    date. Legacy rows (pre-identity, e.g. cached or old DB rows) for a
    sender+subject that now has identity-backed rows are duplicates of
    those emails and are dropped. Legacy-only groups were appended
    once per sync as a batch (two same-subject alerts scanned together,
    then both again on the next reload): keep the largest batch
    (timestamps within 10 minutes) so distinct same-subject emails in
    one batch survive while repeat batches collapse.
    """
    # Stable identity wins globally: the same external message id is
    # the same email even if a rescan recorded a slightly different
    # subject/sender rendering than the mailbox row.
    by_global_identity = {}
    deduped = []
    for row in rows:
        identity = _mailbox_identity(row)
        if not identity:
            deduped.append(row)
            continue
        current = by_global_identity.get(identity)
        if current is None:
            by_global_identity[identity] = row
            deduped.append(row)
            continue
        kept = row if (_row_richness(row), _row_epoch(row)) >= \
            (_row_richness(current), _row_epoch(current)) else current
        other = current if kept is row else row
        if other.get("scan_date") and (
                not kept.get("scan_date")
                or other["scan_date"] < kept["scan_date"]):
            kept = dict(kept, scan_date=other["scan_date"])
        by_global_identity[identity] = kept
        deduped[deduped.index(current)] = kept
    rows = deduped

    groups = {}
    for row in rows:
        groups.setdefault(_history_match_key(row.get("sender"), row.get("subject")), []).append(row)
    kept = []
    for group in groups.values():
        by_identity = {}
        legacy = []
        for row in group:
            identity = _mailbox_identity(row)
            if identity:
                current = by_identity.get(identity)
                if current is None or (_row_richness(row), _row_epoch(row)) >= \
                        (_row_richness(current), _row_epoch(current)):
                    by_identity[identity] = row
            else:
                legacy.append(row)
        for row in by_identity.values():
            duplicates = [r for r in group
                          if _mailbox_identity(r) == _mailbox_identity(row)]
            earliest = min((r.get("scan_date") for r in duplicates
                            if r.get("scan_date")), default=None)
            if earliest and earliest < (row.get("scan_date") or "9999"):
                row = dict(row, scan_date=earliest)
            kept.append(row)
        if legacy and not by_identity:
            # Exact duplicates (same email as scan_history row and as
            # mailbox row at the same instant) collapse first;
            # distinct same-subject alerts seconds apart survive.
            exact = {}
            for row in legacy:
                key = row.get("scan_date")
                prior = exact.get(key)
                if prior is None or _row_richness(row) > _row_richness(prior):
                    exact[key] = row
            ordered = sorted(exact.values(), key=_row_epoch)
            clusters = []
            for row in ordered:
                if clusters and _row_epoch(row) - _row_epoch(clusters[-1][-1]) <= 600:
                    clusters[-1].append(row)
                else:
                    clusters.append([row])
            # Largest batch wins; ties go to the most recent batch.
            best = max(clusters, key=lambda c: (len(c), _row_epoch(c[-1])))
            kept.extend(best)
    return kept


def get_unified_scan_history(user_id: int, limit: int = 50) -> list:
    """One consistent audit log: manual scans + inbox deep scans.

    Inbox deep scans are de-duplicated by stable email identity
    (external message id / Message-ID / email date), so re-syncing the
    same mailbox — including on a fresh ephemeral instance that
    re-scans everything — never adds duplicate Log rows or inflates
    counters. Legacy duplicate rows without identity collapse too.
    All timestamps are emitted as ISO-8601 UTC and rows sort by the
    actual instant.
    """
    if not user_id:
        return []
    history_rows = execute_sql("""
        SELECT h.*, COUNT(t.id) as threat_count
        FROM scan_history h
        LEFT JOIN threat_indicators t ON h.id = t.scan_id
        WHERE h.user_id = ?
        GROUP BY h.id
        ORDER BY h.scan_date DESC, h.id DESC
        LIMIT 1000
    """, (user_id,), fetchall=True) or []
    manual_rows = []
    mailbox_rows = []
    scan_rows = []
    for row in history_rows:
        row = dict(row)
        row["source"] = "scan"
        row["scan_date"] = normalize_timestamp(row.get("scan_date"))
        row["message_date"] = normalize_timestamp(row.get("message_date"))
        row["verdict"] = consistent_verdict(
            row.get("verdict"), row.get("final_risk_score"))
        for field in ("spf_status", "dkim_status", "dmarc_status"):
            row[field] = row.get(field) or "NOT PROVIDED"
        scan_rows.append(row)
        if row.get("input_type") == "mailbox_sync":
            mailbox_rows.append(row)
        else:
            manual_rows.append(row)
    # Named signals travel with the row (browser cache included), so
    # score/sub-scores/signals can never split apart on reopen.
    _attach_indicators(scan_rows, user_id)
    mailbox_rows.extend(get_mailbox_scan_log(user_id, limit=1000))
    merged = manual_rows + _dedupe_mailbox_rows(mailbox_rows)
    merged.sort(key=lambda r: (_row_epoch(r), int(r.get("id") or 0)), reverse=True)
    if limit is None:
        return merged
    return merged[:max(0, int(limit))]


def scan_category(verdict, risk_score) -> str:
    """Bucket a scan as phishing/suspicious/safe, tolerating the verdict
    spellings used by manual scans and mailbox deep scans."""
    v = str(verdict or "").strip().lower()
    try:
        score = float(risk_score or 0)
    except (TypeError, ValueError):
        score = 0
    if "high" in v or "phish" in v or score >= 70:
        return "phishing"
    if "suspicious" in v or "warning" in v or score >= 31:
        return "suspicious"
    return "safe"


def get_unified_scan_counts(user_id: int) -> dict:
    """Dashboard counters from the same unified log the audit table
    shows, so counters and Log can never disagree or double-count."""
    counts = {"total": 0, "phishing": 0, "suspicious": 0, "safe": 0}
    for row in get_unified_scan_history(user_id, limit=None):
        counts["total"] += 1
        counts[scan_category(row.get("verdict"), row.get("final_risk_score"))] += 1
    return counts


def get_scan_history(limit=50, user_id=None):
    """Fetches scan history with tenant isolation. If user_id is provided, filters by user."""
    if not user_id:
        return []
    rows = execute_sql("""
        SELECT h.*, COUNT(t.id) as threat_count
        FROM scan_history h
        LEFT JOIN threat_indicators t ON h.id = t.scan_id
        WHERE h.user_id = ?
        GROUP BY h.id
        ORDER BY h.scan_date DESC
        LIMIT ?
    """, (user_id, limit), fetchall=True) or []
    for row in rows:
        row["source"] = "scan"
        row["scan_date"] = normalize_timestamp(row.get("scan_date"))
        row["message_date"] = normalize_timestamp(row.get("message_date"))
        row["verdict"] = consistent_verdict(
            row.get("verdict"), row.get("final_risk_score"))
        for field in ("spf_status", "dkim_status", "dmarc_status"):
            row[field] = row.get(field) or "NOT PROVIDED"
    return _attach_indicators(rows, user_id)

def clear_scan_history(user_id=None):
    """Purge scan records and threat indicators. Scoped to user_id if provided."""
    if not user_id:
        return
    execute_sql("""
        DELETE FROM threat_indicators WHERE scan_id IN (
            SELECT id FROM scan_history WHERE user_id = ?
        )
    """, (user_id,))
    execute_sql("DELETE FROM scan_history WHERE user_id = ?", (user_id,))

def get_scan_details(scan_id, user_id=None):
    if not user_id:
        return None
    scan = execute_sql("SELECT * FROM scan_history WHERE id = ? AND user_id = ?", (scan_id, user_id), fetchone=True)
    if not scan:
        return None
    
    indicators = execute_sql("SELECT * FROM threat_indicators WHERE scan_id = ?", (scan_id,), fetchall=True)
    result = dict(scan)
    result["scan_date"] = normalize_timestamp(result.get("scan_date"))
    result["message_date"] = normalize_timestamp(result.get("message_date"))
    # Normalize stored indicators to the shape the verdict view renders.
    result["indicators"] = [{
        "rule_id": ind.get("rule_id"),
        "type": ind.get("indicator_type"),
        "description": ind.get("description"),
        "severity": ind.get("severity"),
        "weight": ind.get("weight") or 0,
    } for ind in (indicators or [])]
    # Restore the original AI rationale/signals captured at scan time.
    ai_analysis = {}
    if result.get("ai_analysis_json"):
        try:
            ai_analysis = json.loads(result["ai_analysis_json"]) or {}
        except (TypeError, ValueError):
            ai_analysis = {}
    result["ai_analysis"] = ai_analysis
    result["ai_summary"] = result.get("ai_summary") or ai_analysis.get("summary_verdict")
    result["key_warnings"] = ai_analysis.get("key_warning_points", [])
    result["scores"] = {
        "technical": result.get("technical_score") or 0,
        "technical_weight": "40%",
        "link_attachment": result.get("link_score") or 0,
        "link_weight": "30%",
        "ai_intent": result.get("ai_score") or 0,
        "ai_weight": "30%",
    }
    result["action"] = result.get("action") or default_action_for_score(result.get("final_risk_score"))
    # Legacy rows: score, verdict, sub-scores and signals must agree
    # on reopen even when original indicators were never persisted.
    result["verdict"] = consistent_verdict(
        result.get("verdict"), result.get("final_risk_score"))
    if not result["indicators"]:
        result["indicators"] = legacy_consistency_indicators(result)
    result["threat_count"] = len(result["indicators"])
    for field in ("spf_status", "dkim_status", "dmarc_status"):
        result[field] = result.get(field) or "NOT PROVIDED"
    return result

# ----------------- Threat Feeds (Global Feed vs Personal Blacklist) -----------------

def get_global_threat_feed():
    """Returns official global threat intelligence feed (pre-seeded threats)."""
    return execute_sql("SELECT * FROM reported_domains WHERE is_global = 1 ORDER BY reported_at DESC", fetchall=True)

def get_user_personal_blacklist(user_id: int = None):
    """Returns strictly the user's personal blacklisted domains (starts clean for new users)."""
    if user_id:
        return execute_sql("SELECT * FROM reported_domains WHERE is_global = 0 AND user_id = ? ORDER BY reported_at DESC", (user_id,), fetchall=True)
    return []

def get_reported_domains(user_id=None):
    """Returns combined domains for scanning engine lookup (global feed + user personal)."""
    if user_id:
        return execute_sql("""
            SELECT * FROM reported_domains 
            WHERE is_global = 1 OR user_id = ? 
            ORDER BY is_global DESC, reported_at DESC
        """, (user_id,), fetchall=True)
    return execute_sql("SELECT * FROM reported_domains WHERE is_global = 1 ORDER BY reported_at DESC", fetchall=True)

def add_reported_domain(domain, reason, risk_level="High", is_global=False, user_id=None):
    clean_domain = domain.lower().strip()
    if is_global:
        existing = execute_sql("SELECT id FROM reported_domains WHERE domain = ? AND is_global = 1", (clean_domain,), fetchone=True)
    elif user_id:
        existing = execute_sql("SELECT id FROM reported_domains WHERE domain = ? AND is_global = 0 AND user_id = ?", (clean_domain, user_id), fetchone=True)
    else:
        return None
    if existing:
        execute_sql("UPDATE reported_domains SET reason = ?, risk_level = ?, is_global = ?, user_id = ? WHERE id = ?",
                    (reason, risk_level, 1 if is_global else 0, user_id, existing["id"]))
        return existing["id"]
    else:
        return execute_sql("""
            INSERT INTO reported_domains (domain, reason, risk_level, is_global, user_id)
            VALUES (?, ?, ?, ?, ?)
        """, (clean_domain, reason, risk_level, 1 if is_global else 0, user_id), return_lastrowid=True)

def delete_reported_domain(domain_id, user_id=None) -> bool:
    if not user_id:
        return False
    return bool(execute_sql(
        "DELETE FROM reported_domains WHERE id = ? AND user_id = ? AND is_global = 0",
        (domain_id, user_id)))

# ----------------- Trusted Sender Allowlist (per-user) -----------------

def _normalize_allowlist_entry(entry: str) -> tuple[str, str]:
    """Returns (normalized_entry, entry_type) where type is 'email' or 'domain'."""
    clean = (entry or "").strip().lower().strip("<>").strip()
    if clean.startswith("@"):
        clean = clean[1:]
    if "@" in clean:
        return clean, "email"
    clean = clean.removeprefix("www.")
    return clean, "domain"

def get_user_allowlist(user_id: int = None):
    if not user_id:
        return []
    return execute_sql(
        "SELECT * FROM trusted_senders WHERE user_id = ? ORDER BY created_at DESC",
        (user_id,), fetchall=True,
    ) or []

def add_allowlist_entry(user_id: int, entry: str, reason: str = "Trusted sender"):
    if not user_id or not entry or not entry.strip():
        return None
    clean, entry_type = _normalize_allowlist_entry(entry)
    if not clean or "." not in clean:
        return None
    existing = execute_sql(
        "SELECT id FROM trusted_senders WHERE user_id = ? AND entry = ?",
        (user_id, clean), fetchone=True,
    )
    if existing:
        execute_sql(
            "UPDATE trusted_senders SET reason = ?, entry_type = ? WHERE id = ?",
            (reason, entry_type, existing["id"]),
        )
        return existing["id"]
    return execute_sql(
        "INSERT INTO trusted_senders (user_id, entry, entry_type, reason) VALUES (?, ?, ?, ?)",
        (user_id, clean, entry_type, reason), return_lastrowid=True,
    )

def delete_allowlist_entry(entry_id, user_id=None) -> bool:
    if not user_id:
        return False
    return bool(execute_sql(
        "DELETE FROM trusted_senders WHERE id = ? AND user_id = ?", (entry_id, user_id)))

def find_allowlist_match(user_id, sender_address: str = "", sender_domain: str = ""):
    """Return the matching allowlist row for a sender, or None."""
    if not user_id:
        return None
    addr = (sender_address or "").strip().lower()
    domain = (sender_domain or "").strip().lower()
    if not domain and "@" in addr:
        domain = addr.split("@")[-1]
    for row in get_user_allowlist(user_id):
        entry = (row.get("entry") or "").lower()
        if row.get("entry_type") == "email":
            if addr and addr == entry:
                return row
        elif domain and (domain == entry or domain.endswith("." + entry)):
            return row
    return None

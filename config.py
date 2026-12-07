import hashlib
import os
import secrets
import warnings
from pathlib import Path
from dotenv import load_dotenv

# Load .env file from project root
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

IS_VERCEL = bool(os.environ.get("VERCEL"))
IS_FIREBASE = bool(os.environ.get("FIREBASE_CONFIG")) or bool(os.environ.get("FUNCTION_TARGET")) or bool(os.environ.get("K_SERVICE"))
IS_PRODUCTION = os.environ.get("FLASK_ENV") == "production" or IS_FIREBASE or IS_VERCEL

def get_clean_env(name: str, default: str = "") -> str:
    val = os.environ.get(name, default)
    if val:
        val = val.strip().strip("'").strip('"').strip()
    return val or default

# Stable secret material that is already configured in the hosting
# environment (never committed to this public repo). Used ONLY as a
# derivation fallback below when SECRET_KEY / ENCRYPTION_KEY are unset.
_STABLE_SECRET_MATERIAL = (
    get_clean_env("GOOGLE_CLIENT_SECRET")
    or get_clean_env("GOOGLE_OAUTH_CLIENT_SECRET")
    or get_clean_env("MICROSOFT_CLIENT_SECRET")
    or get_clean_env("DATABASE_URL")
    or get_clean_env("POSTGRES_URL")
    or get_clean_env("GEMINI_API_KEY")
)

def _secret_from_env(label: str, *names: str) -> tuple[str, bool, str]:
    """Resolve a secret without ever using a hardcoded value.

    Precedence:
    1. The dedicated env var (SECRET_KEY / ENCRYPTION_KEY) — recommended.
    2. Derived deterministically (domain-separated SHA-256) from another
       secret already present in the hosting environment, e.g.
       GOOGLE_CLIENT_SECRET. On serverless hosts (Vercel) every cold start
       is a new process, so a per-process random secret invalidates session
       cookies and makes stored mailbox credentials undecryptable — the
       mailbox then silently appears "not connected". Derivation keeps the
       value identical across instances with no committed secret. Tradeoff:
       rotating that source secret also rotates this one (sessions reset,
       mailboxes need reconnecting), so dedicated env vars are still best.
    3. Ephemeral per-process random value (local dev only; flagged via the
       returned source so the app can warn instead of failing silently).

    Returns (value, is_stable_across_restarts, source).
    """
    for name in names:
        value = get_clean_env(name)
        if value:
            return value, True, "env"
    if _STABLE_SECRET_MATERIAL:
        derived = hashlib.sha256(
            f"shieldmail:{label}:v1:{_STABLE_SECRET_MATERIAL}".encode("utf-8")
        ).hexdigest()
        warnings.warn(
            f"{'/'.join(names)} not set; deriving a stable value from another "
            "configured environment secret so sessions survive serverless "
            "restarts. Set dedicated SECRET_KEY and ENCRYPTION_KEY env vars "
            "in production for proper key separation.",
            RuntimeWarning, stacklevel=2,
        )
        return derived, True, "derived"
    warnings.warn(
        f"{'/'.join(names)} not set and no other environment secret is "
        "available to derive from; using an ephemeral random value for this "
        "process only. Sessions and mailbox connections will NOT survive a "
        "restart. Set SECRET_KEY and ENCRYPTION_KEY in the environment.",
        RuntimeWarning, stacklevel=2,
    )
    return secrets.token_hex(32), False, "ephemeral"

class Config:
    # Core Flask Secret Key for sessions
    SECRET_KEY, SECRET_KEY_STABLE, SECRET_KEY_SOURCE = _secret_from_env(
        "session-secret", "SECRET_KEY")
    SECRET_KEY_FROM_ENV = SECRET_KEY_SOURCE == "env"

    # Envelope Encryption Master Key (AES-256-GCM KEK)
    ENCRYPTION_MASTER_KEY, ENCRYPTION_KEY_STABLE, ENCRYPTION_KEY_SOURCE = _secret_from_env(
        "encryption-key", "ENCRYPTION_MASTER_KEY", "ENCRYPTION_KEY")
    ENCRYPTION_KEY = ENCRYPTION_MASTER_KEY
    ENCRYPTION_KEY_FROM_ENV = ENCRYPTION_KEY_SOURCE == "env"

    # True only when sessions/credentials survive a process restart.
    SESSION_PERSISTENCE_STABLE = bool(SECRET_KEY_STABLE and ENCRYPTION_KEY_STABLE)

    # Google OAuth 2.0 Client credentials (Identity + Incremental Mailbox)
    GOOGLE_CLIENT_ID = get_clean_env("GOOGLE_CLIENT_ID") or get_clean_env("GOOGLE_OAUTH_CLIENT_ID")
    GOOGLE_CLIENT_SECRET = get_clean_env("GOOGLE_CLIENT_SECRET") or get_clean_env("GOOGLE_OAUTH_CLIENT_SECRET")
    GOOGLE_MAILBOX_REDIRECT_URI = get_clean_env("GOOGLE_MAILBOX_REDIRECT_URI")

    # Microsoft Entra ID (Azure AD) OAuth 2.0 for Outlook / Microsoft 365
    MICROSOFT_CLIENT_ID = get_clean_env("MICROSOFT_CLIENT_ID")
    MICROSOFT_CLIENT_SECRET = get_clean_env("MICROSOFT_CLIENT_SECRET")
    MICROSOFT_TENANT_ID = get_clean_env("MICROSOFT_TENANT_ID", "common")
    MICROSOFT_REDIRECT_URI = get_clean_env("MICROSOFT_REDIRECT_URI")

    # AI Threat Analysis & URL Reputation Engines
    GEMINI_API_KEY = get_clean_env("GEMINI_API_KEY")
    SAFE_BROWSING_API_KEY = get_clean_env("SAFE_BROWSING_API_KEY")
    GEMINI_MODEL = get_clean_env("GEMINI_MODEL", "gemini-flash-lite-latest")

    # Zero-Permission Forward-to-Scan Dedicated Address
    FORWARD_SCAN_ADDRESS = get_clean_env("FORWARD_SCAN_ADDRESS", "scan@shieldmail-tau.vercel.app")
    PUBLIC_BASE_URL = get_clean_env("PUBLIC_BASE_URL").rstrip("/")

    # Database: PostgreSQL (Supabase / Neon via DATABASE_URL or POSTGRES_URL) with fallback to SQLite
    DATABASE_URL = (
        get_clean_env("DATABASE_URL")
        or get_clean_env("POSTGRES_URL")
        or get_clean_env("POSTGRES_PRISMA_URL")
        or get_clean_env("POSTGRES_URL_NON_POOLING")
        or get_clean_env("SUPABASE_DB_URL")
        or ""
    )
    DATABASE_PATH = get_clean_env(
        "DATABASE_PATH",
        "/tmp/email_scanner.db" if (IS_FIREBASE or IS_VERCEL) else str(BASE_DIR / "email_scanner.db")
    )
    UPLOAD_FOLDER = get_clean_env(
        "UPLOAD_FOLDER",
        "/tmp/uploads" if (IS_FIREBASE or IS_VERCEL) else str(BASE_DIR / "uploads")
    )
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max upload

    # Session Cookie Security (OWASP & CASA Hardened: Strict SameSite, HttpOnly, Secure)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_SECURE = IS_PRODUCTION
    PERMANENT_SESSION_LIFETIME = 86400 * 7  # 7 days

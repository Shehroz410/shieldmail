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

def _secret_from_env(*names: str) -> tuple[str, bool]:
    """Secret from environment, else an ephemeral per-process random value.

    Never fall back to a hardcoded secret: this repo is public, so any
    committed default is known to everyone. Ephemeral values keep local dev
    working but sessions/encrypted credentials will not survive a restart,
    so production MUST set SECRET_KEY and ENCRYPTION_KEY in the environment.
    """
    for name in names:
        value = get_clean_env(name)
        if value:
            return value, True
    warnings.warn(
        f"{'/'.join(names)} not set; using an ephemeral random value for this "
        "process only. Set it in the environment for production.",
        RuntimeWarning, stacklevel=2,
    )
    return secrets.token_hex(32), False

class Config:
    # Core Flask Secret Key for sessions
    SECRET_KEY, SECRET_KEY_FROM_ENV = _secret_from_env("SECRET_KEY")

    # Envelope Encryption Master Key (AES-256-GCM KEK)
    ENCRYPTION_MASTER_KEY, ENCRYPTION_KEY_FROM_ENV = _secret_from_env(
        "ENCRYPTION_MASTER_KEY", "ENCRYPTION_KEY")
    ENCRYPTION_KEY = ENCRYPTION_MASTER_KEY
    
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

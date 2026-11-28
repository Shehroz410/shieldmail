import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file from project root
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

IS_VERCEL = bool(os.environ.get("VERCEL"))
IS_FIREBASE = bool(os.environ.get("FIREBASE_CONFIG")) or bool(os.environ.get("FUNCTION_TARGET")) or bool(os.environ.get("K_SERVICE"))
IS_PRODUCTION = os.environ.get("FLASK_ENV") == "production" or IS_FIREBASE or IS_VERCEL

class Config:
    # Core Flask Secret Key for sessions
    SECRET_KEY = os.environ.get("SECRET_KEY", "cyber-shield-email-sec-scanner-key-2026")
    
    # Envelope Encryption Master Key (AES-256-GCM KEK)
    ENCRYPTION_MASTER_KEY = os.environ.get("ENCRYPTION_MASTER_KEY") or os.environ.get("ENCRYPTION_KEY", "shieldmail-master-kek-32bytes-secret-2026")
    ENCRYPTION_KEY = ENCRYPTION_MASTER_KEY
    
    # Google OAuth 2.0 Client credentials (Identity + Incremental Mailbox)
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_MAILBOX_REDIRECT_URI = os.environ.get("GOOGLE_MAILBOX_REDIRECT_URI", "")
    
    # Microsoft Entra ID (Azure AD) OAuth 2.0 for Outlook / Microsoft 365
    MICROSOFT_CLIENT_ID = os.environ.get("MICROSOFT_CLIENT_ID", "")
    MICROSOFT_CLIENT_SECRET = os.environ.get("MICROSOFT_CLIENT_SECRET", "")
    MICROSOFT_TENANT_ID = os.environ.get("MICROSOFT_TENANT_ID", "common")
    MICROSOFT_REDIRECT_URI = os.environ.get("MICROSOFT_REDIRECT_URI", "")
    
    # AI Threat Analysis & URL Reputation Engines
    GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
    SAFE_BROWSING_API_KEY = os.environ.get("SAFE_BROWSING_API_KEY", "")
    GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-flash-lite-latest")
    
    # Zero-Permission Forward-to-Scan Dedicated Address
    FORWARD_SCAN_ADDRESS = os.environ.get("FORWARD_SCAN_ADDRESS", "scan@shieldmail-tau.vercel.app")
    
    # Database: PostgreSQL (Supabase / Neon via DATABASE_URL or POSTGRES_URL) with fallback to SQLite
    DATABASE_URL = (
        os.environ.get("DATABASE_URL")
        or os.environ.get("POSTGRES_URL")
        or os.environ.get("POSTGRES_PRISMA_URL")
        or os.environ.get("POSTGRES_URL_NON_POOLING")
        or os.environ.get("SUPABASE_DB_URL")
        or ""
    )
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        "/tmp/email_scanner.db" if (IS_FIREBASE or IS_VERCEL) else str(BASE_DIR / "email_scanner.db")
    )
    UPLOAD_FOLDER = os.environ.get(
        "UPLOAD_FOLDER",
        "/tmp/uploads" if (IS_FIREBASE or IS_VERCEL) else str(BASE_DIR / "uploads")
    )
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max upload
    
    # Session Cookie Security (OWASP & CASA Hardened: Strict SameSite, HttpOnly, Secure)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_SECURE = IS_PRODUCTION
    PERMANENT_SESSION_LIFETIME = 86400 * 7  # 7 days

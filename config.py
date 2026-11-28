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
    ENCRYPTION_KEY = os.environ.get("ENCRYPTION_KEY", "shieldmail-master-kek-32bytes-secret-2026")
    
    # Google OAuth 2.0 Client credentials (OpenID Connect)
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    
    # AI Threat Analysis Engines
    GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
    SAFE_BROWSING_API_KEY = os.environ.get("SAFE_BROWSING_API_KEY", "")
    GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-flash-lite-latest")
    
    # Database and File Paths
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        "/tmp/email_scanner.db" if (IS_FIREBASE or IS_VERCEL) else str(BASE_DIR / "email_scanner.db")
    )
    UPLOAD_FOLDER = os.environ.get(
        "UPLOAD_FOLDER",
        "/tmp/uploads" if (IS_FIREBASE or IS_VERCEL) else str(BASE_DIR / "uploads")
    )
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max upload
    
    # Session Cookie Security (OWASP & CASA Hardened)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = IS_PRODUCTION
    PERMANENT_SESSION_LIFETIME = 86400 * 7  # 7 days
